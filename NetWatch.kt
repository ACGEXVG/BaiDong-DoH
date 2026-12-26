package com.baidongdoh.pioneer

import android.os.SystemClock
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * 只处理已经收到的 DoH 上游尝试结果。第一条样本安排一次批量统计，空闲时没有周期任务。
 * 这是流量窗口，不能把一次上游尝试当作一次用户查询，也不能把一批样本当作固定时长。
 */
internal object NetWatch {
    private const val TICK_MS = 1_000L
    private const val FAST_N = 10
    private const val SLOW_N = 600
    private const val DISPLAY_N = 300
    private const val ARCHIVE_N = 3600
    private const val RESET_FAST_MS = 60_000L
    private const val SWITCH_GAP_MS = 30_000L
    private const val WARN_DROP = 0.20       // 快窗成功率比基线低 20 个百分点 → 预警
    private const val WARN_MS_FLOOR = 300L   // 延迟预警绝对下限
    private const val WARN_MS_RATIO = 3L     // 延迟预警倍数
    private const val ALERT_STREAK = 2       // 连续 2 行预警才切（第二十一批 3→2，确认更快）
    private const val OUTAGE_MIN_SAMPLES = 4 // 断流旁路至少两批、共四个失败样本
    private const val FAST_MIN_SAMPLES = 8   // 快窗至少 8 个样本才参与判定
    private const val SMOOTH_N = 5           // UI 平滑窗（尾随 5 行聚合）
    private const val CHART_POINTS = 360     // 监测大图采样桶数
    // 【1.9批·弱网挡】弱网渐变判定：连续 30 行 WARN→ 开挡；
    // 连续 60 行正常、整批失败或换网后关挡
    private const val WEAKNET_ON_STREAK = 30
    private const val WEAKNET_OFF_OK = 60
    // 有样本时检查弱网挡上限，不因检查期限产生空闲唤醒。
    // 弱网挡会让引擎放弃重建动作，等于在「越坏的时候越不修」——必须有退出兜底
    private const val WEAKNET_MAX_ON_MS = 5 * 60_000L
    // 【vc119·基线防吸收】基线抬升限速：每分钟最多抬 2ms（保守值），向下回落立即生效。
    // 持续干扰 10 分钟最多把线抬高 20ms（阈值 +60ms），骗不动；真实劣化按小时计仍能跟上。
    private const val BASELINE_RISE_PER_MIN = 2.0

    enum class Verdict { IDLE, NORMAL, WARN, ALERT }

    class Row(val ts: Long, val ok: Int, val fail: Int, val avgMs: Long) {
        @Volatile var verdict: Verdict = Verdict.NORMAL
        // 【vc118·自适应预警线】本批成立时刻的预警线值（max(300ms, 基线×3)）；
        // 基线未成型为 0。只随批记录，供监测页第二张图画「线的历史」。
        @Volatile var thMs: Long = 0L
        // 【vc119·基线防吸收】本批是否喂进了基线滚动窗；预警批不喂，过期回减时以此为准。
        @Volatile var inBaseline: Boolean = false
    }

    private var okCount = 0
    private var failCount = 0
    private var msSum = 0L
    private var slowOk = 0L
    private var slowFail = 0L
    private var slowMs = 0L

    private val display = ArrayDeque<Row>()   // 瀑布图显示窗（尾部最新）
    private val archive = ArrayDeque<Row>()   // 归档窗
    @Volatile private var baselineRate = 1.0
    @Volatile private var baselineMs = 0L
    // 【vc119·基线防吸收】基线一旦成型即保持可用：预警期窗口被稀释耗尽时沿用冻结值判定，
    // 不回退成「未成型」，否则持续干扰十分钟后会借重建之机重新污染基线。
    @Volatile private var baselineReady = false
    // 【vc119·升慢降快】基线抬升上限（ms），只随时间以 BASELINE_RISE_PER_MIN 缓慢增长
    @Volatile private var baselineCapMs = 0.0
    @Volatile private var capAt = 0L
    @Volatile private var warnStreak = 0
    // 【1.9批·弱网挡】弱网渐变状态机：按持续偏离计数，全失败时关挡
    @Volatile private var weakStreak = 0
    @Volatile private var weakOkStreak = 0
    @Volatile private var weakOn = false
    // 【修复批】弱网挡开启时刻（elapsedRealtime），用于硬超时
    @Volatile private var weakOnAt = 0L
    @Volatile var lastVerdict: Verdict = Verdict.IDLE
        private set
    @Volatile var switchApplied = false
        private set
    @Volatile var onUpdate: (() -> Unit)? = null

    private val worker = ScheduledThreadPoolExecutor(1) { task ->
        Thread(task, "netwatch").apply { isDaemon = true }
    }.apply { removeOnCancelPolicy = true }
    private var pending: ScheduledFuture<*>? = null
    private var running = false
    private var generation = 0L
    private var lastBatch = -1L
    private var lastSwitchRequest = -1L

    // DohClient 可能持有自己的锁调用此处。监测器不在持锁时回调 DohClient。
    fun recordOk(upstream: String, ms: Long) = record(ms.coerceAtLeast(0L))
    fun recordFail(upstream: String) = record(null)

    @Synchronized
    private fun record(elapsed: Long?) {
        if (!running) return
        if (elapsed == null) failCount++ else {
            okCount++
            msSum += elapsed
        }
        if (pending == null) {
            val session = generation
            val epoch = PhysNet.epoch()
            pending = worker.schedule({ consume(session, epoch) }, TICK_MS, TimeUnit.MILLISECONDS)
        }
    }

    @Synchronized
    fun start() {
        if (running) return
        generation++
        running = true
    }

    fun stop() {
        synchronized(this) {
            running = false
            resetLocked()
        }
        onUpdate?.invoke()
    }

    fun onNetworkChanged() {
        synchronized(this) { resetLocked() }
        onUpdate?.invoke()
    }

    private fun resetLocked() {
        generation++
        pending?.cancel(false)
        pending = null
        okCount = 0
        failCount = 0
        msSum = 0L
        archive.clear()
        slowOk = 0L
        slowFail = 0L
        slowMs = 0L
        display.clear()
        baselineRate = 1.0
        baselineMs = 0L
        baselineReady = false
        baselineCapMs = 0.0
        capAt = 0L
        warnStreak = 0
        lastBatch = -1L
        lastSwitchRequest = -1L
        lastVerdict = Verdict.IDLE
        switchApplied = false
        resetWeakNet()
    }

    private fun consume(session: Long, epoch: Long) {
        val reason = synchronized(this) {
            if (!running || generation != session) return
            pending = null
            val ok = okCount
            val fail = failCount
            val ms = msSum
            okCount = 0
            failCount = 0
            msSum = 0L
            if (epoch != PhysNet.epoch() || ok + fail == 0) return
            tick(ok, fail, ms)
        }
        if (reason != null) {
            // 网络代号在 DohClient 自己的选路锁内再次核对。
            val applied = DohClient.emergencySwitch(reason, epoch)
            synchronized(this) {
                if (!running || generation != session || epoch != PhysNet.epoch()) return
                switchApplied = applied
            }
        }
        onUpdate?.invoke()
    }

    private fun tick(ok: Int, fail: Int, ms: Long): String? {
        val now = SystemClock.elapsedRealtime()
        if (lastBatch >= 0L && now - lastBatch > RESET_FAST_MS) {
            display.clear()
            warnStreak = 0
            resetWeakNet()
        }
        lastBatch = now
        switchApplied = false
        val avgMs = if (ok > 0) ms / ok else 0L
        val row = Row(System.currentTimeMillis(), ok, fail, avgMs)
        // 【vc118·自适应预警线】本批成立时刻的线值：基线只含此前 600 批成功样本，
        // 当前行的成败不进线，攻击尖峰不会把自己的判据抬高。
        row.thMs = if (baselineMs > 0) (baselineMs * WARN_MS_RATIO).coerceAtLeast(WARN_MS_FLOOR) else 0L

        // consume 已持有监测器锁。基线只包含此前 600 批中「正常批」喂进的样本。
        // 【vc119·基线防吸收】窗口里成功样本被稀释耗尽时不再重算，沿用冻结值判定，
        // 持续干扰期间基线保持成型前水平，预警线不跟着抬高。
        val baselineSamples = slowOk + slowFail
        if (baselineSamples >= 30 && slowOk > 0) {
            baselineReady = true
            baselineRate = slowOk.toDouble() / baselineSamples
            baselineMs = limitBaselineRise(slowMs / slowOk, now)
        }

        // ---- 快窗判定（含当前行）----
        // 【v7 压温】同样改环形直接遍历
        var fOk = 0L; var fFail = 0L; var fMs = 0L
        synchronized(this) {
            var i = display.size - 1
            var taken = 0
            while (i >= 0 && taken < FAST_N - 1) {
                val r = display[i]
                fOk += r.ok; fFail += r.fail; fMs += r.avgMs * r.ok
                i--; taken++
            }
        }
        fOk += ok; fFail += fail; fMs += ms
        val fTotal = fOk + fFail

        // 至少两个有流量的批次，避免把同一秒多上游失败当作持续断流。
        val outageNow = display.isNotEmpty() && fTotal >= OUTAGE_MIN_SAMPLES && fOk == 0L

        var verdict: Verdict = when {
            fTotal <= 0 -> Verdict.IDLE
            outageNow -> Verdict.WARN
            fTotal < FAST_MIN_SAMPLES -> Verdict.NORMAL   // 样本太薄不判，避免稀疏流量误报
            !baselineReady -> Verdict.NORMAL   // 基线未成型，先不判
            else -> {
                val fRate = fOk.toDouble() / fTotal
                val rateBreach = fRate < baselineRate - WARN_DROP
                val fAvg = if (fOk > 0) fMs / fOk else 0L
                val msBreach = fAvg > 0 && baselineMs > 0 &&
                    fAvg >= (baselineMs * WARN_MS_RATIO).coerceAtLeast(WARN_MS_FLOOR)
                if (rateBreach || msBreach) Verdict.WARN else Verdict.NORMAL
            }
        }
        row.verdict = verdict

        // 同一阵失败不会按每个上游样本反复要求切换。
        if (verdict == Verdict.WARN) warnStreak++ else warnStreak = 0
        val alert = outageNow || warnStreak >= ALERT_STREAK
        val request = alert && (lastSwitchRequest < 0L || now - lastSwitchRequest >= SWITCH_GAP_MS)
        if (request) lastSwitchRequest = now
        if (alert) {
            verdict = Verdict.ALERT
            row.verdict = verdict
        }
        lastVerdict = verdict

        display.addLast(row)
        if (archive.size >= SLOW_N) {
            val expired = archive[archive.size - SLOW_N]
            // 【vc119】只回减喂进过基线的行；预警批从未计入，过期时不能多减
            if (expired.inBaseline) {
                slowOk -= expired.ok
                slowFail -= expired.fail
                slowMs -= expired.avgMs * expired.ok
            }
        }
        // 【vc119·基线防吸收】预警批（WARN/ALERT）不喂基线：持续干扰期间基线冻结，
        // 干扰样本进不了 600 批滚动窗，预警线不再被慢慢抬高；正常批照常喂养。
        if (verdict == Verdict.NORMAL) {
            slowOk += row.ok
            slowFail += row.fail
            slowMs += row.avgMs * row.ok
            row.inBaseline = true
        }
        archive.addLast(row)
        while (display.size > DISPLAY_N) display.removeFirst()
        while (archive.size > ARCHIVE_N) archive.removeFirst()

        // 突然全失败时立即取消弱网挡。持续偏离但仍有成功样本时才积累渐变证据。
        when {
            outageNow || ok == 0 -> {
                weakStreak = 0
                weakOkStreak = 0
                if (weakOn) setWeakNet(false)
            }
            verdict == Verdict.WARN || verdict == Verdict.ALERT -> {
                weakOkStreak = 0
                weakStreak++
                if (!weakOn && weakStreak == WEAKNET_ON_STREAK) setWeakNet(true)
            }
            else -> {
                weakOkStreak++
                weakStreak = 0
                if (weakOn && weakOkStreak >= WEAKNET_OFF_OK) setWeakNet(false)
            }
        }
        if (weakOn && now - weakOnAt >= WEAKNET_MAX_ON_MS) setWeakNet(false)
        return when {
            !request -> null
            outageNow -> "近期多批上游尝试均失败"
            else -> "连续多批偏离基线"
        }
    }

    /**
     * 【vc119·升慢降快】基线抬升限速：向上每分钟最多抬 BASELINE_RISE_PER_MIN ms，
     * 向下回落立即生效（抬升上限同步下移，不给锯齿式抬线留空间）。
     * 持续干扰即使混进零星正常批，也抬不动这条线；真实网络变差仍能缓慢反映。
     */
    private fun limitBaselineRise(rawMs: Long, now: Long): Long {
        if (baselineCapMs <= 0.0 || capAt <= 0L) {
            baselineCapMs = rawMs.toDouble()
            capAt = now
            return rawMs
        }
        if (rawMs.toDouble() <= baselineCapMs) {
            baselineCapMs = rawMs.toDouble()
            capAt = now
            return rawMs
        }
        baselineCapMs = (baselineCapMs + (now - capAt) / 60_000.0 * BASELINE_RISE_PER_MIN)
            .coerceAtMost(rawMs.toDouble())
        capAt = now
        return baselineCapMs.toLong()
    }

    @Synchronized
    fun resetWeakNet() {
        weakStreak = 0
        weakOkStreak = 0
        if (weakOn) {
            weakOn = false
            weakOnAt = 0L
            try { EngineBridge.engineWeakNetMode(0) } catch (_: Throwable) {}
            SafeLogger.i("watch", "弱网挡已复位")
        }
    }

    /** 【1.9批·弱网挡】开关切换：写引擎开关 + 打状态变化日志（状态机内部调用） */
    private fun setWeakNet(on: Boolean) {
        weakOn = on
        // 【修复批】记录开启时刻，供硬超时兜底
        weakOnAt = if (on) SystemClock.elapsedRealtime() else 0L
        try {
            EngineBridge.engineWeakNetMode(if (on) 1 else 0)
        } catch (_: Throwable) {}
        if (on) {
            SafeLogger.w("watch", "弱网挡开启：连续${WEAKNET_ON_STREAK}行渐变劣化——pathWatch 重建动作改为只记录（突变时立即让路）")
        } else {
            SafeLogger.i("watch", "弱网挡关闭")
        }
    }

    // ---- UI 取数 ----
    fun displayRows(): List<Row> = synchronized(this) { display.toList() }

    /**
     * 【第十八批】UI 平滑取数：每行取尾随 SMOOTH_N 行的聚合。
     * 稀疏流量下（一秒一两条查询）波形与色块平滑渐变，
     * 空闲段也被前文流量填平，不再断线和闪烁。
     */
    fun smoothedRows(): List<Row> = synchronized(this) {
        val src = display.toList()
        val out = ArrayList<Row>(src.size)
        for (i in src.indices) {
            val from = (i - SMOOTH_N + 1).coerceAtLeast(0)
            var ok = 0L; var fail = 0L; var ms = 0L
            for (j in from..i) {
                ok += src[j].ok; fail += src[j].fail
                ms += src[j].avgMs * src[j].ok
            }
            val avg = if (ok > 0) ms / ok else 0L
            val r = Row(src[i].ts, ok.toInt(), fail.toInt(), avg)
            r.verdict = src[i].verdict
            r.thMs = src[i].thMs
            out.add(r)
        }
        out
    }

    fun archiveRows(): List<Row> = synchronized(this) { archive.toList() }

    // ---- 第二十批：监测页顶部数值行取数 ----

    /** 目前ms：最近一行有流量的平均延迟（即时值；空闲返回0） */
    fun currentMs(): Long = synchronized(this) {
        archive.lastOrNull()?.avgMs ?: 0L
    }

    /** 延迟ms：快窗（最近10批）平均延迟；无流量返回0 */
    fun fastAvgMs(): Long = synchronized(this) {
        var ok = 0L; var ms = 0L
        // 【v7 压温】环形直接遍历
        var i = display.size - 1
        var taken = 0
        while (i >= 0 && taken < FAST_N) {
            val r = display[i]; ok += r.ok; ms += r.avgMs * r.ok
            i--; taken++
        }
        if (ok > 0) ms / ok else 0L
    }

    /** 快窗（最近10批）成功率百分比；无流量返回100 */
    fun fastRatePct(): Int = synchronized(this) {
        var ok = 0L; var fail = 0L
        // 【v7 压温】环形直接遍历
        var i = display.size - 1
        var taken = 0
        while (i >= 0 && taken < FAST_N) {
            val r = display[i]; ok += r.ok; fail += r.fail
            i--; taken++
        }
        if (ok + fail > 0) (ok * 100 / (ok + fail)).toInt() else 100
    }

    /** 短窗口预警阈值：基线×3（下限300ms）；基线未成型返回0 */
    fun warnMsThreshold(): Long = synchronized(this) {
        if (baselineMs <= 0) 0L else (baselineMs * WARN_MS_RATIO).coerceAtLeast(WARN_MS_FLOOR)
    }

    /** 图表仅展示最近一小时各批次，按批次数降采样。 */
    fun chartRows(): List<Row> = synchronized(this) {
        val since = System.currentTimeMillis() - 3_600_000L
        val src = archive.filter { it.ts >= since }
        if (src.isEmpty()) return emptyList()
        if (src.size <= CHART_POINTS) return@chartRows src
        val out = ArrayList<Row>(CHART_POINTS)
        val step = src.size.toDouble() / CHART_POINTS
        for (b in 0 until CHART_POINTS) {
            val from = (b * step).toInt()
            val to = ((b + 1) * step).toInt().coerceIn(from + 1, src.size)
            var ok = 0L; var fail = 0L; var ms = 0L; var ts = 0L; var th = 0L
            var sawWarn = false; var sawAlert = false
            for (j in from until to) {
                ok += src[j].ok; fail += src[j].fail
                ms += src[j].avgMs * src[j].ok
                ts = src[j].ts
                // 【vc118】桶内取最新一条非零线值：线随基线缓慢移动，取尾即可
                if (src[j].thMs > 0) th = src[j].thMs
                when (src[j].verdict) {
                    Verdict.ALERT -> sawAlert = true
                    Verdict.WARN -> sawWarn = true
                    else -> {}
                }
            }
            val avg = if (ok > 0) ms / ok else 0L
            val r = Row(ts, ok.toInt(), fail.toInt(), avg)
            r.thMs = th
            r.verdict = when {
                sawAlert -> Verdict.ALERT
                sawWarn -> Verdict.WARN
                else -> Verdict.NORMAL
            }
            out.add(r)
        }
        out
    }

    fun baselineRatePct(): Int = (baselineRate * 100).toInt()
    fun baselineMsValue(): Long = baselineMs
    fun warnStreakValue(): Int = warnStreak
}
