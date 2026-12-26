package com.baidongdoh.pioneer

/**
 * 【vc122】RTT 统计：被动聚合已经流出的数据，零新唤醒、零外发、固定内存上限。
 * 数据源（全部为既有通道，本类不发起任何网络活动）：
 * ① 台账行（ProtectBridge L 通道，引擎侧已限速抽样）：connMs=成功建连耗时；
 *    关闭=上游连不上=目标被掐信号；SNI 只保留引擎脱敏后的哈希。
 * ② TCP统计行：建连OK/失败/RST 累计值差分 → 分钟环（精确值，用于时间相关性）。
 * ③ DoH 查询→应答耗时（DohClient 成功路径现成的 elapsed）。
 * 展示：监测页第三张图（RttView 画分钟级 p50/p95 曲线）＋图内摘要行。
 * 脱敏：SNI/IP 只出现引擎已脱敏的哈希，本类不接触、不落盘、不外发任何明文。
 */
object RttStats {

    // ---- 固定直方图：0..999ms 每 50ms 一桶（20 桶），1000..7999ms 每 500ms 一桶（14 桶），溢出 1 桶 ----
    private const val LIN_BUCKETS = 20
    private const val LOG_BUCKETS = 14
    private const val BUCKETS = LIN_BUCKETS + LOG_BUCKETS + 1

    class Hist {
        private val counts = IntArray(BUCKETS)
        private var n = 0L
        private var sum = 0L

        fun add(ms: Long) {
            val m = ms.coerceAtLeast(0L)
            val idx = when {
                m < 1000L -> (m / 50L).toInt()
                m < 8000L -> LIN_BUCKETS + ((m - 1000L) / 500L).toInt()
                else -> BUCKETS - 1
            }
            counts[idx]++
            n++
            sum += m
        }

        fun count(): Long = n
        fun totalMs(): Long = sum

        /** 最近邻秩＋桶内线性插值；无样本返回 0 */
        fun percentile(f: Double): Long {
            if (n == 0L) return 0L
            val target = (f * n).toLong().coerceIn(1L, n)
            var acc = 0L
            for (i in 0 until BUCKETS) {
                val c = counts[i].toLong()
                if (acc + c >= target) {
                    val lo = bucketLo(i)
                    val hi = bucketHi(i)
                    val frac = if (c <= 1L) 0.0 else (target - acc - 1).toDouble() / (c - 1)
                    return (lo + (hi - lo) * frac).toLong()
                }
                acc += c
            }
            return 0L
        }

        private fun bucketLo(i: Int): Long =
            if (i < LIN_BUCKETS) i * 50L else 1000L + (i - LIN_BUCKETS) * 500L

        private fun bucketHi(i: Int): Long =
            if (i < LIN_BUCKETS) (i + 1) * 50L - 1
            else if (i < LIN_BUCKETS + LOG_BUCKETS) 1000L + (i - LIN_BUCKETS + 1) * 500L - 1
            else Long.MAX_VALUE / 2
    }

    /** 按 SNI 哈希分桶：成功建连 RTT 分布 + 被掐/复位计数（正常流 vs 被掐目标流对照的载体） */
    class SniStat {
        val ok = Hist()
        var fail = 0L   // 关闭=上游连不上
        var rst = 0L    // 关闭=对端复位/读中断（复位）
    }

    /** 分钟桶：RTT 与 RST/失败的时间相关性（最近 60 分钟环形覆盖） */
    class Minute {
        var min = 0L      // epoch 分钟
        var okN = 0L      // 建连成功（TCP统计差分，精确）
        var failN = 0L    // 建连失败（TCP统计差分，精确）
        var rstN = 0L     // RST（TCP统计差分，精确）
        var msSum = 0L    // 台账 connMs 样本和（抽样）
        var msCnt = 0L    // 台账 connMs 样本数
        var dohN = 0L     // DoH 成功应答数
        var dohSum = 0L   // DoH 耗时和
        fun reset(m: Long) {
            min = m; okN = 0L; failN = 0L; rstN = 0L
            msSum = 0L; msCnt = 0L; dohN = 0L; dohSum = 0L
        }
    }

    private val globalOk = Hist()
    private val dohOk = Hist()
    private var dohFail = 0L
    private val sni = LinkedHashMap<String, SniStat>(SNI_MAX, 0.75f, true)
    // 按目的 IP 哈希分桶（引擎台账只出脱敏哈希，IPv4 段前缀不可还原；
    // 逐目标哈希分桶同样支撑「分目标看分布」，如需真 /16 段聚合须改引擎另批拍板）
    private val dst = LinkedHashMap<String, SniStat>(SNI_MAX, 0.75f, true)
    private val ring = Array(RING_MIN) { Minute() }
    // TCP统计 累计值上一次读数（差分用；引擎重启回退时丢弃当次差分）
    private var lastOk = -1L
    private var lastFail = -1L
    private var lastRst = -1L

    private const val SNI_MAX = 16
    private const val RING_MIN = 60

    @Synchronized private fun curMinute(): Minute {
        val m = System.currentTimeMillis() / 60_000L
        val slot = ring[(m % RING_MIN).toInt()]
        if (slot.min != m) slot.reset(m)
        return slot
    }

    @Synchronized private fun sniBucket(key: String): SniStat {
        val b = sni.getOrPut(key) { SniStat() }
        if (sni.size > SNI_MAX) sni.remove(sni.keys.first())
        return b
    }

    @Synchronized private fun dstBucket(key: String): SniStat {
        val b = dst.getOrPut(key) { SniStat() }
        if (dst.size > SNI_MAX) dst.remove(dst.keys.first())
        return b
    }

    /** 台账行喂入口：ProtectBridge L 通道在抽样过滤之前调用，两个前缀都认 */
    @Synchronized fun ingest(msg: String) {
        if (msg.contains("connMs=") && (msg.contains("[台账]"))) {
            val connMs = Regex("connMs=(\\d+)").find(msg)?.groupValues?.get(1)?.toLongOrNull() ?: 0L
            val close = Regex("关闭=(\\S+)").find(msg)?.groupValues?.get(1) ?: ""
            val sniHash = Regex("SNI=\\[d:([a-f0-9]+)\\]").find(msg)?.groupValues?.get(1)
            val dstHash = Regex("目的=\\[i:([a-f0-9]+)\\]").find(msg)?.groupValues?.get(1)
            if (connMs > 0L) {
                globalOk.add(connMs)
                val m = curMinute()
                m.msSum += connMs
                m.msCnt++
                if (sniHash != null) sniBucket(sniHash).ok.add(connMs)
                if (dstHash != null) dstBucket(dstHash).ok.add(connMs)
            }
            if (close == "上游连不上") {
                if (sniHash != null) sniBucket(sniHash).fail++
                if (dstHash != null) dstBucket(dstHash).fail++
            } else if (close.contains("复位")) {
                if (sniHash != null) sniBucket(sniHash).rst++
                if (dstHash != null) dstBucket(dstHash).rst++
            }
        } else if (msg.contains("TCP统计：")) {
            val ok = Regex("建连OK(\\d+)").find(msg)?.groupValues?.get(1)?.toLongOrNull()
            val fail = Regex(" 失败(\\d+)").find(msg)?.groupValues?.get(1)?.toLongOrNull()
            val rst = Regex(" RST(\\d+)").find(msg)?.groupValues?.get(1)?.toLongOrNull()
            val m = curMinute()
            // 差分入分钟桶；累计值回退（引擎重启）只重置基准，不记负数
            if (ok != null) { if (lastOk in 0 until ok) m.okN += ok - lastOk; lastOk = ok }
            if (fail != null) { if (lastFail in 0 until fail) m.failN += fail - lastFail; lastFail = fail }
            if (rst != null) { if (lastRst in 0 until rst) m.rstN += rst - lastRst; lastRst = rst }
        }
    }

    /** DoH 查询→应答耗时（成功路径；DohClient 调用） */
    @Synchronized fun recordDoh(elapsedMs: Long) {
        if (elapsedMs <= 0L) return
        dohOk.add(elapsedMs)
        val m = curMinute()
        m.dohN++
        m.dohSum += elapsedMs
    }

    /** DoH 失败（上游 SERVFAIL / 请求异常；DohClient 调用） */
    @Synchronized fun recordDohFail() {
        dohFail++
    }

    class MinuteSnapshot(
        val min: Long, val okN: Long, val failN: Long, val rstN: Long,
        val meanMs: Long,      // 本分钟建连 RTT 均值（台账抽样；0=无样本）
        val dohAvg: Long       // 本分钟 DoH 平均耗时（0=无样本）
    )

    /** 分钟环快照（按时间升序，只含有时段），供 RttView 画时间相关性曲线 */
    @Synchronized fun minuteSeries(): List<MinuteSnapshot> {
        val now = System.currentTimeMillis() / 60_000L
        return ring.filter { it.min > 0L && it.min > now - RING_MIN }
            .sortedBy { it.min }
            .map { MinuteSnapshot(
                it.min, it.okN, it.failN, it.rstN,
                if (it.msCnt > 0L) it.msSum / it.msCnt else 0L,
                if (it.dohN > 0L) it.dohSum / it.dohN else 0L
            ) }
    }

    @Synchronized fun summary(): String {
        val p50 = globalOk.percentile(0.50)
        val p95 = globalOk.percentile(0.95)
        val p99 = globalOk.percentile(0.99)
        val worst = sni.entries.maxByOrNull { it.value.fail }
        val dohP50 = dohOk.percentile(0.50)
        val sb = StringBuilder()
        sb.append("建连 p50=${p50}ms p95=${p95}ms p99=${p99}ms n=${globalOk.count()}")
        if (worst != null && worst.value.fail > 0L)
            sb.append("｜被掐最多 d:${worst.key} fail=${worst.value.fail} ok=${worst.value.ok.count()}")
        if (dohP50 > 0L) sb.append("｜DoH p50=${dohP50}ms n=${dohOk.count()}")
        if (dohFail > 0L) sb.append(" 失败${dohFail}")
        // 双峰/阶跃迹象：p95 显著高于 p50（>4 倍）且样本足够，提示分布分层的可能
        if (globalOk.count() >= 30L && p50 > 0L && p95 >= p50 * 4)
            sb.append("｜分布呈分层迹象（p95≥4×p50）")
        return sb.toString()
    }

    /** 换网/隧道重启时清空分钟环与差分基准，避免旧网样本混入新网曲线 */
    @Synchronized fun resetOnNetworkChange() {
        lastOk = -1L; lastFail = -1L; lastRst = -1L
        for (m in ring) m.reset(0L)
    }
}
