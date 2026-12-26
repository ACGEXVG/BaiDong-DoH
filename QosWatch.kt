package com.baidongdoh.pioneer

import android.os.SystemClock

/**
 * QosWatch（白洞第一批新增）—— 被动延迟统计
 *
 * 【被动】只用真实查询的耗时和失败记账，不发探测包、不设定时器。
 * 【切路】当前首选上游的延迟中位数明显劣于别家（3 倍且绝对值超 300ms），
 *         或首选连续失败占多数时，建议切换。切换动作由 DohClient 执行。
 */
internal object QosWatch {

    private const val WINDOW = 24          // 每家上游保留最近 24 个样本
    private const val MIN_SAMPLES = 6      // 至少 6 个成功样本才参与比较
    private const val SWITCH_RATIO = 3L    // 别家中位数 × 3 仍优于当前才切
    private const val SWITCH_FLOOR_MS = 300L // 当前中位数至少 300ms 才值得切

    private class Stats {
        val ok = LongArray(WINDOW)
        val sorted = LongArray(WINDOW)
        var cachedMedian: Long? = null
        var okN = 0
        var okIdx = 0
        var lastOkAt = -1L
        val fail = LongArray(WINDOW) // 存样本时间戳，用于失败占比
        var failN = 0
        var failIdx = 0
    }

    private val stats = java.util.concurrent.ConcurrentHashMap<String, Stats>()

    private fun of(name: String): Stats = stats.getOrPut(name) { Stats() }

    fun recordOk(name: String, ms: Long) {
        val s = of(name)
        synchronized(s) {
            val now = SystemClock.elapsedRealtime()
            if (s.lastOkAt >= 0 && now - s.lastOkAt > 60_000L) {
                s.okN = 0
                s.okIdx = 0
            }
            s.cachedMedian = null
            s.lastOkAt = now
            s.ok[s.okIdx] = ms
            s.okIdx = (s.okIdx + 1) % WINDOW
            if (s.okN < WINDOW) s.okN++
            s.fail[s.failIdx] = 0L // 成功样本同时清失败窗
            s.failIdx = (s.failIdx + 1) % WINDOW
            if (s.failN < WINDOW) s.failN++
        }
    }

    fun recordFail(name: String) {
        val s = of(name)
        synchronized(s) {
            // 【修复批·单调钟】失败样本用 elapsedRealtime：墙钟回拨时
            // 「now - 60s」为负 → 全部样本都算「最近失败」→ 永远判定当前上游失败 → 反复切路
            s.fail[s.failIdx] = SystemClock.elapsedRealtime().coerceAtLeast(1L)
            s.failIdx = (s.failIdx + 1) % WINDOW
            if (s.failN < WINDOW) s.failN++
        }
    }

    /** 成功样本延迟中位数；样本不足返回 null */
    fun median(name: String): Long? {
        val s = of(name)
        synchronized(s) {
            if (s.okN < MIN_SAMPLES || SystemClock.elapsedRealtime() - s.lastOkAt > 60_000L) return null
            s.cachedMedian?.let { return it }
            // 仅新样本到达后重算。排序工作区在上游自己的锁内复用，保留原始环形顺序。
            val arr = s.sorted
            s.ok.copyInto(arr, endIndex = s.okN)
            java.util.Arrays.sort(arr, 0, s.okN)
            val mid = s.okN / 2
            val result = if (s.okN % 2 == 1) arr[mid] else (arr[mid - 1] + arr[mid]) / 2
            s.cachedMedian = result
            return result
        }
    }

    /** 最近窗口内失败占比（按时间戳是否在最近 60s 内计） */
    private fun recentFailCount(s: Stats, since: Long): Int {
        var n = 0
        for (i in 0 until s.failN) if (s.fail[i] != 0L && s.fail[i] >= since) n++
        return n
    }

    /**
     * 评估是否切路。返回建议的上游名（非 current），不切返回 null。
     * 只在真实查询路径上被调用，纯内存计算。
     */
    fun evaluate(current: String, all: List<String>): String? {
        val curMed = median(current)
        var bestName: String? = null
        var bestMed = Long.MAX_VALUE
        for (n in all) {
            if (n == current) continue
            val m = median(n) ?: continue
            if (m < bestMed) { bestMed = m; bestName = n }
        }
        val s = of(current)
        val failRecent = synchronized(s) {
            recentFailCount(s, SystemClock.elapsedRealtime() - 60_000L)
        }
        // 当前上游最近 60s 失败至少 4 次，且别家有像样样本 → 切
        if (failRecent >= 4 && bestName != null && bestMed < SWITCH_FLOOR_MS * 4) return bestName
        if (curMed == null || bestName == null) return null
        // 当前明显劣于别家 → 切
        if (curMed >= SWITCH_FLOOR_MS && bestMed * SWITCH_RATIO <= curMed) return bestName
        return null
    }

    /** 网络变更后旧延迟无意义，全部清零 */
    fun reset() {
        stats.clear()
    }
}
