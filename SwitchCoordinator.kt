package com.baidongdoh.pioneer

import android.os.SystemClock

/**
 * SwitchCoordinator（第二十一批新增）—— 切路协调器
 *
 * 【背景】03:30 Kazumi 卡顿期日志显示：QoS「tencent 劣化切 ali」→ 3 秒后 NetWatch
 *         「连续3行偏离基线，ali→tencent」→ QoS 又切回 ali——两个检测器各判各的，
 *         来回拨号，路线定不下来，用户看番断断续续。
 * 【做法】所有切路动作（QoS 被动检测、NetWatch 紧急切换）统一过这道闸：
 *   - 刚切完 GRACE_MS 内，任何一方都不许再切（给新路线留积累样本的时间）；
 *   - REVERSE_MS 内不许切回刚离开的那条路（旧路线的统计还没过期，最容易翻回去）。
 * 【被动】纯内存时间戳，不发探测包，零额外开销。
 */
internal object SwitchCoordinator {

    private const val GRACE_MS = 8_000L      // 刚切完 8s 内冻结一切切路
    private const val REVERSE_MS = 30_000L   // 30s 内不许切回刚离开的那条路

    @Volatile private var lastSwitchAt = 0L
    @Volatile private var lastFrom: String? = null
    @Volatile private var lastTo: String? = null

    /** 是否允许 from → to 的切路；不允许返回 false（调用方维持现路） */
    @Synchronized
    fun allow(from: String, to: String): Boolean {
        // 【修复批·单调钟】墙钟回拨会让「now - lastSwitchAt」为负 → 切路被永久冻结
        if (lastFrom == null) return true // 无切路记录时，不受开机前 8 秒或重置影响
        val now = SystemClock.elapsedRealtime()
        if (now - lastSwitchAt < GRACE_MS) return false
        if (to == lastFrom && from == lastTo && now - lastSwitchAt < REVERSE_MS) return false
        return true
    }

    /** 切路完成后记账 */
    @Synchronized
    fun note(from: String, to: String) {
        lastSwitchAt = SystemClock.elapsedRealtime()
        lastFrom = from
        lastTo = to
    }

    /** 换网后旧状态无意义 */
    @Synchronized
    fun reset() {
        lastSwitchAt = 0L
        lastFrom = null
        lastTo = null
    }
}
