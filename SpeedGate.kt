package com.baidongdoh.pioneer

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.os.SystemClock
import java.net.InetAddress
import java.net.InetSocketAddress

/**
 * 三路径不限速高速传输加速机制
 *
 * 按 DNS 查询活跃度自动分配 3 个「不限速」名额：
 * - 每个 UID 的 DNS 查询按 60 秒窗口计数，当前窗口 + 上一窗口 = 活跃度
 * - 每次窗口轮换，活跃度前三的 UID 自动进入不限速白名单（DNS/UDP/TCP 三条路径全速）
 * - 白名单外 UID 走默认宽松桶（令牌桶：300 容量、每分钟补 300），桶空直接丢查询不排队
 * - 活跃度纯本机自统计，不申请任何系统权限，数据不出设备
 * - UID 解析失败（旧系统/内核查询失败）一律放行，宁放勿错
 *
 * 【v5 归属修复】
 * - UID 解析开放为 lookupUid()，TCP 日志路径经 labelFor() 直接调用
 *   （此前 TcpRelay.appNameResolver 从未被注入，连接日志恒显「未知应用」——不是内核查不到，是压根没查）
 * - 新增 appLabel(uid)：仅返回识别状态
 * - 新增一次性诊断：首次解析成功 / 连续失败都会打一条日志，
 *   装机跑一眼即可确认这台机器上 getConnectionOwnerUid 到底通不通
 */
internal object SpeedGate {

    private const val WINDOW_MS = 60_000L
    private const val SLOTS = 3                     // 不限速名额
    // 【修复批·限流黑洞】默认桶扩容 300→1200、回填 5/秒→40/秒（对齐正式版 v12 批口径）：
    // 原口径下 App 启动突发（CDN 域名逐个解析＋失败重试）几百条就能把桶打空，
    // 而回填 5/秒远低于突发速率——桶一旦打空，该 App 的 DNS 永久处于被丢状态。
    private const val BUCKET_CAPACITY = 1200.0      // 默认桶容量（突发上限）
    private const val REFILL_PER_MS = 40.0 / 1000.0 // 每毫秒补 0.04 个＝每秒 40 个
    private const val BUCKET_MAX = 1024             // 账本上限，超出整体清空
    // 【修复批·防永久卡死】同一 UID 连续被拒达阈值 → 临时豁免一段时间，
    // 防「桶打空 → 一直追不上 → 该 App 永远解析不了」的活锁
    private const val AUTO_WHITELIST_THRESHOLD = 50
    private const val AUTO_WHITELIST_MS = 120_000L
    private const val UID_CACHE_MAX = 4096          // 【第七批·降温】原 1024
    private const val FAIL_CACHE_MS = 30_000L       // 【第七批·降温】失败结果短 TTL
    private const val FAIL_CACHE_MAX = 2048

    private var cm: ConnectivityManager? = null

    // 端口 → UID 解析缓存（临时端口短时间内归属不变）
    private val uidCache = HashMap<String, Int>()

    // 【第七批·降温】失败结果短 TTL 缓存：解析不到的系统/旧内核不再每包重查 Binder
    private val failCache = HashMap<String, Long>()   // key → expireAt(elapsedRealtime)

    // 【修复批·单调钟】窗口轮换一律用 elapsedRealtime：墙钟被 NTP 回拨时
    // 「now - epochStart」恒为负 → 窗口永不轮换 → 白名单永不更新 → 限流口径锁死
    private var epochStart = 0L
    private var cur = HashMap<Int, Long>()   // 当前窗口活跃计数
    private var prev = HashMap<Int, Long>()  // 上一窗口活跃计数
    @Volatile private var unlimited: Set<Int> = emptySet()
    // 【修复批】连续被拒计数与临时豁免表（uid → 豁免到期时刻，elapsedRealtime）
    private val deniedCount = HashMap<Int, Int>()
    private val autoExempt = HashMap<Int, Long>()

    // 【第十三批】是否已完成首次轮换：进程启动后第一个 60s 窗口白名单尚未建立，
    // 12-07 日志实锤——引擎重启后重度 UID（抖音）烧完 300 桶即被静默丢 DNS，
    // 评论区转圈。首次轮换前只记账不限流（宁放勿错，与 UID 解析失败放行同款哲学）。
    @Volatile private var rotatedOnce = false
    private val deniedLogged = HashSet<Int>()

    // 默认桶账本：UID → (剩余令牌, 上次补充时刻)
    private val buckets = HashMap<Int, Pair<Double, Long>>()

    // 【v2】诊断：首次成功 / 失败计数（1 次与 20 次各打一条，不刷屏）
    @Volatile private var diagOkLogged = false
    private var diagFailCount = 0

    fun init(ctx: Context) {
        if (cm == null) {
            cm = try {
                ctx.getSystemService(ConnectivityManager::class.java)
            } catch (_: Throwable) { null }
        }
        if (epochStart == 0L) epochStart = SystemClock.elapsedRealtime()
    }

    /**
     * 【v5】TCP 连接归属查询：UID 解析成功→仅返回识别状态；失败→null（日志回落「未知应用」）。
     * 由 TcpRelay 直接调用，不再走函数类型属性赋值（Qamar 编译器对该写法报类型不匹配）
     */
    fun labelFor(proto: Int, srcIp: ByteArray, srcPort: Int, dstIp: ByteArray, dstPort: Int): String? {
        return try {
            val uid = lookupUid(proto, srcIp, srcPort, dstIp, dstPort)
            if (uid >= 0) appLabel(uid) else null
        } catch (_: Throwable) { null }
    }

    /**
     * DNS 查询入口（必须在 DNS 工作线程调用，勿放 TUN 读线程）：
     * 记录活跃度并做默认桶限流。返回 false＝该 UID 桶空，调用方静默丢弃。
     */
    fun checkDns(srcIp: ByteArray, srcPort: Int, dstIp: ByteArray, dstPort: Int): Boolean {
        val uid = lookupUid(17, srcIp, srcPort, dstIp, dstPort)
        if (uid < 0) return true
        // 【修复批·单调钟】窗口/桶的补全都用 elapsedRealtime，墙钟回拨不会把桶永久冻结
        val now = SystemClock.elapsedRealtime()
        synchronized(this) {
            if (now - epochStart >= WINDOW_MS) rotateLocked(now)
            cur[uid] = (cur[uid] ?: 0L) + 1
            if (uid in unlimited) return true
            // 【第十三批】首次轮换前白名单未建立，不限流只记账
            if (!rotatedOnce) return true
            // 【修复批·防永久卡死】临时豁免期内直接放行
            autoExempt[uid]?.let { if (now < it) return true else autoExempt.remove(uid) }
            val b = buckets[uid]
            val tokens = if (b == null) BUCKET_CAPACITY
                else minOf(BUCKET_CAPACITY, b.first + (now - b.second) * REFILL_PER_MS)
            if (tokens < 1.0) {
                buckets[uid] = Pair(tokens, now)
                // 【修复批】连续被拒计数：达阈值临时豁免，防该 UID 永久卡死
                val denied = (deniedCount[uid] ?: 0) + 1
                deniedCount[uid] = denied
                if (denied >= AUTO_WHITELIST_THRESHOLD) {
                    deniedCount.remove(uid)
                    autoExempt[uid] = now + AUTO_WHITELIST_MS
                    SafeLogger.w(
                        "gate",
                        "同一应用连续被拒 ${denied} 次，临时豁免 ${AUTO_WHITELIST_MS / 1000}s（防该应用永久解析不了）"
                    )
                    return true
                }
                if (uid !in deniedLogged) {
                    deniedLogged.add(uid)
                    SafeLogger.i("gate", "应用默认桶已空，限流中（豁免应用数 ${unlimited.size}）")
                }
                return false
            }
            deniedCount.remove(uid)
            buckets[uid] = Pair(tokens - 1.0, now)
            if (buckets.size > BUCKET_MAX) buckets.clear()
            return true
        }
    }

    fun isUnlimited(uid: Int): Boolean = synchronized(this) { uid in unlimited }

    /** 当前白名单快照，供日志或界面展示 */
    fun snapshot(): Set<Int> = synchronized(this) { unlimited }

    /**
     * 【v2】UID 解析（内核查询，DNS 与 TCP 日志共用）。
     * 【第七批·降温】成功缓存上限 4096；失败结果写 30 秒 TTL 的 failCache，
     * 解析不到的系统/旧内核不再每个 DNS 包重打一次 Binder 内核查询。
     * 返回 -1＝解析失败（旧系统/异常/查不到），调用方自行放行。
     */
    fun lookupUid(proto: Int, srcIp: ByteArray, srcPort: Int, dstIp: ByteArray, dstPort: Int): Int {
        val manager = cm ?: return -1
        if (Build.VERSION.SDK_INT < 29) return -1
        val sb = StringBuilder(40)
        sb.append(proto).append(':')
        for (b in srcIp) sb.append(b.toInt() and 0xFF).append('.')
        sb.append(':').append(srcPort)
        val key = sb.toString()

        val now = SystemClock.elapsedRealtime()
        synchronized(uidCache) {
            uidCache[key]?.let { return it }
            val failAt = failCache[key]
            if (failAt != null) {
                if (now < failAt) return -1
                failCache.remove(key)
            }
        }

        var uid = -1
        var err: Throwable? = null
        try {
            val local = InetSocketAddress(InetAddress.getByAddress(srcIp), srcPort)
            val remote = InetSocketAddress(InetAddress.getByAddress(dstIp), dstPort)
            uid = manager.getConnectionOwnerUid(proto, local, remote)
        } catch (t: Throwable) { err = t }

        if (uid >= 0) {
            if (!diagOkLogged) {
                diagOkLogged = true
                SafeLogger.i("gate", "UID解析可用（getConnectionOwnerUid）")
            }
            synchronized(uidCache) {
                if (uidCache.size > UID_CACHE_MAX) uidCache.clear()
                uidCache[key] = uid
            }
            diagFailCount = 0   // 【v10】成功即清零：告警口径改为「连续失败」
        } else {
            synchronized(uidCache) {
                if (failCache.size > FAIL_CACHE_MAX) failCache.clear()
                failCache[key] = now + FAIL_CACHE_MS
            }
            diagFailCount++
            // 【v10】连续失败达 10 次才告警一次（单次失败多为瞬态，逐条刷屏无益；
            // 全部放行是安全的 fail-open，逻辑不变）
            if (diagFailCount == 10) {
                val why = err?.let { "异常 ${it.javaClass.simpleName}" } ?: "返回-1"
                SafeLogger.i("gate", "UID解析连续失败 $diagFailCount 次（$why）；白名单将为空、全部放行（本告警本次会话仅此一条）")
            }
        }
        return uid
    }

    /** 仅保留归属是否可得，避免把包名、应用名和 UID 写入诊断日志。 */
    fun appLabel(uid: Int): String? = if (uid >= 0) "已识别" else null

    private fun rotateLocked(now: Long) {
        prev = cur
        cur = HashMap()
        epochStart = now
        rotatedOnce = true   // 【第十三批】首次轮换后白名单已建立，恢复默认桶限流
        deniedLogged.clear()
        // 【修复批】窗口轮换清空连续被拒计数（每个窗口重新起算）
        deniedCount.clear()
        unlimited = prev.entries
            .filter { it.key >= 0 }
            .sortedByDescending { it.value }
            .take(SLOTS)
            .map { it.key }
            .toSet()
        if (unlimited.isNotEmpty()) {
            SafeLogger.i("gate", "白名单已轮换，当前 ${unlimited.size} 个名额在用")
        }
    }
}
