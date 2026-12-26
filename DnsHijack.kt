package com.baidongdoh.pioneer

import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.RejectedExecutionException
import android.os.SystemClock

internal class DnsHijack(private val writeBack: (ByteArray) -> Unit) {

    // 【修复批·水位记账】池满拒绝的节流日志（每 30 秒最多一条）
    private val poolFullLogged = java.util.concurrent.atomic.AtomicLong(0)
    @Volatile private var lastPoolFullLogAt = 0L
    // 【修复批·水位日志】有流量时每 10 秒落一条 DNS 水位行，便于装机核对
    private val lastStatAt = java.util.concurrent.atomic.AtomicLong(-1L)

    /**
     * 【修复批·DNS 池扩容】原 4 线程 + 256 队列：
     * 上游一旦变慢，单个解析任务从 100ms 涨到数秒，池吞吐从 ~40 QPS 掉到 ~0.5 QPS，
     * 256 的队列几分钟填满，此后所有新 DNS 走拒绝策略被静默丢弃——DNS 全瘫＝整机断网。
     * 现改为：核心 8 / 上限 16 / 队列 1024。核心线程平时只 8 个（不额外增温），
     * 队列打满才临时扩到 16。
     */
    private val pool = ThreadPoolExecutor(
        8, 16, 30L, TimeUnit.SECONDS,
        ArrayBlockingQueue(1024),
        { r -> Thread(r, "dns").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy()
    )

    fun close() {
        pool.shutdownNow()
    }

    fun onPacket(packet: ByteArray, ipHdrLen: Int, srcIp: ByteArray, dstIp: ByteArray, isV6: Boolean) {
        if (packet.size < ipHdrLen + 8) return
        val sport = Net.getShort(packet, ipHdrLen)
        val dport = Net.getShort(packet, ipHdrLen + 2)
        if (dport != 53) return
        val udpLen = Net.getShort(packet, ipHdrLen + 4)
        val dnsLen = udpLen - 8
        if (dnsLen < 12 || ipHdrLen + 8 + dnsLen > packet.size) return
        if ((packet[ipHdrLen + 8 + 2].toInt() and 0x80) != 0) return
        Stats.queries.incrementAndGet()
        val query = packet.copyOfRange(ipHdrLen + 8, ipHdrLen + 8 + dnsLen)
        val receivedAt = SystemClock.elapsedRealtime()
        fun reply(answer: ByteArray?) {
            if (pool.isShutdown) return
            val dns = answer ?: buildServfail(query) ?: return
            buildResponse(srcIp, sport, dstIp, dns, query, isV6)?.let { writeBack(it) }
        }
        val task = Runnable {
            try {
                if (pool.isShutdown) return@Runnable
                // 已在队列内用尽预算的请求不再执行系统 UID 查询或访问上游。
                if (SystemClock.elapsedRealtime() - receivedAt >= DohClient.RESOLVE_BUDGET_MS) {
                    Stats.failures.incrementAndGet()
                    reply(null)
                    return@Runnable
                }
                if (!SpeedGate.checkDns(srcIp, sport, dstIp, 53)) {
                    Stats.dropsRateLimit.incrementAndGet()
                    reply(null)
                    return@Runnable
                }
                // 解析预算从收到包开始。积压请求过期后不再挤占新网络。
                val resp = DohClient.resolve(query, receivedAt)
                if (pool.isShutdown) return@Runnable
                if (resp == null) Stats.failures.incrementAndGet()
                else Stats.answered.incrementAndGet()
                reply(resp)
            } catch (e: Exception) {
                if (!pool.isShutdown) {
                    Stats.failures.incrementAndGet()
                    SafeLogger.w("dns", "本地处理异常 ${e.javaClass.simpleName}")
                    reply(null)
                }
            } finally {
                val now = SystemClock.elapsedRealtime()
                val before = lastStatAt.get()
                if (!pool.isShutdown && (before < 0 || now - before >= 10_000L) &&
                    lastStatAt.compareAndSet(before, now)) logWatermark(now)
            }
        }
        try {
            pool.execute(task)
        } catch (_: RejectedExecutionException) {
            if (pool.isShutdown) return
            Stats.dropsPoolFull.incrementAndGet()
            poolFullLogged.incrementAndGet()
            // 读线程只构造并入队本地答复，不在此做 UID 查询或任何网络 I/O。
            reply(null)
        }
    }

    /**
     * 【修复批·水位日志】DNS 侧水位一行：队列深度/活动线程/丢弃分项/桶状态。
     * 装机判读：队列长期 > 800 ＝解析池濒临饱和；dropsRateLimit 持续增长 ＝限流在掐流量；
     * dropsPoolFull 增长表示队列已满，回退本地 SERVFAIL。
     */
    private fun logWatermark(now: Long) {
        try {
            val depth = pool.queue.size
            val active = pool.activeCount
            val full = poolFullLogged.get()
            // 【v3.6.8 P0-10】每 10 秒必打一行水位（有查询才进这里，空闲零唤醒）：
            // 原实现只在池满/队列深时打，正常流量下 DNS 完全不可见——断网时无法区分
            // 「查询没进来」「DoH 全挂」「回包写不回」。现在每行都带全量计数。
            SafeLogger.i(
                "dns",
                "DNS 水位：查询=${Stats.queries.get()} 应答=${Stats.answered.get()} 失败=${Stats.failures.get()} " +
                    "池满拒绝=${Stats.dropsPoolFull.get()} 限流拒绝=${Stats.dropsRateLimit.get()} " +
                    "队列深度=$depth 活动线程=$active ${DohClient.failureSummary()}"
            )
            if (full > 0 && now - lastPoolFullLogAt > 30_000L) {
                lastPoolFullLogAt = now
                poolFullLogged.set(0)
                SafeLogger.e(
                    "dns",
                    "DNS 池饱和：队列深度=$depth 活动线程=$active 池满拒绝累计=${Stats.dropsPoolFull.get()} " +
                        "限流拒绝累计=${Stats.dropsRateLimit.get()} 查询=${Stats.queries.get()} " +
                        "应答=${Stats.answered.get()} 失败=${Stats.failures.get()}"
                )
            } else if (depth > 800) {
                SafeLogger.w("dns", "DNS 队列深度偏高：$depth（活动线程 $active）")
            }
        } catch (_: Throwable) {}
    }

    private fun buildServfail(query: ByteArray): ByteArray? {
        if (query.size < 12) return null
        if (Net.getShort(query, 4) != 1) return null
        val end = questionEnd(query) ?: return null
        if (end > 271) return null
        val out = query.copyOf(end)
        out[2] = ((query[2].toInt() and 0x79) or 0x80).toByte()
        out[3] = ((query[3].toInt() and 0x10) or 0x82).toByte()
        out.fill(0, 6, 12)
        return out
    }

    private fun buildResponse(
        srcIp: ByteArray, sport: Int, dstIp: ByteArray, dns: ByteArray, query: ByteArray, isV6: Boolean
    ): ByteArray? {
        val ipLen = if (isV6) 40 else 20
        if (ipLen + 8 + dns.size > currentTunMtu()) {
            return buildTruncated(srcIp, sport, dstIp, dns, query, isV6)
        }
        return buildUdpIpPacket(srcIp, sport, dstIp, isV6, dns, query)
    }

    /** 统一构造 IPv4/v6 + UDP 回包，事务 ID 重写为 query 的 */
    private fun buildUdpIpPacket(
        srcIp: ByteArray, sport: Int, dstIp: ByteArray, isV6: Boolean,
        dns: ByteArray, query: ByteArray
    ): ByteArray {
        val udpLen = 8 + dns.size
        val ipLen = if (isV6) 40 else 20
        val out = ByteArray(ipLen + udpLen)
        Net.putShort(out, ipLen, 53)
        Net.putShort(out, ipLen + 2, sport)
        Net.putShort(out, ipLen + 4, udpLen)
        System.arraycopy(dns, 0, out, ipLen + 8, dns.size)
        if (query.size >= 2) {
            out[ipLen + 8] = query[0]
            out[ipLen + 9] = query[1]
        }
        if (isV6) {
            out[0] = 0x60
            Net.putShort(out, 4, udpLen)
            out[6] = 17
            out[7] = 64
            System.arraycopy(dstIp, 0, out, 8, 16)
            System.arraycopy(srcIp, 0, out, 24, 16)
            Net.fillUdpChecksum(dstIp, srcIp, out, ipLen, udpLen, 17)
        } else {
            out[0] = 0x45
            Net.putShort(out, 2, ipLen + udpLen)
            Net.putShort(out, 6, 0x4000)
            out[8] = 64
            out[9] = 17
            System.arraycopy(dstIp, 0, out, 12, 4)
            System.arraycopy(srcIp, 0, out, 16, 4)
            Net.fillChecksum(out, 10, 0, 20)
            Net.fillUdpChecksum(dstIp, srcIp, out, ipLen, udpLen, 17)
        }
        return out
    }

    /** 截断响应：保留头部+问题段，TC=1，AN/NS/AR 清零 */
    private fun buildTruncated(
        srcIp: ByteArray, sport: Int, dstIp: ByteArray, dns: ByteArray, query: ByteArray, isV6: Boolean
    ): ByteArray? {
        val fallback = buildServfail(query)?.let { buildUdpIpPacket(srcIp, sport, dstIp, isV6, it, query) }
        if (dns.size < 12) return fallback
        val qEnd = questionEnd(dns) ?: return fallback
        val tc = dns.copyOfRange(0, qEnd)
        tc[2] = (tc[2].toInt() or 0x02).toByte()
        tc[3] = (tc[3].toInt() and 0x80).toByte()
        tc[6] = 0; tc[7] = 0; tc[8] = 0; tc[9] = 0; tc[10] = 0; tc[11] = 0
        return buildUdpIpPacket(srcIp, sport, dstIp, isV6, tc, query)
    }

    private fun questionEnd(msg: ByteArray): Int? {
        if (msg.size < 12) return null
        val qd = ((msg[4].toInt() and 0xFF) shl 8) or (msg[5].toInt() and 0xFF)
        var off = 12
        var safety = 0
        for (i in 0 until qd) {
            if (++safety > 32) return null
            while (off < msg.size) {
                val len = msg[off].toInt() and 0xFF
                if (len == 0) { off++; break }
                if ((len and 0xC0) != 0) return null
                if (off + 1 + len > msg.size) return null
                off += 1 + len
            }
            if (off + 4 > msg.size) return null
            off += 4
        }
        return off
    }
}
