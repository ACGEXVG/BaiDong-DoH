package com.baidongdoh.pioneer

import android.os.SystemClock
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

internal object DohCache {

    private const val MAX_ENTRIES = 512
    private const val MAX_TTL_SEC = 3600L
    private const val MIN_TTL_SEC = 5L
    private const val INFLIGHT_STALE_MS = 15_000L

    private class Entry(val response: ByteArray, val storedAt: Long, val expireAt: Long)
    private class InFlight(val future: CompletableFuture<ByteArray?>, val createdAt: Long)

    private val cache = object : LinkedHashMap<String, Entry>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Entry>): Boolean =
            size > MAX_ENTRIES
    }
    private val lock = Any()
    private val inflight = ConcurrentHashMap<String, InFlight>()

    /** 仅返回未过期的副本，重新计算剩余 TTL，不能把过期答案重新写入缓存延寿。 */
    fun fresh(query: ByteArray, key: String? = keyOf(query)): ByteArray? {
        if (key == null) return null
        val e = synchronized(lock) {
            val hit = cache[key] ?: return null
            if (SystemClock.elapsedRealtime() >= hit.expireAt) {
                cache.remove(key)
                return null
            }
            hit
        }
        val now = SystemClock.elapsedRealtime()
        val remaining = e.expireAt - now
        val age = (now - e.storedAt + 999L) / 1000L
        if (remaining <= 0L) return null
        val out = e.response.copyOf()
        out[0] = query[0]
        out[1] = query[1]
        var off = skipName(out, 12)?.plus(4) ?: return null  // put 仅接受一个问题
        val records = Net.getShort(out, 6) + Net.getShort(out, 8) + Net.getShort(out, 10)
        repeat(records) {
            off = skipName(out, off) ?: return null
            if (off + 10 > out.size) return null
            if (Net.getShort(out, off) != 41) {
                // 不改 OPT 的扩展 RCODE、版本和标志位。
                val ttl = minOf(getU32(out, off + 4) - age, remaining / 1000L).coerceAtLeast(0L).toInt()
                Net.putShort(out, off + 4, ttl ushr 16)
                Net.putShort(out, off + 6, ttl)
            }
            off += 10 + Net.getShort(out, off + 8)
            if (off > out.size) return null
        }
        return out
    }

    fun put(query: ByteArray, response: ByteArray, key: String? = keyOf(query)) {
        if (response.size < 12 || (response[2].toInt() and 0x82) != 0x80) return
        if (!sameQuestion(query, response)) return
        val rcode = response[3].toInt() and 0x0F
        if (key == null) return
        val ttl: Long = when (rcode) {
            0 -> minTtl(response) ?: return
            3 -> negativeTtl(response) ?: return
            else -> return
        }
        if (ttl < MIN_TTL_SEC) return
        val now = SystemClock.elapsedRealtime()
        val expire = now + ttl.coerceAtMost(MAX_TTL_SEC) * 1000L
        synchronized(lock) {
            cache[key] = Entry(response.copyOf(), now, expire)
        }
    }

    /**
     * 保留按网段精确移除条目的工具。现在 TCP 超时不再自动触发 DNS 缓存清理。
     * IPv4 形如 "172.217"（前两个八位组），IPv6 形如 "6:20014860"（前两个 16 位组）。
     * 解析失败或格式对不上时不动该条目（宁可不清，不误伤）。
     */
    fun purgeSubnet(subnetKey: String) {
        if (subnetKey.isEmpty()) return
        synchronized(lock) {
            // accessOrder=true 时 cache[k] 本身会改变遍历顺序，必须直接读 entry.value。
            val it = cache.entries.iterator()
            while (it.hasNext()) {
                if (responseHitsSubnet(it.next().value.response, subnetKey)) it.remove()
            }
        }
    }

    /** 检查 DNS 应答的 answer 段里是否有 A/AAAA 记录落在指定段；解析异常一律按不命中处理 */
    private fun responseHitsSubnet(response: ByteArray, subnetKey: String): Boolean {
        return try {
            if (response.size < 12) return false
            val qd = Net.getShort(response, 4)
            val an = Net.getShort(response, 6)
            var off = 12
            for (i in 0 until qd) {
                off = skipName(response, off) ?: return false
                if (off + 4 > response.size) return false
                off += 4
            }
            for (i in 0 until an) {
                off = skipName(response, off) ?: return false
                if (off + 10 > response.size) return false
                val type = Net.getShort(response, off)
                val rdlen = Net.getShort(response, off + 8)
                val rd = off + 10
                if (rd + rdlen > response.size) return false
                if (type == 1 && rdlen == 4) {
                    // A 记录：段键 = 前两个八位组
                    val a = response[rd].toInt() and 0xFF
                    val b = response[rd + 1].toInt() and 0xFF
                    if ("$a.$b" == subnetKey) return true
                } else if (type == 28 && rdlen == 16) {
                    // AAAA 记录：段键 = "6:" + 前两个 16 位组的 4 位十六进制（与桥侧文本口径一致）
                    val g0 = String.format("%04x", Net.getShort(response, rd))
                    val g1 = String.format("%04x", Net.getShort(response, rd + 2))
                    if ("6:$g0$g1" == subnetKey) return true
                }
                off = rd + rdlen
            }
            false
        } catch (_: Throwable) { false }
    }

    fun withInflight(key: String, deadline: Long, block: () -> ByteArray?): ByteArray? {
        while (true) {
            val now = SystemClock.elapsedRealtime()
            val my = InFlight(CompletableFuture<ByteArray?>(), now)
            val existing = inflight.putIfAbsent(key, my)
            if (existing == null) {
                return runHolder(key, my, block)
            }
            if (now - existing.createdAt > INFLIGHT_STALE_MS &&
                inflight.replace(key, existing, my)
            ) {
                return runHolder(key, my, block)
            }
            val left = deadline - SystemClock.elapsedRealtime()
            if (left <= 0L) return null
            return try {
                existing.future.get(left, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                null
            } catch (_: Exception) { null }
        }
    }

    private fun runHolder(key: String, my: InFlight, block: () -> ByteArray?): ByteArray? {
        try {
            val r = block()
            my.future.complete(r)
            return r
        } catch (t: Throwable) {
            my.future.complete(null)
            throw t
        } finally {
            inflight.remove(key, my)
        }
    }

    /** 除 ID 外精确区分报文，包括 RD、CD、DO、EDNS 选项和问题大小写。 */
    fun keyOf(query: ByteArray): String? {
        if (query.size !in 17..4096 || Net.getShort(query, 4) != 1) return null
        if ((query[2].toInt() and 0xf8) != 0 || Net.getShort(query, 6) != 0 || Net.getShort(query, 8) != 0) return null
        // 仅缓存普通查询和单 OPT 查询，TSIG 等签名报文不能改 ID 或 TTL 后复用。
        val afterQ = skipName(query, 12)?.plus(4) ?: return null
        when (Net.getShort(query, 10)) {
            0 -> if (afterQ != query.size) return null
            1 -> {
                if (afterQ + 11 > query.size || query[afterQ].toInt() != 0 ||
                    Net.getShort(query, afterQ + 1) != 41 ||
                    afterQ + 11 + Net.getShort(query, afterQ + 9) != query.size) return null
            }
            else -> return null
        }
        return String(query, 2, query.size - 2, Charsets.ISO_8859_1)
    }

    /** 单问题校验。名称仅折叠 ASCII 大小写，长度、类型和类必须完全一致。 */
    fun sameQuestion(query: ByteArray, response: ByteArray): Boolean {
        if (query.size < 17 || response.size < 17 ||
            Net.getShort(query, 4) != 1 || Net.getShort(response, 4) != 1) return false
        var off = 12
        while (off < minOf(query.size, response.size)) {
            val n = query[off].toInt() and 255
            if (n > 63 || query[off] != response[off]) return false
            off++
            if (n == 0) {
                if (off + 4 > minOf(query.size, response.size)) return false
                return Net.getShort(query, off) == Net.getShort(response, off) &&
                    Net.getShort(query, off + 2) == Net.getShort(response, off + 2)
            }
            if (off + n > minOf(query.size, response.size)) return false
            repeat(n) {
                val a = query[off].toInt()
                val b = response[off].toInt()
                if (a != b && ((a or 32) !in 97..122 || (a or 32) != (b or 32))) return false
                off++
            }
        }
        return false
    }

    private fun minTtl(response: ByteArray): Long? {
        if (response.size < 12) return null
        val qd = Net.getShort(response, 4)
        val an = Net.getShort(response, 6)
        val ns = Net.getShort(response, 8)
        val ar = Net.getShort(response, 10)
        var off = 12
        for (i in 0 until qd) {
            off = skipName(response, off) ?: return null
            if (off + 4 > response.size) return null
            off += 4
        }
        var minTtl = Long.MAX_VALUE
        var counted = 0
        val total = an + ns + ar
        for (i in 0 until total) {
            off = skipName(response, off) ?: return null
            if (off + 10 > response.size) return null
            val type = Net.getShort(response, off)
            val ttl = getU32(response, off + 4)
            val rdlen = Net.getShort(response, off + 8)
            off += 10 + rdlen
            if (off > response.size) return null
            if (i < an && type != 41) {
                if (ttl < minTtl) minTtl = ttl
                counted++
            }
        }
        return if (counted == 0) null else minTtl
    }

    /** 负缓存 TTL：authority 段 SOA(6)，取 min(SOA TTL, SOA MINIMUM) */
    private fun negativeTtl(response: ByteArray): Long? {
        if (response.size < 12) return null
        val qd = Net.getShort(response, 4)
        val an = Net.getShort(response, 6)
        val ns = Net.getShort(response, 8)
        var off = 12
        for (i in 0 until qd) {
            off = skipName(response, off) ?: return null
            if (off + 4 > response.size) return null
            off += 4
        }
        for (i in 0 until an) {
            off = skipName(response, off) ?: return null
            if (off + 10 > response.size) return null
            off += 10 + Net.getShort(response, off + 8)
            if (off > response.size) return null
        }
        for (i in 0 until ns) {
            off = skipName(response, off) ?: return null
            if (off + 10 > response.size) return null
            val type = Net.getShort(response, off)
            if (type == 6) {
                val rdata = off + 10
                val afterMName = skipName(response, rdata) ?: return null
                val afterRName = skipName(response, afterMName) ?: return null
                if (afterRName + 20 > response.size) return null
                val soaTtl = getU32(response, off + 4)
                val minimum = getU32(response, afterRName + 16)
                val t = minOf(soaTtl, minimum)
                return if (t < 1L) 1L else t
            }
            off += 10 + Net.getShort(response, off + 8)
            if (off > response.size) return null
        }
        return null
    }

    private fun skipName(msg: ByteArray, start: Int): Int? {
        var off = start
        while (off < msg.size) {
            val len = msg[off].toInt() and 0xFF
            if (len == 0) return off + 1
            if ((len and 0xC0) == 0xC0) {
                if (off + 1 >= msg.size) return null
                return off + 2
            }
            if ((len and 0xC0) != 0) return null
            if (off + 1 + len > msg.size) return null
            off += 1 + len
        }
        return null
    }

    private fun getU32(b: ByteArray, o: Int): Long =
        ((b[o].toLong() and 0xFF) shl 24) or ((b[o + 1].toLong() and 0xFF) shl 16) or
        ((b[o + 2].toLong() and 0xFF) shl 8) or (b[o + 3].toLong() and 0xFF)
}
