package com.baidongdoh.pioneer

import android.os.SystemClock

/**
 * 只被动对照现有缓存。无法确认或 DNS 结果不同都不下发地址改写，
 * 因为 CDN 调度、客户端独立解析和缓存更新也会造成答案差异。
 * 旧桥协议的 SAME 包含“证据不足”，并不保证地址相同。
 */
internal object PoisonWatch {

    private const val CHECK_GAP_MS = 60_000L
    // 【修复批】限频表加容量上限：原来只增不减（唯一纯单调增长的表），长期多标签浏览会累积数千条
    private const val LAST_CHECK_MAX = 512
    private val lastCheck = HashMap<String, Long>() // 域名 → 上次复核时刻（elapsedRealtime）

    fun verify(fakeIp: String, sni: String): String? {
        if (sni.length !in 1..253 || sni.any { it.code !in 33..126 } ||
            sni.trimEnd('.').split('.').any { it.length !in 1..63 }) return null
        synchronized(lastCheck) {
            // 【修复批·单调钟】墙钟回拨会让限频永久生效（now - last 恒负）→ 投毒复核永久停摆
            val now = SystemClock.elapsedRealtime()
            val last = lastCheck[sni]
            if (last != null && now - last < CHECK_GAP_MS) return null
            if (lastCheck.size >= LAST_CHECK_MAX) {
                // 超限先清一半（按最旧淘汰）
                val stale = lastCheck.entries.sortedBy { it.value }.take(LAST_CHECK_MAX / 2)
                for (e in stale) lastCheck.remove(e.key)
            }
            lastCheck[sni] = now
        }
        val qtype = if (fakeIp.contains(':')) 28 else 1
        val resp = DohCache.fresh(DnsWire.query(sni, qtype)) ?: return null
        val ips = DnsWire.ipsOf(resp)
        if (ips.isNotEmpty() && fakeIp !in ips) {
            SafeLogger.d("poison", "现有缓存与连接地址不同，证据不足，保留原路")
        }
        return null
    }

    /** 换网 / 隧道重启：清限频表 + 清引擎侧投毒表（DohClient.wakeUp 调用） */
    fun reset() {
        synchronized(lastCheck) { lastCheck.clear() }
        try { EngineBridge.enginePoisonClear() } catch (_: Throwable) {}
    }

}

/**
 * 【第二十二批】DNS 报文小工具：构造查询 + 从应答抽 A/AAAA 记录。
 * 只服务投毒复核这一条路，不做通用解析器（压缩指针只支持「整名指针」这一种常见形态，
 * 解析不了就放弃——复核是宁漏判不冤枉，漏一条不影响正确性）。
 */
internal object DnsWire {

    /** 构造标准递归查询：RD=1，单问题段，QCLASS=IN */
    fun query(name: String, qtype: Int): ByteArray {
        val qn = name.trim().trimEnd('.')
        val labels = qn.split('.').filter { it.isNotEmpty() }
        var len = 12 + 1 + 4
        for (l in labels) len += l.length + 1
        val out = ByteArray(len)
        out[2] = 0x01.toByte()  // RD=1
        out[5] = 1              // QDCOUNT=1
        var o = 12
        for (l in labels) {
            out[o++] = l.length.toByte()
            for (ch in l.toByteArray(Charsets.US_ASCII)) out[o++] = ch
        }
        out[o++] = 0
        out[o++] = (qtype shr 8).toByte(); out[o++] = qtype.toByte()
        out[o++] = 0; out[o++] = 1              // QCLASS=IN
        return out
    }

    /** 从应答里抽全部 A/AAAA 记录的地址（CNAME 链不管，A/AAAA 落地记录全收） */
    fun ipsOf(resp: ByteArray): List<String> {
        if (resp.size < 12) return emptyList()
        val qd = ((resp[4].toInt() and 0xFF) shl 8) or (resp[5].toInt() and 0xFF)
        val an = ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)
        var o = 12
        for (i in 0 until qd) {
            o = skipName(resp, o) ?: return emptyList()
            o += 4
        }
        val out = ArrayList<String>(4)
        for (i in 0 until an) {
            o = skipName(resp, o) ?: break
            if (o + 10 > resp.size) break
            val type = ((resp[o].toInt() and 0xFF) shl 8) or (resp[o + 1].toInt() and 0xFF)
            val rdlen = ((resp[o + 8].toInt() and 0xFF) shl 8) or (resp[o + 9].toInt() and 0xFF)
            val rd = o + 10
            if (rd + rdlen > resp.size) break
            if (type == 1 && rdlen == 4) {
                out.add("${resp[rd].toInt() and 0xFF}.${resp[rd + 1].toInt() and 0xFF}." +
                        "${resp[rd + 2].toInt() and 0xFF}.${resp[rd + 3].toInt() and 0xFF}")
            } else if (type == 28 && rdlen == 16) {
                val b = resp.copyOfRange(rd, rd + 16)
                try {
                    java.net.InetAddress.getByAddress(b).hostAddress?.let { out.add(it) }
                } catch (_: Throwable) {}
            }
            o = rd + rdlen
        }
        return out
    }

    /** 跳过一个（可能带压缩指针的）域名，返回下一偏移；解析不了返回 null */
    private fun skipName(msg: ByteArray, start: Int): Int? {
        var o = start
        var jumps = 0
        while (o < msg.size) {
            val len = msg[o].toInt() and 0xFF
            if (len == 0) return o + 1
            if ((len and 0xC0) == 0xC0) {
                if (o + 1 >= msg.size) return null
                return o + 2
            }
            if ((len and 0xC0) != 0) return null
            o += 1 + len
            if (++jumps > 64) return null
        }
        return null
    }

}
