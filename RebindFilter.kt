package com.baidongdoh.pioneer

/**
 * RebindFilter（白洞第一批新增）—— DNS 重绑定防护
 *
 * 只做一件事：检查上游应答的 A/AAAA 记录里有没有「内网地址」。
 * 公网域名解析出内网 IP ＝ 典型重绑定攻击特征，丢弃整个应答（上层回 SERVFAIL）。
 *
 * 【不误伤设计】
 * - 0.0.0.0 / :: 全零地址放行：广告屏蔽类 DNS 用它们当「已拦截」哨兵，不是重绑定；
 * - 只拦应答侧，不拦查询侧：正常上网根本不会收到内网 IP 应答；
 * - 不碰 CNAME/非地址记录，DNSSEC/大应答不受影响。
 */
internal object RebindFilter {

    /** true ＝ 应答里含内网地址，应判为重绑定并拦截 */
    fun isRebind(resp: ByteArray): Boolean {
        if (resp.size < 12) return false
        val qd = Net.getShort(resp, 4)
        val an = Net.getShort(resp, 6)
        var off = 12
        for (i in 0 until qd) {
            off = skipName(resp, off) ?: return false
            if (off + 4 > resp.size) return false
            off += 4
        }
        for (i in 0 until an) {
            off = skipName(resp, off) ?: return false
            if (off + 10 > resp.size) return false
            val type = Net.getShort(resp, off)
            val rdlen = Net.getShort(resp, off + 8)
            val rdata = off + 10
            if (rdata + rdlen > resp.size) return false
            if (type == 1 && rdlen == 4) {
                if (isPrivateV4(resp, rdata)) return true
            } else if (type == 28 && rdlen == 16) {
                if (isPrivateV6(resp, rdata)) return true
            }
            off = rdata + rdlen
        }
        return false
    }

    private fun isPrivateV4(b: ByteArray, o: Int): Boolean {
        val a = b[o].toInt() and 0xFF
        val c = b[o + 1].toInt() and 0xFF
        // 0.0.0.0：拦截哨兵，放行
        if (a == 0 && c == 0 && b[o + 2].toInt() == 0 && b[o + 3].toInt() == 0) return false
        // 【修复批·CGNAT 回归】移除 100.64.0.0/10（运营商级 NAT 段）：
        // 正式版 v1 早已移除（注释：「地基第二批曾因误杀该段导致隧道死亡」），
        // 先锋版不知何时把这段加回来了——运营商/家宽真实返回 CGNAT 地址时
        // 整个应答被丢弃 → 该域名永久 SERVFAIL，表现就是「用一会儿就全网不通」。
        return a == 10 || a == 127 ||
            (a == 172 && c in 16..31) ||
            (a == 192 && c == 168) ||
            (a == 169 && c == 254) ||
            (a == 198 && c in 18..19) ||
            a >= 224
    }

    private fun isPrivateV6(b: ByteArray, o: Int): Boolean {
        val p0 = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
        if (p0 == 0) {
            // :: 全零＝哨兵放行；::1 回环＝拦
            for (i in 1 until 16) if (b[o + i].toInt() != 0) return true
            return false
        }
        if ((p0 and 0xFE00) == 0xFC00) return true // ULA fc00::/7
        if ((p0 and 0xFFC0) == 0xFE80) return true // link-local fe80::/10
        if ((p0 and 0xFF00) == 0xFF00) return true // multicast ff00::/8
        return false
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
}
