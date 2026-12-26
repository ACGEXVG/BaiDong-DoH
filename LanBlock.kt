package com.baidongdoh.pioneer

import java.util.concurrent.atomic.AtomicLong

internal object LanBlock {
    val blockedCount = AtomicLong()
    // 【单一来源】引用 TunnelVpnService 常量
    private val TUN_V4 = TunnelVpnService.TUN_V4
    private val TUN_V6 = TunnelVpnService.TUN_V6

    fun shouldDrop(dst: ByteArray, version: Int): Boolean {
        if (!AppPrefs.blockLanOnPublicWifi) return false
        if (!PhysNet.wifi()) return false
        if (!isLanDst(dst, version)) return false
        val n = blockedCount.incrementAndGet()
        if (n == 1L || n % 50 == 0L) {
            SafeLogger.e("lanblock", "[哈希日志] 公共WiFi屏蔽LAN生效 → 已拦截(DROP) 累计=$n")
        }
        return true
    }

    // 【v7 压温】区间版：直接在调用方缓冲上按偏移+长度判断，不复制地址数组。
    // 语义与 shouldDrop 完全一致（isLanV4/isLanV6 本就按偏移工作，仅补长度校验）
    fun shouldDropRange(buf: ByteArray, off: Int, addrLen: Int, version: Int): Boolean {
        if (!AppPrefs.blockLanOnPublicWifi) return false
        if (!PhysNet.wifi()) return false
        val lan = if (version == 4) {
            buf.size >= off + 4 && addrLen >= 4 && isLanV4(buf, off)
        } else {
            buf.size >= off + 16 && addrLen >= 16 && isLanV6(buf, off)
        }
        if (!lan) return false
        val n = blockedCount.incrementAndGet()
        if (n == 1L || n % 50 == 0L) {
            SafeLogger.e("lanblock", "[哈希日志] 公共WiFi屏蔽LAN生效 → 已拦截(DROP) 累计=$n")
        }
        return true
    }

    private fun isLanDst(dst: ByteArray, version: Int): Boolean =
        if (version == 4) isLanV4(dst, 0) else isLanV6(dst, 0)

    private fun prefixEq(b: ByteArray, o: Int, p: ByteArray, n: Int): Boolean {
        if (b.size < o + n || p.size < n) return false
        for (i in 0 until n) if (b[o + i] != p[i]) return false
        return true
    }

    private fun isLanV4(b: ByteArray, o: Int): Boolean {
        if (b.size < o + 4) return false
        if (prefixEq(b, o, TUN_V4, 4)) return false
        val a = b[o].toInt() and 0xFF
        val c = b[o + 1].toInt() and 0xFF
        return a == 0 || a == 10 || a == 127 ||
            (a == 169 && c == 254) ||
            (a == 172 && c in 16..31) ||
            (a == 192 && c == 168) ||
            // 【修复批·CGNAT 回归】CGNAT 100.64/10 移出 LAN 口径（对齐正式版 v1）：
            // 运营商级 NAT 是公网可达地址，与 RebindFilter 同源放行；
            // 屏蔽会掐掉 CGNAT 用户的正常流量（手机自身出口即落在该段）。
            (a == 198 && c in 18..19) ||
            a >= 224
    }

    private fun isLanV6(b: ByteArray, o: Int): Boolean {
        if (b.size < o + 16) return false
        // 放行 TUN IPv6 网段（前 6 字节 /48 前缀）
        if (prefixEq(b, o, TUN_V6, 6)) return false
        val p0 = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
        if ((p0 and 0xFE00) == 0xFC00) return true
        if ((p0 and 0xFFC0) == 0xFE80) return true
        if ((p0 and 0xFF00) == 0xFF00) return true
        return false
    }
}
