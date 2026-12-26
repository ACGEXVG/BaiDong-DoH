package com.baidongdoh.pioneer

/**
 * Net（重写版）—— 网络字节小工具
 *
 * 只放无状态的最底层：16 位读写、RFC1071 校验和。
 * 不持有任何状态，谁用谁调。
 */
internal object Net {

    fun getShort(buf: ByteArray, off: Int): Int =
        ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)

    fun putShort(buf: ByteArray, off: Int, v: Int) {
        buf[off] = ((v ushr 8) and 0xFF).toByte()
        buf[off + 1] = (v and 0xFF).toByte()
    }

    /** RFC1071：清零校验和字段后，对 [start, start+len) 累加折叠取反写回 */
    fun fillChecksum(buf: ByteArray, cksumOff: Int, start: Int, len: Int) {
        buf[cksumOff] = 0
        buf[cksumOff + 1] = 0
        putShort(buf, cksumOff, fold(rawSum(buf, start, len)))
    }

    /**
     * UDP 校验和：伪头（源地址+目的地址+协议号+长度）+ UDP 段一起累加。
     * 结果为 0 时按规范写 0xFFFF（IPv6 下校验和 0 非法）。
     */
    fun fillUdpChecksum(
        src: ByteArray, dst: ByteArray,
        buf: ByteArray, udpOff: Int, udpLen: Int, proto: Int
    ) {
        buf[udpOff + 6] = 0
        buf[udpOff + 7] = 0
        var sum = rawSum(src, 0, src.size) + rawSum(dst, 0, dst.size) + udpLen + proto
        sum += rawSum(buf, udpOff, udpLen)
        putShort(buf, udpOff + 6, if (fold(sum) == 0) 0xFFFF else fold(sum))
    }

    private fun rawSum(buf: ByteArray, start: Int, len: Int): Long {
        var sum = 0L
        var i = start
        val end = start + len
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (buf[i].toInt() and 0xFF) shl 8
        return sum
    }

    private fun fold(sum: Long): Int {
        var s = sum
        while (s ushr 16 != 0L) s = (s and 0xFFFFL) + (s ushr 16)
        return s.toInt().inv() and 0xFFFF
    }
}
