package com.baidongdoh.pioneer

/**
 * 只处理验证过交接头的标准非 DNS UDP。分片、扩展头、DNS 及有疑问的长度交回完整解析器。
 * 返回值为整个接收缓冲区中的 UDP 起点，不能用底层大数组的长度代替 total。
 */
internal fun relayUdpOffset(buf: ByteArray, total: Int): Int {
    val base = 16
    if (total < base + 28 || total > buf.size) return -1
    val off = when ((buf[base].toInt() ushr 4) and 15) {
        4 -> {
            val ihl = (buf[base].toInt() and 15) * 4
            if (ihl < 20 || base + ihl + 8 > total || buf[base + 9].toInt() != 17 ||
                Net.getShort(buf, base + 6) and 0x3fff != 0 ||
                Net.getShort(buf, base + 2) != total - base) return -1
            base + ihl
        }
        6 -> {
            if (total < base + 48 || buf[base + 6].toInt() != 17 ||
                Net.getShort(buf, base + 4) != total - base - 40) return -1
            base + 40
        }
        else -> return -1
    }
    if (Net.getShort(buf, off + 2) == 53 || off + Net.getShort(buf, off + 4) != total) return -1
    return off
}

internal data class PowerSample(
    val wall: Long, val cpu: Long, val percent: Int, val dns: Long,
    val writeDrops: Long, val doh: LongArray, val udp: LongArray
)

/** 仅在日志页主动查看，不常驻采集，不保存到磁盘。计数与进程同寿命，进程重启后重新设起点。 */
internal object PowerComparison {
    private var start: PowerSample? = null

    fun read(end: PowerSample, reset: Boolean): String {
        if (reset) start = end
        val b = start
        return buildString {
            if (b == null) {
                append("点“设为起点”，使用手机后回到这里点“刷新”。\n")
            } else {
                val ms = (end.wall - b.wall).coerceAtLeast(0)
                val cpu = (end.cpu - b.cpu).coerceAtLeast(0)
                val rate = if (ms > 0) {
                    val tenths = cpu * 1000 / ms
                    "${tenths / 10}.${tenths % 10}%"
                } else "—"
                val battery = if (b.percent >= 0 && end.percent >= 0)
                    "${b.percent}% → ${end.percent}%" else "未知"
                append("经过 ${ms / 60000}分${ms / 1000 % 60}秒  ·  整机电量 $battery\n")
                append("白洞 CPU ${cpu} ms  ·  单核等效 $rate\n")
                append("UDP 53 查询 ${end.dns - b.dns}  ·  DoH 缓存命中 ${end.doh[0] - b.doh[0]}\n")
                append("TLS 握手尝试 ${end.doh[1] - b.doh[1]}  ·  借用池连接 ${end.doh[2] - b.doh[2]}\n")
                append("非 DNS UDP 发 / 收 ${end.udp[0] - b.udp[0]} / ${end.udp[1] - b.udp[1]} 包\n")
                append("新 UDP 流 ${end.udp[2] - b.udp[2]}  ·  暂缓建流丢包 ${end.udp[3] - b.udp[3]}\n")
                append("熄屏回收 ${end.doh[3] - b.doh[3]} 条  ·  Kotlin 写队列丢包 ${end.writeDrops - b.writeDrops}\n")
            }
            append("当前空闲 DoH 连接 ${end.doh[4]} 条\n")
            append("进程内对照，CPU 可超过单核 100%。整机电量含游戏和屏幕。")
        }
    }
}
