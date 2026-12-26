package com.baidongdoh.pioneer

import android.os.SystemClock
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicLong

/** 非 DNS UDP。每一代物理网络各用独立的队列、Selector 和流表。 */
internal object UdpNat {
    @Volatile var socketProtector: ((DatagramSocket) -> Boolean)? = null
    @Volatile var writeBack: ((ByteArray) -> Unit)? = null

    private const val FLOW_TIMEOUT_MS = 60_000L
    private const val MAX_FLOWS = 512
    private const val OUT_QUEUE_CAP = 4096
    private const val SEND_BATCH = 64
    private const val OPEN_PAUSE_MS = 200L
    @Volatile private var owner: Loop? = null

    // 仅本进程累计，不随隧道或物理网络变化清零。接收包含读到后因超 MTU 丢弃的包。
    private val sent = AtomicLong()
    private val received = AtomicLong()
    private val opened = AtomicLong()
    private val deferred = AtomicLong()
    internal fun powerCounters() = longArrayOf(sent.get(), received.get(), opened.get(), deferred.get())

    // ByteArray 默认按引用比较。地址必须同时快照和按内容比较，避免同一 QUIC 流每包换源端口。
    private class Key(
        val src: ByteArray, val sport: Int,
        val dst: ByteArray, val dport: Int
    ) {
        private val hash = ((src.contentHashCode() * 31 + sport) * 31 +
            dst.contentHashCode()) * 31 + dport

        override fun hashCode() = hash
        override fun equals(other: Any?) = other is Key &&
            sport == other.sport && dport == other.dport &&
            src.contentEquals(other.src) && dst.contentEquals(other.dst)
    }

    private class OutItem(var key: Key, val data: ByteBuffer)
    private class Flow(val key: Key, val channel: DatagramChannel) {
        var lastUsed = SystemClock.elapsedRealtime()
        fun close() { try { channel.close() } catch (_: Exception) {} }
    }

    fun send(srcIp: ByteArray, srcPort: Int, dstIp: ByteArray, dstPort: Int, payload: ByteArray) {
        sendRange(srcIp, 0, srcPort, dstIp, 0, dstPort, srcIp.size, payload, 0, payload.size)
    }

    fun sendRange(srcBuf: ByteArray, srcOff: Int, srcPort: Int,
                  dstBuf: ByteArray, dstOff: Int, dstPort: Int, addrLen: Int,
                  payloadBuf: ByteArray, payloadOff: Int, payloadLen: Int) {
        val epoch = PhysNet.epoch()
        if (!AppPrefs.udpRelayEnabled || dstPort == 53 || dstPort !in 1..65535 ||
            (addrLen != 4 && addrLen != 16) ||
            srcOff !in 0..(srcBuf.size - addrLen) || dstOff !in 0..(dstBuf.size - addrLen) ||
            payloadLen !in 0..65535 || payloadOff !in 0..(payloadBuf.size - payloadLen) ||
            (addrLen == 16 && (srcBuf[srcOff].toInt() and 255) == 254 &&
                (srcBuf[srcOff + 1].toInt() and 192) == 128) ||
            PhysNet.current() == null
        ) {
            Stats.drops.incrementAndGet()
            return
        }
        // 【vc120·反射防护】组播/受限广播目的包不中继，防本机被当 UDP 反射板（白洞 v1 口径）：
        // IPv4 224.0.0.0/4 组播与 255.255.255.255 受限广播；IPv6 ff00::/8 组播。强制开启，不可关闭。
        if (addrLen == 4) {
            val d0 = dstBuf[dstOff].toInt() and 255
            if (d0 == 255 || (d0 and 240) == 224) {
                Stats.reflectBlocked.incrementAndGet()
                return
            }
        } else if ((dstBuf[dstOff].toInt() and 255) == 255) {
            Stats.reflectBlocked.incrementAndGet()
            return
        }
        try {
            synchronized(this) {
                if (epoch != PhysNet.epoch()) {
                    Stats.drops.incrementAndGet()
                    return
                }
                val loop = owner?.takeIf { it.epoch == epoch } ?: startLoop(epoch)
                if (!loop.enqueue(srcBuf, srcOff, srcPort, dstBuf, dstOff, dstPort, addrLen,
                        payloadBuf, payloadOff, payloadLen)) Stats.drops.incrementAndGet()
            }
        } catch (_: Exception) {
            Stats.drops.incrementAndGet()
        }
    }

    // 调用方持有对象锁。旧线程只关闭它自己拥有的通道和队列。
    private fun startLoop(epoch: Long): Loop {
        shutdown()
        val loop = Loop(epoch)
        owner = loop
        try {
            Thread({ loop.run() }, "udp-nio").apply { isDaemon = true }.start()
        } catch (t: Throwable) {
            owner = null
            loop.close()
            throw t
        }
        return loop
    }

    @Synchronized fun onNetworkChanged() {
        if (owner?.epoch != PhysNet.epoch()) shutdown()
    }

    @Synchronized fun shutdown() {
        val old = owner
        owner = null
        old?.wake()
    }

    private class Loop(val epoch: Long) {
        // 仅入队、领取、归还和进入等待前的检查共用对象锁，网络 I/O 在锁外。
        private val out = ArrayDeque<OutItem>()
        private val spare = ArrayDeque<OutItem>()
        private val mtu = currentTunMtu()
        private var queuedBytes = 0
        private var allocated = 0
        private var lastKey: Key? = null
        private var parked = false
        private val retryAt = LongArray(2)
        private val flows = LinkedHashMap<Key, Flow>(64, 0.75f, true)
        private val selector = Selector.open()
        private fun current() = owner === this && PhysNet.epoch() == epoch
        fun wake() { try { selector.wakeup() } catch (_: Exception) {} }

        // 调用方持有 UdpNat 锁。常用五元组不再每包复制两份地址。
        fun enqueue(src: ByteArray, so: Int, sport: Int,
                    dst: ByteArray, d: Int, port: Int, n: Int,
                    payload: ByteArray, off: Int, len: Int): Boolean {
            // 正常 MTU 内的包仍有 4096 个槽。额外限制异常大包堆积占用的总字节。
            if (out.size >= OUT_QUEUE_CAP || queuedBytes + len > mtu * OUT_QUEUE_CAP) return false
            val key = lastKey?.takeIf {
                it.sport == sport && it.dport == port && it.src.size == n &&
                    java.util.Arrays.equals(it.src, 0, n, src, so, so + n) &&
                    java.util.Arrays.equals(it.dst, 0, n, dst, d, d + n)
            } ?: Key(src.copyOfRange(so, so + n), sport,
                dst.copyOfRange(d, d + n), port).also { lastKey = it }

            // 最多保留 64 个 MTU 大小的直接缓冲。突发溢出部分用短命堆缓冲，
            // 不能引用下一次读取就会重写的 TUN / 环回缓冲。
            val item = when {
                len <= mtu && spare.isNotEmpty() -> spare.removeFirst()
                len <= mtu && allocated < SEND_BATCH ->
                    OutItem(key, ByteBuffer.allocateDirect(mtu)).also { allocated++ }
                else -> OutItem(key, ByteBuffer.allocate(len))
            }
            item.key = key
            item.data.clear()
            item.data.put(payload, off, len)
            item.data.flip()
            out.addLast(item)
            queuedBytes += len
            if (parked) {
                parked = false
                wake()
            }
            return true
        }

        fun close() {
            for (flow in flows.values) flow.close()
            flows.clear()
            out.clear()
            spare.clear()
            try { selector.close() } catch (_: Exception) {}
        }

        // 创建、注册、读写和回收都由 Selector 所属线程完成。
        private fun open(key: Key): Flow? {
            // 保护或绑定失败只暂停同一网络、同一地址族的新建。保留已有流。
            // 由下一条业务包检查截止时间，既不补发也不在后台重试。
            val family = if (key.dst.size == 4) 0 else 1
            if (SystemClock.elapsedRealtime() < retryAt[family]) {
                deferred.incrementAndGet()
                return null
            }
            val ch = try {
                DatagramChannel.open()
            } catch (_: Exception) {
                retryAt[family] = SystemClock.elapsedRealtime() + OPEN_PAUSE_MS
                return null
            }
            var retained = false
            try {
                val ready = try {
                    ch.configureBlocking(false)
                    val sock = ch.socket()
                    socketProtector?.invoke(sock) == true && current() &&
                        PhysNet.bind(sock) && current()
                } catch (_: Exception) { false }
                if (!ready) {
                    retryAt[family] = SystemClock.elapsedRealtime() + OPEN_PAUSE_MS
                    return null
                }
                ch.connect(InetSocketAddress(InetAddress.getByAddress(key.dst), key.dport))
                val flow = Flow(key, ch)
                ch.register(selector, SelectionKey.OP_READ, flow)
                // 创建失败不应挤掉仍能正常收发的游戏连接。
                if (flows.size >= MAX_FLOWS) {
                    val oldest = flows.entries.iterator()
                    val expired = oldest.next().value
                    oldest.remove()
                    expired.close()
                }
                flows[key] = flow
                retained = true
                opened.incrementAndGet()
                return flow
            } finally {
                if (!retained) try { ch.close() } catch (_: Exception) {}
            }
        }

        private fun sendOne(item: OutItem) {
            val flow = flows[item.key] ?: open(item.key)
            if (flow == null || !current()) {
                Stats.drops.incrementAndGet()
                return
            }
            try {
                val size = item.data.remaining()
                if (flow.channel.write(item.data) == size) {
                    sent.incrementAndGet()
                    flow.lastUsed = SystemClock.elapsedRealtime()
                    Stats.relayed.incrementAndGet()
                } else Stats.drops.incrementAndGet()
            } catch (_: Exception) {
                flows.remove(item.key)
                flow.close()
                Stats.drops.incrementAndGet()
            }
        }

        // LinkedHashMap 按访问次序排列，收、发均刷新。没有流时无限阻塞；
        // 有流时只在最早过期点唤醒一次，避免每秒扫描整表。
        private fun nextTimeout(now: Long): Long {
            if (flows.isEmpty()) return 0L
            val it = flows.entries.iterator()
            while (it.hasNext()) {
                val f = it.next().value
                val left = FLOW_TIMEOUT_MS - (now - f.lastUsed)
                if (left > 0) return left
                it.remove()
                f.close()
            }
            return 0L // Selector.select(0) 无限阻塞，靠数据或 wakeup() 唤醒。
        }

        fun run() {
            try {
                // 多收一个字节即可检测超长数据报，不把截短的报文当作有效回包。
                val buf = ByteBuffer.allocate(currentTunMtu() + 1)
                while (current()) {
                    val before = SystemClock.elapsedRealtime()
                    val timeout = nextTimeout(before)
                    // 入队和决定是否阻塞在同一把锁下，避免漏唤醒。处理积压期间不重复 wakeup。
                    val block = synchronized(UdpNat) {
                        if (!current()) return
                        parked = out.isEmpty()
                        parked
                    }
                    val ready = if (block) {
                        val count = selector.select(timeout)
                        synchronized(UdpNat) { parked = false }
                        count
                    } else selector.selectNow()
                    if (!current()) break
                    // 仅当等待跨越了最早到期点才二次检查，深睡归来按经过时间淘汰。
                    val now = SystemClock.elapsedRealtime()
                    if (timeout > 0L && now - before >= timeout) nextTimeout(now)
                    // 常见的纯上行唤醒不用为一个空集合创建迭代器。
                    val it = if (ready > 0) selector.selectedKeys().iterator() else null
                    while (it != null && it.hasNext() && current()) {
                        val k = it.next()
                        it.remove()
                        if (!k.isValid) continue
                        val f = k.attachment() as Flow
                        try {
                            buf.clear()
                            if (f.channel.receive(buf) == null) continue
                            received.incrementAndGet()
                            if (flows[f.key] !== f) continue
                            f.lastUsed = SystemClock.elapsedRealtime()
                            val reply = buildReply(f.key, buf.array(), buf.position())
                            if (reply == null) {
                                Stats.drops.incrementAndGet()
                                continue
                            }
                            synchronized(UdpNat) {
                                if (current()) {
                                    writeBack?.invoke(reply)
                                    Stats.relayed.incrementAndGet()
                                }
                            }
                        } catch (_: Exception) {
                            flows.remove(f.key)
                            f.close()
                            Stats.drops.incrementAndGet()
                        }
                    }
                    // 有界批次避免持续上行挤掉回包机会。
                    for (n in 0 until SEND_BATCH) {
                        if (!current()) break
                        val item = synchronized(UdpNat) {
                            out.pollFirst()?.also { queuedBytes -= it.data.remaining() }
                        } ?: break
                        try {
                            sendOne(item)
                        } catch (_: Exception) {
                            Stats.drops.incrementAndGet()
                        } finally {
                            if (item.data.isDirect) synchronized(UdpNat) { spare.addLast(item) }
                        }
                    }
                }
            } catch (e: Exception) {
                if (current()) SafeLogger.w("udp", "UDP 中继退出（${e.javaClass.simpleName}），下个数据包重新启动")
            } finally {
                synchronized(UdpNat) { if (owner === this) owner = null }
                close()
            }
        }
    }

    private fun buildReply(key: Key, payload: ByteArray, len: Int): ByteArray? {
        val ipv4 = key.src.size == 4
        val ipLen = if (ipv4) 20 else 40
        val udpLen = 8 + len
        if (ipLen + udpLen > currentTunMtu()) return null
        val out = ByteArray(ipLen + udpLen)
        if (ipv4) {
            out[0] = 0x45
            Net.putShort(out, 2, out.size)
            Net.putShort(out, 6, 0x4000)
            out[8] = 64
            out[9] = 17
            System.arraycopy(key.dst, 0, out, 12, 4)
            System.arraycopy(key.src, 0, out, 16, 4)
            Net.fillChecksum(out, 10, 0, 20)
        } else {
            out[0] = 0x60
            Net.putShort(out, 4, udpLen)
            out[6] = 17
            out[7] = 64
            System.arraycopy(key.dst, 0, out, 8, 16)
            System.arraycopy(key.src, 0, out, 24, 16)
        }
        Net.putShort(out, ipLen, key.dport)
        Net.putShort(out, ipLen + 2, key.sport)
        Net.putShort(out, ipLen + 4, udpLen)
        System.arraycopy(payload, 0, out, ipLen + 8, len)
        Net.fillUdpChecksum(key.dst, key.src, out, ipLen, udpLen, 17)
        return out
    }
}
