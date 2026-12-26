package com.baidongdoh.pioneer

import android.os.SystemClock
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** TCP/53 只交本机 DNS 网关。其他连接在 Go 未接管时从这里转发。 */
internal object TcpRelay {
    @Volatile var socketProtector: ((Socket) -> Boolean)? = null
    @Volatile var writeBack: ((ByteArray) -> Unit)? = null

    private const val MAX_CONNS = 256
    private const val CONNECT_TIMEOUT = 4000
    private const val IDLE_TIMEOUT_MS = 180_000L
    private const val ACK_TIMEOUT_MS = 30_000L
    private const val WIN_CAP = 65535
    private const val UPSTREAM_QUEUE_CAP = 256

    private const val FLAG_FIN = 1
    private const val FLAG_SYN = 2
    private const val FLAG_RST = 4
    private const val FLAG_PSH = 8
    private const val FLAG_ACK = 16

    private const val ST_CONNECTING = 0
    private const val ST_SYN_RCVD = 1
    private const val ST_ESTABLISHED = 2

    private val conns = ConcurrentHashMap<ConnKey, Conn>()
    private val pool = ThreadPoolExecutor(
        0, MAX_CONNS + 8, 60L, TimeUnit.SECONDS, SynchronousQueue<Runnable>()
    ) { r -> Thread(r, "tcp-relay").apply { isDaemon = true } }
    private val secureRandom = SecureRandom()

    // 已建立的 TCP/TLS 字节流不能接到一个全新的 TCP 会话上。
    // 仅复位旧出口上的外连，本地 DNS 网关仍由 DohClient 在查询层处理换网。
    @Synchronized fun onNetworkChanged() {
        val epoch = PhysNet.epoch()
        for (c in conns.values) if (c.stale(epoch)) c.resetAndClose()
    }

    @Synchronized fun shutdown() {
        for (c in conns.values) c.kill()
        conns.clear()
    }

    fun relay(
        buf: ByteArray, ipHdrLen: Int, srcIp: ByteArray, dstIp: ByteArray,
        isV6: Boolean, upstreamAddr: InetSocketAddress?, len: Int
    ) {
        try {
            val t = ipHdrLen
            if (t < (if (isV6) 40 else 20) || len > buf.size || len < t + 20) return
            // IPv6 payload length 含扩展头，需扣除扩展头部分（ipHdrLen - 40）
            val segLen = if (isV6) Net.getShort(buf, 4) - (t - 40) else Net.getShort(buf, 2) - t
            if (segLen < 20 || t + segLen > len) return
            val sport = Net.getShort(buf, t)
            val dport = Net.getShort(buf, t + 2)
            // 禁止把 TCP/53 发送到任何外部地址；也拒绝非 DNS 流被误送到本地网关。
            if (dport == 53) {
                if (upstreamAddr?.address?.isLoopbackAddress != true) return
            } else if (upstreamAddr != null) return
            val dataOff = ((buf[t + 12].toInt() ushr 4) and 0xF) * 4
            if (dataOff < 20 || dataOff > segLen) return
            val flags = buf[t + 13].toInt() and 0x3F
            val seq = getSeq(buf, t + 4)
            val ack = getSeq(buf, t + 8)
            val win = Net.getShort(buf, t + 14)
            val payloadLen = segLen - dataOff
            val payload = if (payloadLen > 0) buf.copyOfRange(t + dataOff, t + segLen) else null

            if (flags and FLAG_SYN != 0 && flags and FLAG_ACK == 0) {
                onSyn(ConnKey(srcIp, sport, dstIp, dport), srcIp, sport, dstIp, dport, seq, isV6, upstreamAddr)
                return
            }
            conns[ConnKey(srcIp, sport, dstIp, dport)]?.onPacket(flags, seq, ack, win, payload)
        } catch (_: Exception) { Stats.drops.incrementAndGet() }
    }

    @Synchronized
    private fun onSyn(
        key: ConnKey, srcIp: ByteArray, sport: Int, dstIp: ByteArray, dport: Int,
        clientIsn: Long, isV6: Boolean, upstreamAddr: InetSocketAddress?
    ) {
        conns[key]?.let { old ->
            if (old.clientIsn == clientIsn && !old.stale(PhysNet.epoch())) {
                old.onSyn()
                return
            }
            old.kill()
        }
        if (conns.size >= MAX_CONNS) evictOldest()
        val c = Conn(key, srcIp, sport, dstIp, dport, clientIsn, isV6, upstreamAddr)
        conns[key] = c
        try {
            pool.execute { c.run() }
        } catch (_: RejectedExecutionException) {
            c.resetAndClose()
        }
    }

    private fun evictOldest() {
        var oldest: Conn? = null
        var oldestAt = Long.MAX_VALUE
        for (c in conns.values) {
            val at = c.lastActivityAt()
            if (at < oldestAt) { oldestAt = at; oldest = c }
        }
        oldest?.resetAndClose()
    }

    // 【第八批·降温】对象键替代字符串拼键：热路径不再每个包拼一个 StringBuilder+String，
    // 只建一个轻量对象，hashCode/equals 直接比对字节数组，消除高频 GC
    private class ConnKey(
        val srcIp: ByteArray, val sport: Int,
        val dstIp: ByteArray, val dport: Int
    ) {
        override fun hashCode(): Int {
            var result = srcIp.contentHashCode()
            result = 31 * result + sport
            result = 31 * result + dstIp.contentHashCode()
            result = 31 * result + dport
            return result
        }
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is ConnKey) return false
            return sport == other.sport && dport == other.dport &&
                srcIp.contentEquals(other.srcIp) && dstIp.contentEquals(other.dstIp)
        }
    }

    // 【N2 修复】所有序号运算统一掩码到 32 位，比较一律走 seqDelta，
    // 回绕点由随机 ISN 决定（0~4GB 任意位置），Long 直减会在回绕后产生负数导致背压失效
    private fun mk32(v: Long): Long = v and 0xFFFFFFFFL
    private fun seqDelta(a: Long, b: Long): Long = (a - b) and 0xFFFFFFFFL
    private fun seqBefore(a: Long, b: Long): Boolean = seqDelta(b, a) in 1 until 0x80000000L
    private fun seqAfter(a: Long, b: Long): Boolean = seqBefore(b, a)

    private fun getSeq(buf: ByteArray, off: Int): Long =
        ((buf[off].toLong() and 0xFF) shl 24) or ((buf[off + 1].toLong() and 0xFF) shl 16) or
        ((buf[off + 2].toLong() and 0xFF) shl 8) or (buf[off + 3].toLong() and 0xFF)

    private fun putSeq(buf: ByteArray, off: Int, v: Long) {
        buf[off] = ((v ushr 24) and 0xFF).toByte()
        buf[off + 1] = ((v ushr 16) and 0xFF).toByte()
        buf[off + 2] = ((v ushr 8) and 0xFF).toByte()
        buf[off + 3] = (v and 0xFF).toByte()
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

    private fun fillTcpChecksum(src: ByteArray, dst: ByteArray, buf: ByteArray, tcpOff: Int, tcpLen: Int) {
        buf[tcpOff + 16] = 0
        buf[tcpOff + 17] = 0
        var sum = rawSum(src, 0, src.size) + rawSum(dst, 0, dst.size) + tcpLen + 6
        sum += rawSum(buf, tcpOff, tcpLen)
        var s = sum
        while (s ushr 16 != 0L) s = (s and 0xFFFFL) + (s ushr 16)
        val v = s.toInt().inv() and 0xFFFF
        buf[tcpOff + 16] = ((v ushr 8) and 0xFF).toByte()
        buf[tcpOff + 17] = (v and 0xFF).toByte()
    }

    private class Conn(
        private val key: ConnKey,
        private val srcIp: ByteArray, private val sport: Int,
        private val dstIp: ByteArray, private val dport: Int,
        val clientIsn: Long, private val isV6: Boolean,
        private val upstreamAddr: InetSocketAddress?
    ) {
        private val lock = Any()
        private val networkEpoch = PhysNet.epoch()
        private val ourIsn = secureRandom.nextLong() and 0xFFFFFFFFL
        private var ourNext = ourIsn
        private var clientNext = mk32(clientIsn + 1)
        private var clientAcked = ourIsn
        private var clientWin = WIN_CAP
        private var state = ST_CONNECTING
        private var clientFin = false
        private var upClosed = false
        private var finSent = false
        @Volatile private var closed = false
        @Volatile private var lastActivity = SystemClock.elapsedRealtime()
        @Volatile private var socket: Socket? = null
        @Volatile private var selector: Selector? = null
        private var windowBlockedAt = 0L
        private val upstream = ArrayDeque<ByteBuffer>()
        private var queuedBytes = 0

        fun stale(epoch: Long) = upstreamAddr == null && networkEpoch != epoch
        fun lastActivityAt(): Long = lastActivity

        private fun advWinLocked(): Int =
            if (upstream.size >= UPSTREAM_QUEUE_CAP) 0 else (WIN_CAP - queuedBytes).coerceIn(0, WIN_CAP)

        private fun roomLocked(): Int =
            (clientWin.toLong() - seqDelta(ourNext, clientAcked)).coerceAtLeast(0L).toInt()

        // 不持有连接锁写 TUN。旧线程不能向已重启的同键连接回包。
        private fun emit(pkt: ByteArray?) {
            if (pkt == null) return
            synchronized(TcpRelay) {
                if (conns[key] === this && !closed) writeBack?.invoke(pkt)
            }
        }

        fun onSyn() {
            val pkt = synchronized(lock) {
                if (closed || state == ST_CONNECTING) return
                buildPacket(ourIsn, mk32(clientIsn + 1), FLAG_SYN or FLAG_ACK, advWinLocked(), null)
            }
            emit(pkt)
        }

        fun onPacket(flags: Int, seq: Long, ack: Long, win: Int, payload: ByteArray?) {
            if (flags and FLAG_RST != 0) { kill(); return }
            var pkt: ByteArray? = null
            var wake = false
            synchronized(lock) {
                if (closed || state == ST_CONNECTING) return
                if (state == ST_SYN_RCVD) {
                    if (flags and FLAG_ACK == 0 || ack != ourNext) return
                    state = ST_ESTABLISHED
                    wake = true
                }
                if (flags and FLAG_ACK != 0) {
                    // 不接纳超过已发范围的 ACK，防止 32 位回绕把窗口锁死。
                    if (seqAfter(ack, ourNext)) return
                    if (!seqBefore(ack, clientAcked)) {
                        if (ack != clientAcked) windowBlockedAt = 0L
                        if (win != clientWin || ack != clientAcked) wake = true
                        clientWin = win
                        clientAcked = ack
                    }
                }
                lastActivity = SystemClock.elapsedRealtime()
                if (payload != null || flags and FLAG_FIN != 0) {
                    // 同一把锁下检查容量、入队、推进序号。满队列不确认未收到的字节，
                    // 让对端按照收到的 ACK 重传，不能阻塞整条交接线程。
                    if (!clientFin && seq == clientNext &&
                        (payload == null || payload.size <= advWinLocked())) {
                        if (payload != null) {
                            upstream.addLast(ByteBuffer.wrap(payload))
                            queuedBytes += payload.size
                            clientNext = mk32(clientNext + payload.size)
                        }
                        if (flags and FLAG_FIN != 0) {
                            clientNext = mk32(clientNext + 1)
                            clientFin = true
                        }
                        wake = true
                    }
                    pkt = buildPacket(ourNext, clientNext, FLAG_ACK, advWinLocked(), null)
                }
            }
            emit(pkt)
            if (wake) selector?.wakeup()
        }

        fun run() {
            try {
                SocketChannel.open().use { ch ->
                    val sock = ch.socket()
                    socket = sock
                    if (closed) return
                    sock.bind(InetSocketAddress(0))
                    if (socketProtector?.invoke(sock) != true) { resetAndClose(); return }
                    // 回环 DNS 网关绝不绑物理接口。外连必须先保护、后绑定、再连接。
                    if (upstreamAddr == null &&
                        (stale(PhysNet.epoch()) || !PhysNet.bind(sock) || stale(PhysNet.epoch()))) {
                        resetAndClose()
                        return
                    }
                    sock.tcpNoDelay = true
                    val synAck = synchronized(lock) {
                        if (closed) return
                        state = ST_SYN_RCVD
                        ourNext = mk32(ourIsn + 1)
                        buildPacket(ourIsn, clientNext, FLAG_SYN or FLAG_ACK, WIN_CAP, null)
                    }
                    emit(synAck)
                    if (closed) return
                    sock.connect(upstreamAddr ?: InetSocketAddress(InetAddress.getByAddress(dstIp), dport),
                        CONNECT_TIMEOUT)
                    ch.configureBlocking(false)
                    Selector.open().use { sel ->
                        selector = sel
                        transfer(ch, sel)
                    }
                }
            } catch (e: Exception) {
                if (!closed) {
                    SafeLogger.d("tcp", "TCP 中继退出（${e.javaClass.simpleName}）")
                    resetAndClose()
                }
            } finally {
                selector = null
                socket = null
                kill()
            }
        }

        // 由上行入队、窗口改变、下行可读或超时驱动，不再按 100ms/1s 轮询。
        private fun transfer(ch: SocketChannel, sel: Selector) {
            val k = ch.register(sel, 0)
            val read = ByteBuffer.allocate(currentTunMtu() - (if (isV6) 60 else 40))
            while (!closed) {
                if (stale(PhysNet.epoch())) { resetAndClose(); return }
                var interests = 0
                var finishOutput = false
                val timeout = synchronized(lock) {
                    if (closed) return
                    val now = SystemClock.elapsedRealtime()
                    var left = IDLE_TIMEOUT_MS - (now - lastActivity)
                    if (upstream.isNotEmpty()) {
                        interests = interests or SelectionKey.OP_WRITE
                    } else if (clientFin && !upClosed) {
                        finishOutput = true
                        upClosed = true
                    }
                    if (state == ST_ESTABLISHED && !finSent) {
                        if (roomLocked() > 0) {
                            interests = interests or SelectionKey.OP_READ
                            windowBlockedAt = 0L
                        } else if (ourNext != clientAcked) {
                            // 只有未确认数据卡住才判停滞，空闲且客户端主动收窗不计。
                            if (windowBlockedAt == 0L) windowBlockedAt = now
                            left = minOf(left, ACK_TIMEOUT_MS - (now - windowBlockedAt))
                        }
                    }
                    if (finSent && clientFin && upClosed && ourNext == clientAcked) return
                    left
                }
                if (timeout <= 0L) { resetAndClose(); return }
                if (finishOutput) ch.socket().shutdownOutput()
                k.interestOps(interests)
                if (sel.select(timeout) == 0) continue
                sel.selectedKeys().clear()
                if (closed || !k.isValid) return
                if (stale(PhysNet.epoch())) { resetAndClose(); return }
                if (k.isWritable) writeUpstream(ch)
                if (k.isReadable) readDownstream(ch, read)
            }
        }

        private fun writeUpstream(ch: SocketChannel) {
            val head = synchronized(lock) { upstream.firstOrNull() } ?: return
            val n = ch.write(head)
            if (n <= 0) return
            val pkt = synchronized(lock) {
                if (closed) return
                val oldWindow = advWinLocked()
                queuedBytes -= n
                if (!head.hasRemaining()) upstream.removeFirst()
                lastActivity = SystemClock.elapsedRealtime()
                if (oldWindow == 0 || upstream.isEmpty())
                    buildPacket(ourNext, clientNext, FLAG_ACK, advWinLocked(), null)
                else null
            }
            emit(pkt)
        }

        private fun readDownstream(ch: SocketChannel, buf: ByteBuffer) {
            val room = synchronized(lock) { roomLocked() }
            if (room == 0) return
            buf.clear()
            buf.limit(minOf(buf.capacity(), room))
            val n = ch.read(buf)
            if (n == 0) return
            val pkt = synchronized(lock) {
                if (closed) return
                lastActivity = SystemClock.elapsedRealtime()
                if (n < 0) {
                    val fin = buildPacket(ourNext, clientNext, FLAG_FIN or FLAG_ACK, advWinLocked(), null)
                    ourNext = mk32(ourNext + 1)
                    finSent = true
                    fin
                } else {
                    val data = buildPacket(ourNext, clientNext, FLAG_ACK or FLAG_PSH, advWinLocked(), buf.array(), 0, n)
                    ourNext = mk32(ourNext + n)
                    data
                }
            }
            if (pkt == null) resetAndClose() else emit(pkt)
        }

        fun resetAndClose() {
            val pkt = synchronized(lock) {
                if (closed) return
                buildPacket(if (state == ST_CONNECTING) 0L else ourNext,
                    clientNext, FLAG_RST or FLAG_ACK, 0, null)
            }
            emit(pkt)
            kill()
        }

        fun kill() {
            synchronized(lock) { closed = true }
            conns.remove(key, this)
            try { selector?.wakeup() } catch (_: Exception) {}
            try { socket?.close() } catch (_: Exception) {}
        }

        private fun buildPacket(seq: Long, ack: Long, flags: Int, win: Int,
            payload: ByteArray?, payloadOffset: Int = 0, payloadLen: Int = payload?.size ?: 0
        ): ByteArray? {
            val ipLen = if (isV6) 40 else 20
            val total = ipLen + 20 + payloadLen
            if (total > currentTunMtu()) return null
            val out = ByteArray(total)
            if (isV6) {
                out[0] = 0x60; Net.putShort(out, 4, 20 + payloadLen); out[6] = 6; out[7] = 64
                System.arraycopy(dstIp, 0, out, 8, 16); System.arraycopy(srcIp, 0, out, 24, 16)
            } else {
                out[0] = 0x45; Net.putShort(out, 2, total); Net.putShort(out, 6, 0x4000); out[8] = 64; out[9] = 6
                System.arraycopy(dstIp, 0, out, 12, 4); System.arraycopy(srcIp, 0, out, 16, 4); Net.fillChecksum(out, 10, 0, 20)
            }
            Net.putShort(out, ipLen, dport); Net.putShort(out, ipLen + 2, sport)
            putSeq(out, ipLen + 4, seq); putSeq(out, ipLen + 8, ack)
            out[ipLen + 12] = 0x50; out[ipLen + 13] = flags.toByte(); Net.putShort(out, ipLen + 14, win)
            if (payloadLen > 0 && payload != null) System.arraycopy(payload, payloadOffset, out, ipLen + 20, payloadLen)
            fillTcpChecksum(srcIp, dstIp, out, ipLen, 20 + payloadLen)
            return out
        }
    }
}
