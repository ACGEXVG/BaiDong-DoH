package com.baidongdoh.pioneer

import android.net.InetAddresses
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * 每条本地控制连接只处理一条请求。会话、令牌、已接收连接和工作池一起失效。
 * C ip port ms requestId → OK requestId timeoutMs epoch，R ip ok port errno epoch，D 报告读端异常退出。
 * Kotlin 在 JNI 内同步借出原 fd。Go 自行 dup，按请求 ID 领取，超时与关闭均回收。
 */
object ProtectBridge {
    @Volatile var socketProtector: ((Int) -> Boolean)? = null
    private class Session(val hi: Int, val lo: Int, val dead: () -> Unit) {
        val server = ServerSocket()
        val clients = ConcurrentHashMap.newKeySet<Socket>()
        val pool = ThreadPoolExecutor(4, 16, 20L, TimeUnit.SECONDS, LinkedBlockingQueue(32),
            { r -> Thread(r, "protect-bridge").apply { isDaemon = true } }
        ).apply { allowCoreThreadTimeOut(true) }
    }
    @Volatile private var session: Session? = null
    private val ledgerSeq = AtomicLong()
    private val localRejects = AtomicLong()
    private val cooled = AtomicLong()
    private val routeFailures = AtomicLong()
    private val upstreamDead = AtomicLong()

    private const val IP_MS = 60_000L
    private const val SUBNET_MS = 30_000L
    private const val TRUST_MS = 300_000L
    // 上游死亡诊断：首次达 20 次告警，之后每 100 次再报一次。
    private const val UPSTREAM_DEAD_FIRST = 20L
    private const val UPSTREAM_DEAD_EVERY = 100L
    private class Penalty(val until: Long, var checkAt: Long, val round: Int)
    private class Subnet {
        var success = -1L
        var penalty: Penalty? = null
        val hits = linkedMapOf<String, Long>()
    }
    private val ips = LinkedHashMap<String, Penalty>(256, 0.75f, true)
    private val nets = LinkedHashMap<String, Subnet>(32, 0.75f, true)
    private var penaltiesEpoch = -1L
    private var lastSuccess = -1L
    private var lastRouteError = -1L

    private fun alignEpoch(epoch: Long) {
        if (penaltiesEpoch != epoch) onNetworkChanged()
    }

    @Synchronized fun onNetworkChanged() {
        penaltiesEpoch = PhysNet.epoch()
        ips.clear()
        nets.clear()
        lastSuccess = -1L
        lastRouteError = -1L
        upstreamDead.set(0)
        RttStats.resetOnNetworkChange()   // 【vc122】换网清分钟环，旧网样本不混入新网曲线
    }

    private fun subnet(ip: String): String? {
        // 不按 IPv6 /32 封禁整个运营商。只保留 IPv4 原有 /16。
        if (':' in ip) return null
        val parts = ip.split('.')
        return if (parts.size == 4) parts[0] + "." + parts[1] else null
    }

    private fun penalty(old: Penalty?, now: Long, duration: Long): Penalty {
        val r = if (old == null || now >= old.until) 0 else (old.round + 1).coerceAtMost(4)
        return Penalty(now + duration, now + (5_000L shl r).coerceAtMost(duration), r)
    }

    @Synchronized private fun timeout(ip: String, ms: Int, epoch: Long): Int {
        if (epoch != PhysNet.epoch() || PhysNet.current() == null) return 0
        alignEpoch(epoch)
        val now = SystemClock.elapsedRealtime()
        val host = ips[ip]?.takeIf { it.until > now }
        val group = subnet(ip)?.let { nets[it]?.penalty }?.takeIf { it.until > now }
        if (host == null && group == null) return ms
        if ((host != null && now < host.checkAt) || (group != null && now < group.checkAt)) {
            cooled.incrementAndGet()
            return 0
        }
        // 仅放行当前真实连接，不发任何额外包。两层都允许才消费本轮机会。
        if (host != null) host.checkAt = now + (5_000L shl host.round)
        if (group != null) group.checkAt = now + (5_000L shl group.round)
        return minOf(ms, 1_000)
    }

    @Synchronized private fun report(s: Session, p: List<String>) {
        val epoch = PhysNet.epoch()
        if (session !== s || p.size != 6 || p[5].toLongOrNull() != epoch ||
            PhysNet.current() == null) return
        alignEpoch(epoch)
        val ip = p[1]
        val port = p[3].toIntOrNull() ?: return
        if (port !in 1..65535 || !InetAddresses.isNumericAddress(ip)) return
        val now = SystemClock.elapsedRealtime()
        val sub = subnet(ip)
        if (p[2] == "1") {
            val dead = upstreamDead.getAndSet(0)
            if (dead >= UPSTREAM_DEAD_FIRST) {
                SafeLogger.i("bridge", "上游恢复（此前连续 $dead 次建连超时）")
            }
            ips.remove(ip)
            lastSuccess = now
            if (sub != null) {
                val n = nets.getOrPut(sub) { Subnet() }
                n.success = now
                n.penalty = null
                n.hits.clear()
                if (nets.size > 32) nets.remove(nets.keys.first())
            }
            return
        }
        if (p[2] != "0") return
        if (p[4] == "ENETUNREACH" || p[4] == "ENONET" || p[4] == "ENETDOWN") {
            routeFailures.incrementAndGet()
            if (sub != null) lastRouteError = now
            return
        }
        // 上游死亡诊断：物理网已绑定、fd 已交给引擎，仍连续超时多为 WiFi 无外网。
        // 白洞自己的 DoH 建连也计入，放在 DoH 端口早退之前。
        if (p[4] == "TIMEOUT" || p[4] == "ETIMEDOUT") {
            val dead = upstreamDead.incrementAndGet()
            if (dead == UPSTREAM_DEAD_FIRST ||
                (dead > UPSTREAM_DEAD_FIRST && (dead - UPSTREAM_DEAD_FIRST) % UPSTREAM_DEAD_EVERY == 0L)) {
                SafeLogger.w("bridge", "物理网已绑定但上游连续 $dead 次建连超时——疑似 WiFi 无外网（断网或被攻击），可关 VPN 直连验证")
            }
        }
        if (port in 13861..63861 && port % 10000 == 3861) return
        // 只对超时做负缓存。拒绝、无路由、本地资源不足不能证明整段失效。
        if (p[4] != "TIMEOUT" && p[4] != "ETIMEDOUT") return
        if (lastSuccess < 0 || now - lastSuccess > 30_000L ||
            (lastRouteError >= 0 && now - lastRouteError < 5_000L)) return
        ips[ip] = penalty(ips[ip], now, IP_MS)
        if (ips.size > 256) ips.remove(ips.keys.first())
        if (sub == null) return
        val n = nets.getOrPut(sub) { Subnet() }
        if (nets.size > 32) nets.remove(nets.keys.first())
        n.hits.entries.removeIf { now - it.value > 30_000L }
        n.hits[ip] = now
        val threshold = if (n.success >= 0 && now - n.success < TRUST_MS) 5 else 3
        if (n.hits.size >= threshold) {
            n.penalty = penalty(n.penalty, now, SUBNET_MS)
            n.hits.clear()
            SafeLogger.w("bridge", "同一 IPv4 段多目标超时，冷却 30 秒")
            // 不因 TCP 失败删除有效 DNS 答案，防止把失败放大成额外 DoH 流量。
        }
    }

    fun start(hi: Int, lo: Int, dead: () -> Unit): Int {
        stop()
        val s = Session(hi, lo, dead)
        session = s
        return try {
            s.server.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
            Thread({
                while (session === s) {
                    val client = try { s.server.accept() } catch (_: Exception) { break }
                    s.clients.add(client)
                    try {
                        check(session === s)
                        s.pool.execute { handle(s, client) }
                    } catch (_: Exception) {
                        s.clients.remove(client)
                        runCatching { client.close() }
                    }
                }
                if (session === s) s.dead()
            }, "protect-accept").apply { isDaemon = true }.start()
            s.server.localPort
        } catch (e: Exception) {
            stop()
            SafeLogger.e("bridge", "桥初始化失败", e)
            -1
        }
    }

    fun stop() {
        val old = session
        session = null
        if (old != null) {
            runCatching { old.server.close() }
            old.clients.forEach { runCatching { it.close() } }
            old.pool.shutdownNow()
        }
        onNetworkChanged()
    }

    private fun line(input: BufferedReader, max: Int): String? {
        val out = StringBuilder()
        while (out.length < max) {
            val ch = input.read()
            if (ch < 0) return null
            if (ch == 10) return out.toString().trimEnd()
            out.append(ch.toChar())
        }
        return null
    }

    private fun OutputStream.reply(msg: String) {
        write((msg + "\n").toByteArray(Charsets.UTF_8))
    }

    private fun handle(s: Session, socket: Socket) {
        try {
            if (session !== s) return
            socket.soTimeout = 2_000
            val input = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.UTF_8))
            val output = socket.getOutputStream()
            val hello = line(input, 80)?.split(' ') ?: return
            if (hello.size != 3 || hello[0] != "HI" ||
                hello[1].toLongOrNull() != (s.hi.toLong() and 0xffffffffL) ||
                hello[2].toLongOrNull() != (s.lo.toLong() and 0xffffffffL)) return
            val command = line(input, 4096) ?: return
            if (session !== s) return
            val p = command.split(' ', limit = 6)
            when (p[0]) {
                "C" -> open(s, p, output)
                "U" -> output.reply("ERR kotlin-udp")
                "R" -> { report(s, p); output.reply("OK") }
                "D" -> { s.dead(); output.reply("OK") }
                "P" -> {
                    if (p.size == 3) PoisonWatch.verify(p[1], p[2])
                    output.reply("SAME") // 不依据地址集差异重写目标。
                }
                "L" -> {
                    val msg = command.drop(2)
                    // 【vc122】RTT 统计喂入口：台账/TCP统计行在抽样过滤之前全量进直方图与分钟环
                    RttStats.ingest(msg)
                    if (msg.isNotBlank() && (!msg.contains("[台账]") || msg.contains("连不上") ||
                            msg.contains("复位") || ledgerSeq.incrementAndGet() % 30 == 0L)) {
                        // 新引擎普通台账已在本地桥之前抽样。旧版 [台账] 仍走上方的兼容限速。
                        SafeLogger.i("go", if (msg.startsWith("[台账抽样]")) msg.replaceFirst("[台账抽样]", "[台账]") else msg)
                        if (msg.contains("TCP统计")) SafeLogger.i("bridge",
                            "${PhysNet.counters()} 本地拒绝=${localRejects.get()} 冷却拒绝=${cooled.get()} 路由错误=${routeFailures.get()}")
                    }
                    output.reply("OK")
                }
                "X" -> output.reply("OK") // 无 fd 登记表，迟到的 X 不会命中新 fd。
                else -> output.reply("ERR badreq")
            }
        } catch (e: Exception) {
            if (session === s) SafeLogger.d("bridge", "控制通道已结束 ${e.javaClass.simpleName}")
        } finally {
            s.clients.remove(socket)
            runCatching { socket.close() }
        }
    }

    private fun open(s: Session, p: List<String>, out: OutputStream) {
        val requestId = p.getOrNull(4)?.toLongOrNull() ?: 0L
        val port = p.getOrNull(2)?.toIntOrNull() ?: 0
        val epoch = PhysNet.epoch()
        val ip = p.getOrNull(1) ?: ""
        if (p.size != 5 || requestId <= 0L || !InetAddresses.isNumericAddress(ip) ||
            port !in 1..65535 || port == 53 || ip.startsWith("0.0.0.") ||
            ip == "255.255.255.255" || PhysNet.current() == null) {
            localRejects.incrementAndGet()
            out.reply("ERR unavailable")
            return
        }
        val address = InetAddresses.parseNumericAddress(ip)
        val af = if (address.address.size == 16) OsConstants.AF_INET6 else OsConstants.AF_INET
        if (LanBlock.shouldDrop(address.address, if (address.address.size == 16) 6 else 4)) {
            out.reply("ERR lan")
            return
        }
        val ms = timeout(ip, (p[3].toIntOrNull() ?: 4000).coerceIn(1, 15000), epoch)
        if (ms == 0) { out.reply("ERR cooling"); return }
        try {
            val original = Os.socket(af, OsConstants.SOCK_STREAM, 0)
            try {
                ParcelFileDescriptor.dup(original).use { local ->
                    check(session === s && socketProtector?.invoke(local.fd) == true)
                    check(PhysNet.bindFd(original))
                    runCatching { Os.setsockoptInt(original, OsConstants.IPPROTO_TCP, OsConstants.TCP_NODELAY, 1) }
                    check(PhysNet.epoch() == epoch && session === s)
                    check(EngineBridge.engineOfferFd(requestId, local.fd) == 1)
                }
            } finally {
                runCatching { Os.close(original) }
            }
        } catch (e: Exception) {
            localRejects.incrementAndGet()
            out.reply("ERR open")
            return
        }
        // 这里只返回请求号。即使连接中断，Go 也会清理未领取的副本。
        out.reply("OK $requestId $ms $epoch")
    }
}
