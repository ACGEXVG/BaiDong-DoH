package com.baidongdoh.pioneer

import android.content.Context
import android.net.ssl.SSLSockets
import java.util.concurrent.ScheduledFuture
import android.os.SystemClock
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import android.system.ErrnoException
import android.system.OsConstants
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.Semaphore
import javax.net.ssl.*

object DohClient {

    @Volatile var socketProtector: ((Socket) -> Boolean)? = null

    // 物理网络的 epoch 与 DoH 重置代次缺一不可，同一网络上重启 VPN 也要隔离旧请求。
    private data class Route(val epoch: Long, val generation: Long)
    @Volatile private var generation = 0L
    private fun current(r: Route) = r.generation == generation && r.epoch == PhysNet.epoch()
    private fun requireCurrent(r: Route) {
        if (!current(r) || Thread.currentThread().isInterrupted) throw LocalUnavailable()
    }
    private class LocalUnavailable : IOException()
    private class Unreachable : IOException()
    private class DnsServfail : IOException()
    private fun now() = SystemClock.elapsedRealtime()

    // 仅真实请求占用计时器。截止时直接关底层 socket，覆盖 TLS 握手、阻塞写和慢滴读。
    private val deadlines = ScheduledThreadPoolExecutor(1, java.util.concurrent.ThreadFactory { r ->
        Thread(r, "doh-deadline").apply { isDaemon = true }
    }).apply { removeOnCancelPolicy = true }
    private val sockets = HashSet<Socket>()

    // E-1：非交互窗口固定 3 分钟，普通缓存命中与业务流量都不延长它。
    // 到期只摘空闲连接；上一窗已借走的连接可完成当前查询，但不会回到新池。
    // 不依赖 AlarmManager。定时器在深睡中可以迟到，每次借、还、查询及亮屏都按经过时间补判。
    private const val WARM_MS = 180_000L
    private const val INTERACTIVE = Long.MAX_VALUE
    private const val COLD = 0L
    @Volatile private var trimAt = INTERACTIVE
    private var poolCycle = 0L
    private var trimTicket = 0L
    private var pendingTrim: ScheduledFuture<*>? = null
    private val trimmer = ScheduledThreadPoolExecutor(1, java.util.concurrent.ThreadFactory { r ->
        Thread(r, "doh-release").apply { isDaemon = true }
    }).apply { removeOnCancelPolicy = true }
    private val cacheHits = AtomicLong()
    private val tlsStarts = AtomicLong()
    private val idleReuses = AtomicLong()
    private val sleepCloses = AtomicLong()

    private fun cancelTrimLocked() {
        trimTicket++
        pendingTrim?.cancel(false)
        pendingTrim = null
    }

    private fun armTrimLocked() {
        if (trimAt == INTERACTIVE || trimAt == COLD || pendingTrim != null ||
            providers.none { it.pool.isNotEmpty() }) return
        val ticket = ++trimTicket
        pendingTrim = trimmer.schedule(Runnable {
            synchronized(this) {
                if (ticket != trimTicket) return@Runnable
                pendingTrim = null
            }
            trimIfDue()
            // 只处理调度时钟与 elapsedRealtime 的边界误差，不做周期性重试。
            synchronized(this) { if (ticket == trimTicket) armTrimLocked() }
        }, (trimAt - now()).coerceAtLeast(1L), TimeUnit.MILLISECONDS)
    }

    private fun expireLocked(at: Long): List<Conn>? {
        if (trimAt == COLD || at < trimAt) return null
        cancelTrimLocked()
        trimAt = COLD
        poolCycle++
        val close = ArrayList<Conn>()
        for (p in providers) while (p.pool.isNotEmpty()) {
            val c = p.pool.removeFirst()
            sockets.remove(c.plain)
            close.add(c)
        }
        return close
    }

    private fun retire(idle: List<Conn>?) {
        if (idle.isNullOrEmpty()) return
        for (c in idle) {
            runCatching { c.plain.close() }
            runCatching { c.ssl.close() }
        }
        sleepCloses.addAndGet(idle.size.toLong())
    }

    private fun trimIfDue() {
        val due = trimAt
        if (due != INTERACTIVE && due != COLD && now() >= due)
            retire(synchronized(this) { expireLocked(now()) })
    }

    // 由 VPN 控制线程调用。重复灭屏事件不会续期，亮屏不会预热或重置上游。
    internal fun setInteractive(active: Boolean, eventAt: Long = now()) {
        val expired = synchronized(this) {
            if (!active && trimAt == INTERACTIVE) trimAt = eventAt + WARM_MS
            val old = expireLocked(now())
            if (active) {
                trimAt = INTERACTIVE
                cancelTrimLocked()
            } else armTrimLocked()
            old
        }
        retire(expired)
    }

    // 仅日志页手动取样。前四项是进程累计，后两项为池快照、剩余保温毫秒（-1 表示交互）。
    internal fun powerCounters(): LongArray = synchronized(this) {
        longArrayOf(cacheHits.get(), tlsStarts.get(), idleReuses.get(), sleepCloses.get(),
            providers.sumOf { it.pool.size }.toLong(),
            if (trimAt == INTERACTIVE) -1L else (trimAt - now()).coerceAtLeast(0L))
    }


    // 仅由 DNS 水位日志按需读取。每项统计事件次数，不等于失败查询数，不含域名、地址或用户信息。
    private val noRoute = AtomicLong()
    private val protectFailures = AtomicLong()
    private val bindFailures = AtomicLong()
    private val unreachableErrors = AtomicLong()
    private val allCooling = AtomicLong()
    private val upstreamServfail = AtomicLong()
    internal fun failureSummary() =
        "DoH事件累计 无物理网=${noRoute.get()} 保护失败=${protectFailures.get()} 绑定失败=${bindFailures.get()} " +
        "无路由=${unreachableErrors.get()} 全部冷却=${allCooling.get()} 上游SERVFAIL=${upstreamServfail.get()}"

    private const val CONNECT_TIMEOUT_MS = 1500      // 【第十五批】2s→1.5s：商用 DoH IP 建连普遍 <300ms
    private const val READ_TIMEOUT_MS = 2000         // 【第十五批】2.5s→2s：正常响应 <500ms

    // 【第十五批】空闲 90s 内连接仍可复用（旧 30s 命中率低）；池上限 3 条
    private const val CONN_IDLE_MS = 90_000L
    private const val POOL_MAX = 3

    private const val COOLDOWN_429_MS = 20_000L
    // 【v14 上游故障快败】网络超时冷却改指数递增：故障期不再每次查询都白等满超时
    private const val COOLDOWN_NET_BASE_MS = 2_000L
    private const val COOLDOWN_NET_MAX_MS = 30_000L
    // 【第十五批】单次解析总预算 7s→4s：超过用户可感知的卡顿阈值
    internal const val RESOLVE_BUDGET_MS = 4_000L
    private const val FAIL_STREAK_LIMIT = 3
    private const val READ_LIMIT_BYTES = 65535
    // 【修复批】复用连接失败计数（池内半关闭死连接的直接证据），装机日志可见
    private val reusedConnFails = AtomicLong()

    /** 复用连接失败累计（诊断用） */
    fun reusedConnFailCount(): Long = reusedConnFails.get()

    private const val PIN_ALI = "sha256/pa14rFR/bBJ25OSjCswaXu6YKWgQ2BDY5jhRRicqeik="
    private const val TOFU_PREFS = "doh_tofu"

    private class HttpStatusException(val code: Int) : Exception("HTTP $code")

    /** 【第十五批】池化连接实体：可复用的 TLS 连接＋流（受 Provider.permits 并发约束） */
    private class Conn(
        val route: Route,
        val plain: Socket,
        val ssl: SSLSocket,
        val input: BufferedInputStream,
        val output: OutputStream,
        @Volatile var lastUsedAt: Long,
        val cycle: Long
    )

    private class Provider(
        val name: String,
        val ip: String,
        val host: String,
        val pinnedSpki: String?
    ) {
        @Volatile var tofuSpki: String? = null
        @Volatile var factory: SSLSocketFactory? = null
        @Volatile var failStreak = 0
        @Volatile var cooldownUntil = 0L
        @Volatile var netCooldownMs = COOLDOWN_NET_BASE_MS   // 【v14】指数冷却当前值
        @Volatile var limitedUntil = 0L
        // 【第十七批】最近一次握手看到的叶子证书到期时间（epoch 毫秒，0=未知）
        @Volatile var lastNotAfter: Long = 0L

        // ---- 【第十五批】连接池＋并发许可：同上游最多 POOL_MAX 个查询真并行（旧版串行排队）----
        val pool = java.util.ArrayDeque<Conn>()  // 受 DohClient 锁保护
        val permits = Semaphore(POOL_MAX)
        val header = ("POST /dns-query HTTP/1.1\r\nHost: $host\r\n" +
            "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n" +
            "Content-Length: ").toByteArray(Charsets.US_ASCII)
    }

    private val providers = listOf(
        Provider("ali", "223.5.5.5", "dns.alidns.com", PIN_ALI),
        Provider("tencent", "1.12.12.12", "doh.pub", null),
        Provider("sm", "106.55.91.174", "sm2.doh.pub", null)
    )

    @Volatile private var tofuPrefs: android.content.SharedPreferences? = null
    @Volatile private var preferred: Provider? = null

    fun init(ctx: Context) {
        if (tofuPrefs != null) return
        synchronized(this) {
            if (tofuPrefs != null) return
            val p = ctx.applicationContext.getSharedPreferences(TOFU_PREFS, Context.MODE_PRIVATE)
            for (prov in providers) {
                val saved = p.getString("spki_${prov.name}", null)
                if (saved != null) prov.tofuSpki = saved
                // 【第十七批】恢复证书到期时间（日志页显示剩余有效期）
                val na = p.getLong("notAfter_${prov.name}", 0L)
                if (na > 0L) prov.lastNotAfter = na
            }
            tofuPrefs = p
        }
    }

    private fun saveTofu(p: Provider, spki: String) {
        p.tofuSpki = spki
        try { tofuPrefs?.edit()?.putString("spki_${p.name}", spki)?.apply() } catch (_: Throwable) {}
    }

    /** 不预热、不主动重查。开关或换网后，旧连接、旧失败样本不得回灌新代。 */
    fun wakeUp() {
        val idle = ArrayList<Conn>()
        val old = synchronized(this) {
            generation++
            cancelTrimLocked()
            preferred = null
            for (p in providers) {
                p.failStreak = 0
                p.cooldownUntil = 0L
                p.netCooldownMs = COOLDOWN_NET_BASE_MS
                // 保留 HTTP 429 截止时间和 SPKI，物理网重选不能绕开服务端限流或证书检查。
                idle.addAll(p.pool)
                p.pool.clear()
            }
            QosWatch.reset()
            SwitchCoordinator.reset()
            sockets.toList().also { sockets.clear() }
        }
        // 关闭也在锁外，包括正在 connect / TLS 握手和从池中借出的底层连接。
        old.forEach { runCatching { it.close() } }
        idle.forEach { runCatching { it.ssl.close() } }
        PoisonWatch.reset()
    }

    fun resolve(query: ByteArray, startedAt: Long = now()): ByteArray? {
        // UDP 和本地 TCP 都只接收单问题、标准查询，畸形包不能触发多上游重试。
        if (query.size < 17 || (query[2].toInt() and 0xf8) != 0 ||
            !DohCache.sameQuestion(query, query)) return null
        trimIfDue()
        val deadline = startedAt + RESOLVE_BUDGET_MS
        if (now() >= deadline) return null
        val key = DohCache.keyOf(query)
        if (key != null) DohCache.fresh(query, key)?.let { cacheHits.incrementAndGet(); return filterAnswer(it) }
        // 若处理本次真实请求时恰好换网，允许在原预算内跟随一次。无网只查未过期缓存。
        repeat(2) {
            if (Thread.currentThread().isInterrupted || now() >= deadline) return null
            val route = Route(PhysNet.epoch(), generation)
            if (PhysNet.current() == null) {
                noRoute.incrementAndGet()
                return null
            }
            if (socketProtector == null) return null
            val answer = if (key == null) {
                filterAnswer(resolveInner(query, route, deadline))
            } else {
                DohCache.withInflight("${route.generation}:${route.epoch}:$key", deadline) {
                    DohCache.fresh(query, key)?.let { cacheHits.incrementAndGet(); return@withInflight filterAnswer(it) }
                    val result = filterAnswer(resolveInner(query, route, deadline))
                    synchronized(this) {
                        if (result != null && current(route)) DohCache.put(query, result, key)
                    }
                    result
                }
            }
            if (current(route)) return answer
        }
        return null
    }

    private fun filterAnswer(r: ByteArray?): ByteArray? {
        if (r == null) return null
        if (!AppPrefs.rebindFilterEnabled) return r
        if (!RebindFilter.isRebind(r)) return r
        // 【v8 B3·拦截统计】计数 + 30 秒节流日志：装机数据用于确认是否误伤
        Stats.rebindBlocked.incrementAndGet()
        rebindLog()
        return null
    }

    // 【v8 B3】拦截节流日志：30 秒最多一条，带累计计数
    private var lastRebindLogAt = 0L
    private var rebindLogDropped = 0L
    @Synchronized
    private fun rebindLog() {
        val now = now()
        if (now - lastRebindLogAt < 30_000L) {
            rebindLogDropped++
            return
        }
        lastRebindLogAt = now
        val dropped = rebindLogDropped
        rebindLogDropped = 0
        SafeLogger.w(
            "rebind",
            if (dropped > 0) "[rebind] 拦截重绑定应答（30s 节流，期间另 $dropped 条未记）累计 ${Stats.rebindBlocked.get()} 次"
            else "[rebind] 拦截重绑定应答，累计 ${Stats.rebindBlocked.get()} 次"
        )
    }

    private fun ready(p: Provider, at: Long) = at >= p.cooldownUntil && at >= p.limitedUntil

    private fun resolveInner(query: ByteArray, route: Route, deadline: Long): ByteArray? {
        val ordered = synchronized(this) {
            if (!current(route)) return null
            val at = now()
            val eligible = providers.filter { ready(it, at) }
            if (eligible.isEmpty()) {
                allCooling.incrementAndGet()
                return null
            }
            maybeSwitch(eligible)
            eligible.sortedBy { if (it === preferred) 0 else 1 }
        }
        for ((i, p) in ordered.withIndex()) {
            val remaining = deadline - now()
            if (remaining <= 0L || !current(route) || Thread.currentThread().isInterrupted) return null
            // 忙碌优先换另一家，最后一个候选也只能等到本次真实请求的截止时间。
            val wait = if (i == ordered.lastIndex) remaining else minOf(remaining, 80L)
            try {
                if (!p.permits.tryAcquire(wait, TimeUnit.MILLISECONDS)) continue
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
            try {
                val t0 = now()
                if (t0 >= deadline || !current(route)) return null
                if (!ready(p, t0)) continue
                val (body, reused) = queryOne(p, query, route, deadline)
                val elapsed = (now() - t0).coerceAtLeast(0L)
                synchronized(this) {
                    if (!current(route)) return null
                    p.failStreak = 0
                    p.cooldownUntil = 0L
                    p.netCooldownMs = COOLDOWN_NET_BASE_MS
                    // 临时借用备用上游不能直接覆盖首选。原首选已进入冷却时才申请故障转移。
                    val cur = preferred
                    if (cur == null) preferred = p
                    else if (p !== cur && !ready(cur, now())) switchTo(cur, p, "故障转移")
                    QosWatch.recordOk(p.name, elapsed)
                    NetWatch.recordOk(p.name, elapsed)
                    RttStats.recordDoh(elapsed)   // 【vc122】DoH 响应 RTT 直方图（被动聚合现成耗时）
                }
                if (reused && current(route)) runCatching {
                    EngineBridge.engineRttSample(providers.indexOf(p), (elapsed * 1000L).coerceIn(1L, Int.MAX_VALUE.toLong()).toInt())
                }
                return body
            } catch (_: LocalUnavailable) {
                return null
            } catch (_: Unreachable) {
                if (!current(route)) return null
                // 只接受真实 connect 的系统错误。无路由不是供应商故障，不记入 QoS 或指数冷却。
                unreachableErrors.incrementAndGet()
                PhysNet.unreachable(route.epoch)
                synchronized(this) {
                    if (!current(route)) return null
                    p.cooldownUntil = maxOf(p.cooldownUntil, now() + 500L)
                }
            } catch (_: DnsServfail) {
                upstreamServfail.incrementAndGet()
                RttStats.recordDohFail()   // 【vc122】
                // 服务端针对单个域名返回 SERVFAIL，换一家，不据此封锁整个上游。
                continue
            } catch (e: Exception) {
                synchronized(this) {
                    if (!current(route) || Thread.currentThread().isInterrupted) return null
                    QosWatch.recordFail(p.name)
                    NetWatch.recordFail(p.name)
                    RttStats.recordDohFail()   // 【vc122】
                    noteFailure(p, e)
                }
            } finally {
                p.permits.release()
            }
        }
        return null
    }

    private fun noteFailure(p: Provider, e: Exception) {
        val at = now()
        if (e is HttpStatusException && e.code == 429) {
            p.limitedUntil = at + COOLDOWN_429_MS
            SafeLogger.w("doh", "${p.name} HTTP 429，暂停 20 秒")
            return
        }
        if (e is SSLPeerUnverifiedException) {
            p.cooldownUntil = at + 60_000L
            SafeLogger.w("doh", "${p.name} 证书校验失败，暂停 60 秒")
            return
        }
        if (at < p.cooldownUntil) return
        if (++p.failStreak >= FAIL_STREAK_LIMIT) {
            p.cooldownUntil = at + p.netCooldownMs
            p.netCooldownMs = (p.netCooldownMs * 2).coerceAtMost(COOLDOWN_NET_MAX_MS)
            p.failStreak = 0
        }
        SafeLogger.w("doh", "${p.name} 请求失败 ${e.javaClass.simpleName}，冷却 ${(p.cooldownUntil - at).coerceAtLeast(0L)}ms")
    }

    // 调用方均持有 DohClient 锁，allow、改首选与 note 不允许其他选路操作插入。
    private fun maybeSwitch(eligible: List<Provider>) {
        val cur = preferred ?: return
        if (cur !in eligible) return
        val better = QosWatch.evaluate(cur.name, eligible.map { it.name }) ?: return
        val target = eligible.firstOrNull { it.name == better } ?: return
        switchTo(cur, target, "被动延迟统计")
    }

    @Synchronized
    fun emergencySwitch(reason: String, expectedEpoch: Long = PhysNet.epoch()): Boolean {
        if (PhysNet.current() == null || PhysNet.epoch() != expectedEpoch) return false
        val cur = preferred ?: return false
        val at = now()
        val target = providers.filter { it !== cur && ready(it, at) }
            .minByOrNull { QosWatch.median(it.name) ?: Long.MAX_VALUE } ?: return false
        return switchTo(cur, target, reason)
    }

    private fun switchTo(cur: Provider, target: Provider, reason: String): Boolean {
        if (cur === target || !SwitchCoordinator.allow(cur.name, target.name)) return false
        preferred = target
        SwitchCoordinator.note(cur.name, target.name)
        SafeLogger.i("qos", "$reason，${cur.name} → ${target.name}")
        return true
    }

    private fun takeIdle(p: Provider, route: Route): Conn? {
        while (true) {
            var retired: List<Conn>?
            val c = synchronized(this) {
                requireCurrent(route)
                val at = now()
                retired = expireLocked(at)
                // 只有确实要访问上游的请求才能从冷态进入下一窗。没有闲置连接就不安排任务。
                if (trimAt == COLD) trimAt = at + WARM_MS
                val next = p.pool.pollFirst()
                if (pendingTrim != null && providers.none { it.pool.isNotEmpty() }) cancelTrimLocked()
                next
            }
            retire(retired)
            if (c == null) return null
            if (c.route == route && !c.plain.isClosed && now() - c.lastUsedAt <= CONN_IDLE_MS) {
                idleReuses.incrementAndGet()
                return c
            }
            closeSocket(c.plain, c.ssl)
        }
    }

    private fun releaseConn(p: Provider, c: Conn) {
        var kept = false
        var expired = false
        val old = synchronized(this) {
            val at = now()
            val retired = expireLocked(at)
            expired = c.cycle != poolCycle || trimAt == COLD
            if (!expired && current(c.route) && !c.plain.isClosed && p.pool.size < POOL_MAX) {
                c.lastUsedAt = at
                p.pool.offerFirst(c)
                armTrimLocked()
                kept = true
            }
            retired
        }
        retire(old)
        if (!kept) {
            closeSocket(c.plain, c.ssl)
            if (expired) sleepCloses.incrementAndGet()
        }
    }

    private fun closeSocket(plain: Socket, ssl: SSLSocket?) {
        synchronized(this) { sockets.remove(plain) }
        runCatching { plain.close() }
        runCatching { ssl?.close() }
    }

    private fun timeoutUntil(deadline: Long, maxMs: Int): Int {
        val left = deadline - now()
        if (left <= 0) throw SocketTimeoutException()
        return minOf(left, maxMs.toLong()).toInt()
    }

    private fun routeError(e: IOException): Boolean =
        generateSequence<Throwable>(e) { it.cause }.take(8).any {
            it is ErrnoException && (it.errno == OsConstants.ENETUNREACH || it.errno == OsConstants.ENONET)
        }

    private fun newConn(p: Provider, route: Route, plain: Socket, deadline: Long): Conn {
        val cycle = synchronized(this) {
            requireCurrent(route)
            sockets.add(plain)
            poolCycle
        }
        // 调用方从创建 plain 开始持有关闭责任，任何初始化、保护、绑定或连接失败均释放 fd。
        plain.bind(InetSocketAddress(0))
        if (runCatching { socketProtector?.invoke(plain) }.getOrNull() != true) {
            protectFailures.incrementAndGet()
            throw LocalUnavailable()
        }
        requireCurrent(route)
        if (!PhysNet.bind(plain)) {
            bindFailures.incrementAndGet()
            throw LocalUnavailable()
        }
        requireCurrent(route)
        plain.tcpNoDelay = true
        try {
            plain.connect(InetSocketAddress(p.ip, 443), timeoutUntil(deadline, CONNECT_TIMEOUT_MS))
        } catch (e: IOException) {
            if (routeError(e)) throw Unreachable()
            throw e
        }
        requireCurrent(route)
        val ssl = factoryOf(p).createSocket(plain, p.host, 443, true) as SSLSocket
        try {
            ssl.enabledProtocols = arrayOf("TLSv1.2", "TLSv1.3")
            ssl.sslParameters = ssl.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
            ssl.soTimeout = timeoutUntil(deadline, READ_TIMEOUT_MS)
            // 只使用平台提供的会话缓存，不持久化票据，不改变主机名、系统信任链和 SPKI 检查。
            if (SSLSockets.isSupportedSocket(ssl)) SSLSockets.setUseSessionTickets(ssl, true)
            tlsStarts.incrementAndGet()
            ssl.startHandshake()
            requireCurrent(route)
            verifyPin(p, ssl)
            return Conn(route, plain, ssl, BufferedInputStream(ssl.getInputStream(), 8192), ssl.getOutputStream(), now(), cycle)
        } catch (e: Throwable) {
            runCatching { plain.close() }
            runCatching { ssl.close() }
            throw e
        }
    }

    /** 复用连接发生传输错误时只允许一次新建，HTTP 限流、DNS SERVFAIL 不在同一路重发。 */
    private fun queryOne(p: Provider, query: ByteArray, route: Route, deadline: Long): Pair<ByteArray, Boolean> {
        var idle = takeIdle(p, route)
        while (true) {
            val reused = idle != null
            val plain = idle?.plain ?: Socket()
            var conn: Conn? = idle
            var returned = false
            val pending = AtomicBoolean(true)
            try {
                val delay = timeoutUntil(deadline, RESOLVE_BUDGET_MS.toInt())
                val alarm = deadlines.schedule(Runnable {
                    if (pending.compareAndSet(true, false)) runCatching { plain.close() }
                }, delay.toLong(), TimeUnit.MILLISECONDS)
                try {
                    val c = idle ?: newConn(p, route, plain, deadline)
                    conn = c
                    requireCurrent(route)
                    c.ssl.soTimeout = timeoutUntil(deadline, READ_TIMEOUT_MS)
                    c.output.write(buildRequest(p, query))
                    c.output.flush()
                    c.ssl.soTimeout = timeoutUntil(deadline, READ_TIMEOUT_MS)
                    val (body, keepAlive) = readHttpResponse(c.input)
                    if (!pending.compareAndSet(true, false) || now() >= deadline) throw SocketTimeoutException()
                    requireCurrent(route)
                    validateDnsId(query, body)
                    if (keepAlive) {
                        releaseConn(p, c)
                        returned = true
                    }
                    if ((body[3].toInt() and 15) == 2) throw DnsServfail()
                    return body to reused
                } finally {
                    pending.set(false)
                    alarm.cancel(false)
                }
            } catch (e: IOException) {
                if (!reused || e is LocalUnavailable || e is DnsServfail || now() >= deadline) throw e
                reusedConnFails.incrementAndGet()
                idle = null
            } finally {
                if (!returned) closeSocket(plain, conn?.ssl)
            }
        }
    }

    private val httpTail = "\r\nConnection: keep-alive\r\n\r\n".toByteArray(Charsets.US_ASCII)

    // 固定头按上游生成一次。头与查询体合成一次 write，不改变 HTTP 或 DNS 字节。
    private fun buildRequest(p: Provider, query: ByteArray): ByteArray {
        val size = query.size.toString()
        val prefix = p.header
        val out = ByteArray(prefix.size + size.length + httpTail.size + query.size)
        prefix.copyInto(out)
        for (i in size.indices) out[prefix.size + i] = size[i].code.toByte()
        httpTail.copyInto(out, prefix.size + size.length)
        query.copyInto(out, out.size - query.size)
        return out
    }

    /** 【第十五批】DNS 应答 ID 必须与请求 ID 一致（池化并发后防串包/劫持的硬校验） */
    private fun validateDnsId(query: ByteArray, body: ByteArray) {
        if (query.size < 12 || body.size < 12 || (body[2].toInt() and 0x80) == 0)
            throw IllegalStateException("应答无效")
        val qid = ((query[0].toInt() and 0xFF) shl 8) or (query[1].toInt() and 0xFF)
        val rid = ((body[0].toInt() and 0xFF) shl 8) or (body[1].toInt() and 0xFF)
        if (qid != rid || !DohCache.sameQuestion(query, body)) throw IllegalStateException("DNS 问题或 ID 不匹配")
    }

    /** 返回 (DNS body, 连接是否可复用) */
    private fun readHttpResponse(input: InputStream): Pair<ByteArray, Boolean> {
        val header = readHttpHeader(input)
        val code = header.substringAfter(" ", "").substringBefore(" ").toIntOrNull()
            ?: throw IllegalStateException("HTTP 状态异常")
        if (code != 200) throw HttpStatusException(code)

        val serverClose = header.lineSequence().any {
            it.startsWith("Connection:", ignoreCase = true) && it.contains("close", ignoreCase = true)
        }
        // 【第十五批】支持 chunked（RFC 7230：优先于 Content-Length 判断）——
        // 旧版遇 chunked 直接判死上游，误杀合法响应
        val chunked = header.contains("Transfer-Encoding:", ignoreCase = true) &&
            header.contains("chunked", ignoreCase = true)

        val cl = parseContentLength(header)
        val body = when {
            chunked -> readChunked(input)
            cl != null -> {
                if (cl < 12) throw IllegalStateException("应答过短")
                if (cl > READ_LIMIT_BYTES) throw IllegalStateException("响应超过上限")
                readExact(input, cl)
            }
            // 无长度：只能读到 EOF，连接已死不可复用（DeepSeek 稿此处误标可复用，已修正）
            else -> return readToEof(input).also {
                if (it.size < 12) throw IllegalStateException("应答过短")
            } to false
        }
        if (body.size < 12) throw IllegalStateException("应答过短")
        return body to !serverClose
    }

    private fun readHttpHeader(input: InputStream): String {
        val buf = ByteArrayOutputStream(512)
        var t0 = -1; var t1 = -1; var t2 = -1; var t3 = -1
        while (true) {
            val b = input.read()
            if (b < 0) throw IOException("读取响应头时连接被关闭")
            buf.write(b)
            t0 = t1; t1 = t2; t2 = t3; t3 = b
            if (t0 == 13 && t1 == 10 && t2 == 13 && t3 == 10) break
            if (buf.size() > 16384) throw IllegalStateException("响应头过大")
        }
        return buf.toString("US-ASCII")
    }

    private fun parseContentLength(header: String): Int? {
        for (line in header.lineSequence()) {
            if (line.startsWith("Content-Length:", ignoreCase = true)) {
                return line.substringAfter(':').trim().toIntOrNull()
            }
        }
        return null
    }

    private fun readExact(input: InputStream, n: Int): ByteArray {
        val b = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(b, off, n - off)
            if (r < 0) throw IOException("body 读取提前 EOF")
            off += r
        }
        return b
    }

    private fun readToEof(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (true) {
            val r = input.read(buf)
            if (r < 0) break
            out.write(buf, 0, r)
            if (out.size() > READ_LIMIT_BYTES) throw IllegalStateException("响应过大")
        }
        return out.toByteArray()
    }

    /** 读一行（去 CRLF）；EOF 返回 null */
    private fun readLine(input: InputStream): String? {
        val buf = ByteArrayOutputStream(64)
        while (true) {
            val b = input.read()
            if (b < 0) return if (buf.size() == 0) null else buf.toString("US-ASCII")
            if (b == 10) return buf.toString("US-ASCII").removeSuffix("\r")
            buf.write(b)
            if (buf.size() > 1024) throw IllegalStateException("chunked 行过长")
        }
    }

    /** 【第十五批】chunked 解码：结束标志明确时连接可复用 */
    private fun readChunked(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        while (true) {
            val line = readLine(input) ?: throw IOException("chunked EOF")
            if (line.isEmpty()) continue
            val size = line.substringBefore(';').trim().toIntOrNull(16)
                ?: throw IllegalStateException("chunked 长度异常")
            if (size == 0) {
                // 读 trailer 直到空行；无结束标志则连接状态不明（EOF 抛错）
                while (true) {
                    val t = readLine(input) ?: throw IOException("chunked trailer EOF")
                    if (t.isEmpty()) break
                }
                break
            }
            if (size < 0 || size > READ_LIMIT_BYTES - out.size()) throw IllegalStateException("响应过大")
            out.write(readExact(input, size))
            if (out.size() > READ_LIMIT_BYTES) throw IllegalStateException("响应过大")
            readLine(input)   // chunk 尾部 CRLF
        }
        return out.toByteArray()
    }

    // ============================================================
    // 系统信任链和 HTTPS 主机名先通过，再精确核对/首次保存 SPKI。会话复用也做核对。
    // ============================================================

    private fun factoryOf(p: Provider): SSLSocketFactory = synchronized(p) {
        p.factory?.let { return@synchronized it }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, null, null)
        runCatching {
            ctx.clientSessionContext.sessionCacheSize = 16
            ctx.clientSessionContext.sessionTimeout = 600
        }
        ctx.socketFactory.also { p.factory = it }
    }

    private fun verifyPin(p: Provider, ssl: SSLSocket) {
        val leaf = ssl.session.peerCertificates.firstOrNull() as? X509Certificate
            ?: throw SSLPeerUnverifiedException("缺少证书")
        val actual = spkiOf(leaf)
        synchronized(p) {
            val expected = p.pinnedSpki ?: p.tofuSpki
            if (expected == null) saveTofu(p, actual)
            else if (actual != expected) throw SSLPeerUnverifiedException("SPKI 不匹配")
            if (p.lastNotAfter != leaf.notAfter.time) recordNotAfter(p, leaf)
        }
    }

    private fun spkiOf(cert: X509Certificate): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
        return "sha256/" + android.util.Base64.encodeToString(digest, android.util.Base64.NO_WRAP)
    }

    /** 【第十七批】记录叶子证书到期时间：内存＋盘各一份，日志页显示剩余有效期 */
    private fun recordNotAfter(p: Provider, cert: X509Certificate) {
        val t = try { cert.notAfter.time } catch (_: Throwable) { return }
        p.lastNotAfter = t
        try { tofuPrefs?.edit()?.putLong("notAfter_${p.name}", t)?.apply() } catch (_: Throwable) {}
    }

    /** 【第十七批】剩余有效期文案：未知 / 已过期 / 剩余 X天X小时 */
    private fun expiryText(p: Provider): String {
        val na = p.lastNotAfter
        if (na <= 0L) return "有效期未知（待首次握手）"
        val remain = na - System.currentTimeMillis()
        if (remain <= 0L) return "证书已过期"
        val d = remain / 86400000L
        val h = (remain % 86400000L) / 3600000L
        return if (d > 0L) "剩余${d}天${h}小时" else "剩余${h}小时"
    }

    fun fingerprintLines(): List<String> = providers.map { p ->
        val known = p.pinnedSpki ?: p.tofuSpki
        val kind = if (p.pinnedSpki != null) "钉住" else "TOFU"
        "${p.name} $kind: ${known ?: "—"}\n  ${expiryText(p)}"
    }
}
