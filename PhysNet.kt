package com.baidongdoh.pioneer

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities as Caps
import android.net.NetworkRequest
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import java.io.FileDescriptor
import java.net.DatagramSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicLong

/** 由服务在主线程订阅。只观察系统已有网络，绝不 requestNetwork 或主动探测。 */
internal object PhysNet {
    private val main = Handler(Looper.getMainLooper())
    private var cm: ConnectivityManager? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var listener: ((Boolean) -> Unit)? = null
    private data class Candidate(
        val caps: Caps, val blocked: Boolean = false, val link: LinkProperties? = null
    ) {
        val valid get() = caps.hasCapability(Caps.NET_CAPABILITY_VALIDATED)
        val wifi get() = caps.hasTransport(Caps.TRANSPORT_WIFI)
        val eligible get() = !blocked && !caps.hasTransport(Caps.TRANSPORT_VPN) &&
            caps.hasCapability(Caps.NET_CAPABILITY_NOT_VPN) &&
            caps.hasCapability(Caps.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(Caps.NET_CAPABILITY_NOT_SUSPENDED) &&
            !caps.hasCapability(Caps.NET_CAPABILITY_CAPTIVE_PORTAL)
        val rank get() = (if (valid) 8 else 0) +
            (if (caps.hasCapability(Caps.NET_CAPABILITY_NOT_METERED)) 2 else 0)
    }
    private val candidates = linkedMapOf<Network, Candidate>()
    private data class Route(val net: Network?, val epoch: Long, val info: Candidate?)
    @Volatile private var route = Route(null, 0, null)
    private var failureAt = -1L
    private var switchedAt = -1L
    private var avoid: Network? = null
    private val ok = AtomicLong()
    private val failed = AtomicLong()
    private val missing = AtomicLong()
    private val lastHint = AtomicLong(-1L)

    fun init(context: Context) {
        cm = context.applicationContext.getSystemService(ConnectivityManager::class.java)
    }

    fun current(): Network? = route.net
    fun epoch(): Long = route.epoch
    fun wifi(): Boolean = route.info?.wifi == true
    fun mtu(): Int = route.info?.link?.mtu?.takeIf { it in 1280..1500 } ?: TUN_MTU
    fun underlying(): Array<Network> = current()?.let { arrayOf(it) } ?: emptyArray()
    fun counters() = "绑定成功=${ok.get()} 失败=${failed.get()} 无路径=${missing.get()}"

    fun start(changed: (hadRoute: Boolean) -> Unit) {
        check(Looper.myLooper() == Looper.getMainLooper())
        stop()
        val manager = checkNotNull(cm)
        listener = changed
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(n: Network, caps: Caps) {
                if (callback !== this) return
                val old = candidates[n]
                candidates[n] = old?.copy(caps = caps) ?: Candidate(caps)
                schedule()
            }
            override fun onLinkPropertiesChanged(n: Network, link: LinkProperties) {
                if (callback !== this) return
                val old = candidates[n] ?: return
                candidates[n] = old.copy(link = link)
                schedule()
            }
            override fun onBlockedStatusChanged(n: Network, blocked: Boolean) {
                if (callback !== this) return
                val old = candidates[n] ?: return
                candidates[n] = old.copy(blocked = blocked)
                schedule()
            }
            override fun onLost(n: Network) {
                if (callback !== this) return
                candidates.remove(n)
                if (avoid == n) avoid = null
                if (current() == n) choose() else schedule()
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(Caps.NET_CAPABILITY_INTERNET)
            .addCapability(Caps.NET_CAPABILITY_NOT_VPN)
            .build()
        manager.registerNetworkCallback(request, cb, main)
        callback = cb
        // 仅启动时读一次默认网快照供建 TUN 选 MTU。后续只消费有序回调。
        runCatching {
            val n = manager.activeNetwork ?: return@runCatching
            val c = manager.getNetworkCapabilities(n) ?: return@runCatching
            val first = Candidate(c, link = manager.getLinkProperties(n))
            if (first.eligible) candidates[n] = first
        }
        choose(notify = false)
    }

    fun stop() {
        val old = callback
        callback = null
        main.removeCallbacks(select)
        if (old != null) runCatching { cm?.unregisterNetworkCallback(old) }
        listener = null
        candidates.clear()
        switchedAt = -1L
        failureAt = -1L
        avoid = null
        route = Route(null, route.epoch + 1, null)
    }

    private val select = Runnable { if (callback != null) choose() }
    private fun schedule() {
        if (!main.hasCallbacks(select)) main.post(select)
    }

    private fun choose(notify: Boolean = true) {
        val before = route
        val now = SystemClock.elapsedRealtime()
        val best = candidates.entries.filter { it.value.eligible }.maxByOrNull {
            val penalty = if (it.key == avoid && now - switchedAt < 30_000L) 6 else 0
            it.value.rank + (if (it.key == before.net) 1 else 0) - penalty
        }
        val n = best?.key
        val info = best?.value
        val prev = before.info?.link
        val next = info?.link
        // 相同网标识只在地址或默认路由真的变更时淘汰旧连接。
        val pathChanged = prev != null && next != null &&
            (prev.interfaceName != next.interfaceName ||
                prev.linkAddresses.map { it.address }.toSet() != next.linkAddresses.map { it.address }.toSet() ||
                prev.routes.filter { it.isDefaultRoute }.toSet() != next.routes.filter { it.isDefaultRoute }.toSet())
        if (before.net == n && !pathChanged) {
            route = before.copy(info = info)
            return
        }
        failureAt = -1L
        route = Route(n, before.epoch + 1, info)
        val label = if (info == null) "等待物理网络" else NetClassify.describe(info.caps)
        SafeLogger.i("net", "路径代次=${epoch()} $label 系统验证=${info?.valid == true} ${counters()}")
        if (notify) listener?.invoke(before.net != null)
    }

    /** 仅由真实 DoH 地址族的路由错误或物理绑定失败触发，绝不把普通 IPv6 目标失败算作全网断开。 */
    fun unreachable(epoch: Long) {
        val now = SystemClock.elapsedRealtime()
        val prev = lastHint.get()
        if (epoch != route.epoch || (prev >= 0 && now - prev < 150L) || !lastHint.compareAndSet(prev, now)) return
        main.post {
            val active = route
            if (active.epoch != epoch || active.net == null || callback == null) return@post
            if (failureAt < 0 || now - failureAt > 8_000L) {
                failureAt = now
                return@post
            }
            if (switchedAt >= 0 && now - switchedAt < 30_000L) return@post
            if (candidates.none { it.key != active.net && it.value.eligible && it.value.valid }) return@post
            switchedAt = now
            avoid = active.net
            choose()
        }
    }

    fun bind(socket: Socket) = bindUsing { it.bindSocket(socket) }
    fun bind(socket: DatagramSocket) = bindUsing { it.bindSocket(socket) }
    fun bindFd(fd: FileDescriptor) = bindUsing { it.bindSocket(fd) }

    private inline fun bindUsing(block: (Network) -> Unit): Boolean {
        val r = route
        val net = r.net
        if (net == null) {
            missing.incrementAndGet()
            return false
        }
        return try {
            block(net)
            if (r.epoch != epoch()) return false
            if (ok.incrementAndGet() == 1L) SafeLogger.i("net", "首次物理绑定成功 代次=${r.epoch}")
            true
        } catch (e: Exception) {
            val errors = failed.incrementAndGet()
            if (errors == 1L || errors % 100 == 0L)
                SafeLogger.w("net", "物理绑定失败 ${e.javaClass.simpleName} ${counters()}")
            unreachable(r.epoch)
            false
        }
    }
}
