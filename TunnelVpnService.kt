package com.baidongdoh.pioneer

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.PowerManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import com.baidongdoh.pioneer.VpnStatus.State

class TunnelVpnService : VpnService() {

    companion object {
        const val CHANNEL_ID = "tunnel"
        const val NOTI_ID = 1
        const val ACTION_STOP = "com.baidongdoh.pioneer.ACTION_STOP"

        // 【单一来源】TUN 网段常量：startTunnel / UdpNat / LanBlock 全部引用这里
        const val TUN_V4_STR = "10.111.0.2"
        const val TUN_V6_STR = "fdf1:e1a1:1::2"
        const val TUN_DNS_V4 = "10.111.0.53"
        const val TUN_DNS_V6 = "fdf1:e1a1:1::53"
        val TUN_V4 = byteArrayOf(10, 111, 0, 2)
        val TUN_V6 = byteArrayOf(
            0xfd.toByte(), 0xf1.toByte(), 0xe1.toByte(), 0xa1.toByte(),
            0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
        )

        @Volatile var serviceRunning = false
        @Volatile var activeService: TunnelVpnService? = null

        private const val RELAY_PORT = 5354
        private const val ENGINE_VERSION = 20261309
        // 同进程所有实例共用一条控制队列，旧服务收尾总在新服务建隧道之前。
        private val control = Executors.newSingleThreadExecutor { r ->
            Thread(r, "vpn-control").apply { isDaemon = true }
        }
    }

    private val main = Handler(Looper.getMainLooper())
    @Volatile private var wanted = false
    @Volatile private var alive = false
    @Volatile private var generation = 0L
    @Volatile private var worker: Thread? = null
    @Volatile private var relayThread: Thread? = null
    @Volatile private var writer: Thread? = null
    private var tun: ParcelFileDescriptor? = null
    private var wakeRead: ParcelFileDescriptor? = null
    private var wakeWrite: ParcelFileDescriptor? = null
    private var relaySocket: DatagramSocket? = null
    private var engineActive = false
    private var dns: DnsHijack? = null
    private var stopping = false
    private var cleanupDone = false
    private var destroyed = false
    private var ready = false
    private var terminal: State? = null
    private var lastStart = 0
    private var repairSince = -1L
    private var repairs = 0
    private val qLock = java.lang.Object()
    private val writeSmall = ArrayDeque<ByteArray>()
    private val writeBig = ArrayDeque<ByteArray>()
    private var smallRun = 0
    private var lastNotice: String? = null
    private var screenReceiver: BroadcastReceiver? = null

    /** 仅跟踪本服务的交互状态。收广播不拨号、不发 DNS，也不触发重新建隧道。 */
    private fun watchScreen() {
        if (screenReceiver != null) return
        val pm = getSystemService(PowerManager::class.java)
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (screenReceiver !== this || !wanted || activeService !== this@TunnelVpnService) return
                when (intent.action) {
                    Intent.ACTION_SCREEN_OFF -> publishScreen(false)
                    Intent.ACTION_SCREEN_ON -> publishScreen(true)
                }
            }
        }
        try {
            registerReceiver(receiver, IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_SCREEN_ON)
            }, Context.RECEIVER_NOT_EXPORTED)
            screenReceiver = receiver
            publishScreen(pm?.isInteractive == true)
        } catch (e: Exception) {
            // ROM 拒绝监听时仍允许 VPN 启动，采用按需开窗。
            SafeLogger.w("svc", "屏幕事件不可用，使用按需连接 ${e.javaClass.simpleName}")
            publishScreen(false)
        }
    }

    private fun publishScreen(interactive: Boolean) {
        val at = SystemClock.elapsedRealtime()
        control.execute {
            if (wanted && activeService === this) DohClient.setInteractive(interactive, at)
        }
    }

    private fun stopScreen() {
        val receiver = screenReceiver ?: return
        screenReceiver = null
        runCatching { unregisterReceiver(receiver) }
    }

    private fun updateNotification(message: String) {
        if (message == lastNotice) return
        runCatching {
            getSystemService(NotificationManager::class.java).notify(NOTI_ID, notification(message))
            lastNotice = message
        }
    }

    // 保留 VpnService.onBind 的系统接口。用户指令只走 onStartCommand。
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStart = startId
        if (stopping && cleanupDone) {
            if (intent?.action == ACTION_STOP || AppPrefs.userStopped) {
                if (VpnStatus.state == State.STOPPING) VpnStatus.destroyed()
                stopSelfResult(startId)
                return START_NOT_STICKY
            }
            // 上轮 stopSelfResult 与新开启交错，同一实例可接受新命令。
            stopping = false
            cleanupDone = false
            terminal = null
            repairs = 0
            repairSince = -1L
        }
        if (stopping || intent?.action == ACTION_STOP || AppPrefs.userStopped) {
            finishService(null)
            return START_NOT_STICKY
        }
        if (wanted) {
            if (ready) publishReady()
            return START_STICKY
        }
        // 【vc123】启动前置闸（三条启动路径共用）：状态机非 OFF 但无活服务＝旧状态残留。
        // 先硬回收旧会话资源再全新建立隧道，避免新隧道与残留状态冲突导致断网。
        if (VpnStatus.state != State.OFF && activeService == null) {
            val revived = Stats.staleRevive.incrementAndGet()
            SafeLogger.w("svc", "旧状态残留已回收，重新建立隧道 累计=$revived")
            runCatching { closeSession() }
        }
        activeService = this
        VpnStatus.publish(State.STARTING)
        try {
            val channel = NotificationChannel(CHANNEL_ID, "隧道", NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
            startForeground(NOTI_ID, notification("正在建立隧道"), ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            if (VpnService.prepare(this) != null) {
                finishService(State.REVOKED)
                return START_NOT_STICKY
            }
            wanted = true
            lastNotice = null
            watchScreen()
            PhysNet.start { hadRoute -> networkChanged(hadRoute) }
            launch()
        } catch (e: Throwable) {
            SafeLogger.e("svc", "前台服务或网络监听启动失败", e)
            finishService(State.FAILED)
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    private fun notification(message: String): Notification =
        Notification.Builder(this, CHANNEL_ID).setContentTitle("白洞DoH")
            .setContentText(message).setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOnlyAlertOnce(true).setOngoing(true).build()

    private fun publishReady() {
        if (!wanted || !ready || AppPrefs.userStopped || activeService !== this) return
        val hasRoute = PhysNet.current() != null
        serviceRunning = true
        VpnStatus.publish(if (hasRoute) State.ON else State.WAITING_NETWORK)
        val message = if (hasRoute) "隧道已建立 · DNS 使用 DoH" else "隧道保留 · 等待可用网络"
        updateNotification(message)
    }

    override fun onRevoke() {
        main.post {
            if (!destroyed && !stopping && (activeService == null || activeService === this))
                finishService(State.REVOKED)
        }
    }

    /** 先失效旧代，再在后台回收。停止期间新到的 startId 也必须一起消费。 */
    private fun finishService(result: State?) {
        if (stopping) return
        if (result != null) terminal = result
        stopping = true
        if (result == State.REVOKED || result == null && !destroyed) {
            AppPrefs.userStopped = true
            savePrefs()
            Autostart.cancel(this)
        }
        wanted = false
        stopScreen()
        ready = false
        generation++
        if (activeService === this || activeService == null) {
            serviceRunning = false
            PhysNet.stop()
            VpnStatus.publish(State.STOPPING)
        }
        control.execute {
            closeSession()
            DohClient.setInteractive(true) // 取消旧服务的非交互状态，不创建连接
            main.post {
                cleanupDone = true
                if (activeService === this || activeService == null) {
                    activeService = null
                    terminal?.let { VpnStatus.publish(it) } ?: VpnStatus.destroyed()
                }
                if (!destroyed) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    if (lastStart > 0) stopSelfResult(lastStart) else stopSelf()
                }
            }
        }
    }

    override fun onDestroy() {
        destroyed = true
        if (!stopping) finishService(null)
        super.onDestroy()
    }

    private fun savePrefs() {
        try {
            AppPrefs.save(this)
        } catch (e: Exception) {
            SafeLogger.w("svc", "状态未能写入偏好设置 ${e.javaClass.simpleName}")
        }
    }

    private fun current(id: Long) = wanted && generation == id && activeService === this
    private fun live(id: Long) = alive && current(id)

    private fun launch() {
        val id = ++generation
        control.execute {
            if (!current(id)) return@execute
            try {
                startTunnel(id)
                main.post {
                    if (live(id)) {
                        ready = true
                        AppPrefs.autoStartedThisBoot = true
                        AppPrefs.lastBootElapsed = SystemClock.elapsedRealtime()
                        savePrefs()
                        publishReady()
                    }
                }
            } catch (t: Throwable) {
                SafeLogger.e("svc", "隧道未就绪", t)
                main.post {
                    if (current(id)) finishService(if (t is NoConsent) State.REVOKED else State.FAILED)
                }
            }
        }
    }

    private class NoConsent : Exception()

    /** 只修复本地管线实错，既不因空闲也不因 DoH / 物理断网重建。 */
    private fun broken(id: Long, reason: String) {
        main.post {
            if (!live(id)) return@post
            val now = SystemClock.elapsedRealtime()
            if (repairSince < 0 || now - repairSince >= 600_000L) {
                repairs = 0
                repairSince = now
            }
            SafeLogger.e("svc", "本地转发通道异常 $reason")
            if (++repairs > 2) {
                // 不把已退出的工作线程显示为正常。反复本地失败交给用户显式重试。
                finishService(State.FAILED)
                return@post
            }
            ready = false
            serviceRunning = false
            VpnStatus.publish(State.REBUILDING)
            updateNotification("正在重建隧道")
            launch()
        }
    }

    private fun networkChanged(hadRoute: Boolean) {
        if (!wanted) return
        ProtectBridge.onNetworkChanged()
        val id = generation
        control.execute {
            if (!current(id)) return@execute
            try {
                if (tun != null && !setUnderlyingNetworks(PhysNet.underlying())) {
                    SafeLogger.w("net", "系统未接受底层网络更新")
                }
                NetWatch.onNetworkChanged()
                DohClient.wakeUp()
                UdpNat.onNetworkChanged()
                TcpRelay.onNetworkChanged()
                if (engineActive && hadRoute) EngineBridge.engineNetworkChanged()
                main.post { if (live(id)) publishReady() }
            } catch (t: Throwable) {
                SafeLogger.e("net", "路径切换异常", t)
                broken(id, "本地路径切换")
            }
        }
    }

    /** 【v3.6.10】系统快照取非 VPN 物理网（不改动 PhysNet 状态，仅供建隧道声明兜底）。 */
    private fun snapshotPhysicalNetwork(): Array<Network> = try {
        val cm = getSystemService(ConnectivityManager::class.java)
        val an = cm?.activeNetwork
        val caps = an?.let { cm.getNetworkCapabilities(it) }
        if (an != null && caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) arrayOf(an)
        else emptyArray()
    } catch (t: Throwable) {
        emptyArray()
    }

    /** 【v3.6.10】底层网是否全部免计费（WiFi 场景为真）。 */
    private fun isUnderlyingUnmetered(networks: Array<Network>): Boolean = try {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return false
        networks.all { n ->
            cm.getNetworkCapabilities(n)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == true
        }
    } catch (t: Throwable) {
        false
    }

    private fun startTunnel(id: Long) {
        SpeedGate.init(this)
        DohClient.init(this)
        val mtu = PhysNet.mtu()
        // 【v3.6.10】底层承载网声明加固：PhysNet 尚无路径时（弱网/验证未完成/攻击抖动）
        // 回退系统快照取非 VPN 物理网，绝不把空数组交给系统——
        // 空底层会让 VPN 被系统当「计费网络（等同蜂窝）」，应用商店在 WiFi 下
        // 也误弹「流量保护提醒 / 当前正处于移动网络下」。
        val underlying = PhysNet.underlying().ifEmpty {
            val snap = snapshotPhysicalNetwork()
            if (snap.isNotEmpty()) SafeLogger.w("net", "PhysNet 无路径，回退快照声明底层网 size=${snap.size}")
            snap
        }
        val builder = Builder().setSession("白洞DoH").setMtu(mtu)
            .addAddress(TUN_V4_STR, 32).addAddress(TUN_V6_STR, 128)
            .addRoute("0.0.0.0", 0).addRoute("::", 0)
            .addDnsServer(TUN_DNS_V4).addDnsServer(TUN_DNS_V6)
            .setBlocking(false)
            .setUnderlyingNetworks(underlying)
        // 【v3.6.10】底层网免计费（WiFi）时显式声明，防系统推导失效致应用误判蜂窝。
        // 代价：显式声明后换到计费网（蜂窝）需重建隧道才会恢复计费属性——
        // 本应用主用 WiFi 场景，取舍可接受；换网时 networkChanged 仍会刷新底层网列表。
        if (underlying.isNotEmpty() && isUnderlyingUnmetered(underlying)) builder.setMetered(false)
        // 【v3.6.11·排除隧道】被排除的应用不进隧道，由系统直连物理网络。
        // addDisallowedApplication 对已卸载/失效包名抛 NameNotFoundException：
        // 逐个吞掉跳过，绝不让单个坏包名炸掉整条隧道。
        var excluded = 0
        for (pkg in AppPrefs.excludePackages) {
            try {
                builder.addDisallowedApplication(pkg)
                excluded++
            } catch (_: Exception) {
                SafeLogger.w("svc", "排除隧道：包名失效已跳过")
            }
        }
        if (excluded > 0) SafeLogger.i("svc", "排除隧道已生效 $excluded 个应用")
        if (!current(id)) return
        // 保留旧 TUN 到新 TUN 成功接手，换物理网则完全不进入此函数。
        val fd = builder.establish() ?: throw NoConsent()
        try {
            closeSession()
        } catch (e: Throwable) {
            fd.close()
            throw e
        }
        tun = fd
        if (!current(id)) return
        activeMtu = mtu
        alive = true
        DohClient.socketProtector = { live(id) && protect(it) }
        UdpNat.socketProtector = { live(id) && protect(it) }
        TcpRelay.socketProtector = { live(id) && protect(it) }
        ProtectBridge.socketProtector = { live(id) && protect(it) }
        UdpNat.writeBack = { if (live(id)) writeBack(it) }
        TcpRelay.writeBack = { if (live(id)) writeBack(it) }
        dns = DnsHijack { if (live(id)) writeBack(it) }
        NetWatch.start()
        DnsTcpServer.start { broken(id, "本地 DNS 网关") }
        writer = Thread({ writeLoop(fd, id) }, "tun-write")
        writer?.start()
        engineActive = startNative(id, fd, mtu)
        if (!engineActive && current(id)) {
            ProtectBridge.stop()
            relayThread = null
            relaySocket?.close()
            relaySocket = null
            val pipe = ParcelFileDescriptor.createPipe()
            wakeRead = pipe[0]
            wakeWrite = pipe[1]
            val t = Thread({ readLoop(fd, pipe[0], id) }, "tun-read")
            worker = t
            t.start()
        }
        SafeLogger.i("svc", "转发已初始化 MTU=$mtu 引擎=${if (engineActive) "Go $ENGINE_VERSION" else "Kotlin"}")
    }

    private fun startNative(id: Long, fd: ParcelFileDescriptor, mtu: Int): Boolean {
        var nativeStarted = false
        return try {
            val version = EngineBridge.engineVersion()
            if (version != ENGINE_VERSION) {
                SafeLogger.w("svc", "引擎版本不匹配 $version，使用 Kotlin")
                return false
            }
            val tok = java.security.SecureRandom().nextLong()
            val hi = (tok ushr 32).toInt()
            val lo = tok.toInt()
            val sock = DatagramSocket(null)
            relaySocket = sock
            sock.reuseAddress = false
            sock.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), RELAY_PORT))
            sock.receiveBufferSize = 512 * 1024
            val port = ProtectBridge.start(hi, lo) { broken(id, "Go 读写或控制桥") }
            if (port <= 0 || !current(id)) return false
            val t = Thread({ relayLoop(hi, lo, sock, id) }, "baidong-relay")
            relayThread = t
            t.start()
            // 只移交一个全新 dup。新引擎任何返回码均消费它，不能用相同数字重试。
            val raw = ParcelFileDescriptor.dup(fd.fileDescriptor).detachFd()
            val rc = try {
                EngineBridge.engineStart(raw, hi, lo, port, mtu)
            } catch (e: UnsatisfiedLinkError) {
                ParcelFileDescriptor.adoptFd(raw).close()
                throw e
            }
            if (rc != 0) {
                SafeLogger.w("svc", "Go 启动失败 rc=$rc，保留 TUN 切 Kotlin")
                EngineBridge.engineStop()
                return false
            }
            nativeStarted = true
            runCatching { EngineBridge.engineSetDisguise(if (AppPrefs.disguiseMode) 1 else 0) }
            true
        } catch (t: Throwable) {
            if (nativeStarted) runCatching { EngineBridge.engineStop() }
            SafeLogger.w("svc", "本地引擎不可用，切 Kotlin ${t.javaClass.simpleName}")
            false
        }
    }

    private fun closeSession() {
        alive = false
        val read = worker
        val receive = relayThread
        val write = writer
        worker = null
        relayThread = null
        writer = null
        write?.interrupt()
        runCatching { wakeWrite?.close() }
        runCatching { relaySocket?.close() }
        relaySocket = null
        wakeWrite = null
        // 关闭控制端口唤醒阻塞读，旧代被标记失效后不能触发新会话的自愈。
        runCatching { ProtectBridge.stop() }
        if (engineActive) runCatching { EngineBridge.engineStop() }
        engineActive = false
        for (t in listOfNotNull(read, receive, write)) runCatching { t.join(300) }
        runCatching { wakeRead?.close() }
        wakeRead = null
        runCatching { tun?.close() }
        tun = null
        runCatching { TcpRelay.shutdown() }
        runCatching { UdpNat.shutdown() }
        runCatching { DnsTcpServer.stop() }
        runCatching { dns?.close() }
        dns = null
        runCatching { NetWatch.stop() }
        runCatching { DohClient.wakeUp() }
        DohClient.socketProtector = null
        ProtectBridge.socketProtector = null
        TcpRelay.socketProtector = null
        UdpNat.socketProtector = null
        TcpRelay.writeBack = null
        UdpNat.writeBack = null
        clearWriteQueues()
    }

    private fun readLoop(source: ParcelFileDescriptor, cancel: ParcelFileDescriptor, id: Long) {
        val buf = ByteArray(65536)
        val poll = arrayOf(
            StructPollfd().apply { fd = source.fileDescriptor; events = OsConstants.POLLIN.toShort() },
            StructPollfd().apply { fd = cancel.fileDescriptor; events = OsConstants.POLLIN.toShort() }
        )
        try {
            while (live(id) && worker === Thread.currentThread()) {
                try {
                    Os.poll(poll, -1)
                    if (poll[1].revents.toInt() != 0 || !live(id)) return
                    if (poll[0].revents.toInt() and OsConstants.POLLIN == 0) break
                    val len = Os.read(source.fileDescriptor, buf, 0, buf.size)
                    if (len <= 0) break
                    if (live(id) && worker === Thread.currentThread()) dispatch(buf, len)
                } catch (e: ErrnoException) {
                    if (e.errno != OsConstants.EAGAIN && e.errno != OsConstants.EINTR) throw e
                }
            }
        } catch (_: Exception) {
        } finally {
            if (live(id) && worker === Thread.currentThread()) broken(id, "Kotlin TUN 读端")
        }
    }

    private fun writeLoop(target: ParcelFileDescriptor, id: Long) {
        try {
            while (live(id)) {
                val pkt = dequeueWrite() ?: return
                if (!live(id)) return
                try {
                    if (Os.write(target.fileDescriptor, pkt, 0, pkt.size) != pkt.size)
                        Stats.drops.incrementAndGet()
                } catch (e: ErrnoException) {
                    if (e.errno != OsConstants.EAGAIN && e.errno != OsConstants.ENOBUFS &&
                        e.errno != OsConstants.EINTR) throw e
                    // 非阻塞 TUN 暂时背压。不能局部重传 IP 包，也不能当成整个隧道坏死。
                    Stats.dropsWriteQueue.incrementAndGet()
                    Stats.drops.incrementAndGet()
                }
            }
        } catch (_: Exception) {
        } finally {
            if (live(id) && writer === Thread.currentThread()) broken(id, "Kotlin TUN 写端")
        }
    }

    private fun relayLoop(tokHi: Int, tokLo: Int, sock: DatagramSocket, id: Long) {
        val recv = ByteArray(16 + 65536)
        val proc = ByteArray(65536)
        val pkt = DatagramPacket(recv, 0, recv.size)  // 整包收进 recv[0:]，前 16 字节是令牌+序号头
        var tokenFails = 0L
        var lastTokenFailLog = 0L
        var lastSeq = 0L
        var replayFails = 0L
        var lastReplayFailLog = 0L
        while (live(id) && relayThread === Thread.currentThread()) {
            pkt.length = recv.size
            try {
                sock.receive(pkt)
            } catch (_: Exception) {
                if (live(id) && relaySocket === sock && relayThread === Thread.currentThread())
                    broken(id, "环回交接")
                break
            }
            val total = pkt.length
            if (total <= 16) continue
            // 令牌校验：对不上=本机其他应用伪造（或令牌传递不一致），计数并节流记录
            val hi = ((recv[0].toInt() and 0xFF) shl 24) or ((recv[1].toInt() and 0xFF) shl 16) or
                ((recv[2].toInt() and 0xFF) shl 8) or (recv[3].toInt() and 0xFF)
            val lo = ((recv[4].toInt() and 0xFF) shl 24) or ((recv[5].toInt() and 0xFF) shl 16) or
                ((recv[6].toInt() and 0xFF) shl 8) or (recv[7].toInt() and 0xFF)
            if (hi != tokHi || lo != tokLo) {
                tokenFails++
                val now = System.currentTimeMillis()
                if (now - lastTokenFailLog > 30_000) {
                    lastTokenFailLog = now
                    SafeLogger.e("svc", "交接令牌校验失败 $tokenFails 次（30s 节流）——令牌不一致或本机注包")
                }
                continue
            }
            // 【防重放批】序号校验：Go 逐包递增，序号不增=重放包或注包，丢弃
            val seq = ((recv[8].toLong() and 0xFF) shl 56) or ((recv[9].toLong() and 0xFF) shl 48) or
                ((recv[10].toLong() and 0xFF) shl 40) or ((recv[11].toLong() and 0xFF) shl 32) or
                ((recv[12].toLong() and 0xFF) shl 24) or ((recv[13].toLong() and 0xFF) shl 16) or
                ((recv[14].toLong() and 0xFF) shl 8) or (recv[15].toLong() and 0xFF)
            if (seq <= lastSeq) {
                replayFails++
                val now = System.currentTimeMillis()
                if (now - lastReplayFailLog > 30_000) {
                    lastReplayFailLog = now
                    SafeLogger.e("svc", "交接序号校验失败 $replayFails 次（30s 节流）——重放包或本机注包")
                }
                continue
            }
            lastSeq = seq
            if (!live(id) || relayThread !== Thread.currentThread()) break
            try {
                // 普通 UDP 直接从已验证的交接包读取，只有跨线程排队时复制一次业务数据。
                val off = relayUdpOffset(recv, total)
                if (off >= 0) {
                    val version = (recv[16].toInt() ushr 4) and 15
                    dispatchUdp(recv, off, version, total, 16)
                } else {
                    System.arraycopy(recv, 16, proc, 0, total - 16)
                    dispatch(proc, total - 16)
                }
            } catch (e: Exception) {
                val n = Stats.drops.incrementAndGet()
                if (n == 1L || n % 512L == 0L)
                    SafeLogger.e("svc", "包处理异常 ${e.javaClass.simpleName} 丢弃累计=$n")
            }
        }
    }

    private fun dispatch(buf: ByteArray, len: Int) {
        if (len < 20) return
        when ((buf[0].toInt() ushr 4) and 0xF) {
            4 -> dispatch4(buf, len)
            6 -> dispatch6(buf, len)
        }
    }

    private fun dispatch4(buf: ByteArray, len: Int) {
        val ihl = (buf[0].toInt() and 0xF) * 4
        if (ihl < 20 || len < ihl) return
        val frag = Net.getShort(buf, 6)
        if ((frag and 0x1FFF) != 0 || (frag and 0x2000) != 0) return
        when (buf[9].toInt() and 0xFF) {
            17 -> dispatchUdp(buf, ihl, 4, len)
            6 -> dispatchTcp(buf, ihl, 4, len)
            else -> Stats.drops.incrementAndGet()
        }
    }

    // 【N17 修复】支持 IPv6 扩展头：Hop-by-Hop / Routing / Destination Options / AH 逐个跳过，
    // Fragment 仅接受 offset=0 且 M=0 的首片（不做重组），ESP 与未知头显式丢弃计数
    private fun dispatch6(buf: ByteArray, len: Int) {
        if (len < 40) return
        var nh = buf[6].toInt() and 0xFF
        var off = 40
        var hops = 0
        while (hops < 8) {
            when (nh) {
                17 -> { dispatchUdp(buf, off, 6, len); return }
                6 -> { dispatchTcp(buf, off, 6, len); return }
                0, 43, 60 -> {
                    if (off + 2 > len) { Stats.drops.incrementAndGet(); return }
                    val extLen = ((buf[off + 1].toInt() and 0xFF) + 1) * 8
                    nh = buf[off].toInt() and 0xFF
                    off += extLen
                    if (off > len) { Stats.drops.incrementAndGet(); return }
                }
                51 -> { // AH：长度单位 4 字节，公式 (len+2)*4
                    if (off + 2 > len) { Stats.drops.incrementAndGet(); return }
                    val extLen = ((buf[off + 1].toInt() and 0xFF) + 2) * 4
                    nh = buf[off].toInt() and 0xFF
                    off += extLen
                    if (off > len) { Stats.drops.incrementAndGet(); return }
                }
                44 -> { // Fragment：固定 8 字节
                    if (off + 8 > len) { Stats.drops.incrementAndGet(); return }
                    val fragField = Net.getShort(buf, off + 2)
                    if ((fragField ushr 3) != 0 || (fragField and 1) != 0) {
                        Stats.drops.incrementAndGet(); return
                    }
                    nh = buf[off].toInt() and 0xFF
                    off += 8
                }
                else -> { Stats.drops.incrementAndGet(); return }
            }
            hops++
        }
        Stats.drops.incrementAndGet()
    }

    private fun dispatchUdp(buf: ByteArray, ipHdrLen: Int, version: Int, len: Int, base: Int = 0) {
        if (len < ipHdrLen + 8) return
        val sport = Net.getShort(buf, ipHdrLen)
        val dport = Net.getShort(buf, ipHdrLen + 2)
        val udpLen = Net.getShort(buf, ipHdrLen + 4)
        if (dport != 53) {
            if (udpLen >= 8 && ipHdrLen + udpLen <= len) {
                // base 指向 IP 头，ipHdrLen 在交接快路径是绝对 UDP 偏移。
                val addrLen = if (version == 6) 16 else 4
                val srcOff = base + (if (version == 6) 8 else 12)
                val dstOff = base + (if (version == 6) 24 else 16)
                if (LanBlock.shouldDropRange(buf, dstOff, addrLen, version)) {
                    Stats.drops.incrementAndGet(); return
                }
                UdpNat.sendRange(buf, srcOff, sport, buf, dstOff, dport, addrLen,
                    buf, ipHdrLen + 8, udpLen - 8)
            } else {
                Stats.drops.incrementAndGet()
            }
            return
        }
        // 【N6 修复】UDP-DNS 路径同样以真实 len 校验，杜绝读到缓冲区里上一个包的陈旧数据
        if (base != 0 || udpLen < 20 || ipHdrLen + udpLen > len) {
            Stats.drops.incrementAndGet(); return
        }
        val src = ByteArray(if (version == 6) 16 else 4)
        val dst = ByteArray(src.size)
        if (version == 6) {
            System.arraycopy(buf, 8, src, 0, 16); System.arraycopy(buf, 24, dst, 0, 16)
        } else {
            System.arraycopy(buf, 12, src, 0, 4); System.arraycopy(buf, 16, dst, 0, 4)
        }
        dns?.onPacket(buf, ipHdrLen, src, dst, version == 6)
    }

    private fun dispatchTcp(buf: ByteArray, ipHdrLen: Int, version: Int, len: Int) {
        if (len < ipHdrLen + 20) return
        val dport = Net.getShort(buf, ipHdrLen + 2)
        val src = ByteArray(if (version == 6) 16 else 4)
        val dst = ByteArray(src.size)
        if (version == 6) {
            System.arraycopy(buf, 8, src, 0, 16); System.arraycopy(buf, 24, dst, 0, 16)
        } else {
            System.arraycopy(buf, 12, src, 0, 4); System.arraycopy(buf, 16, dst, 0, 4)
        }
        // 【N6 修复】把真实 len 传给 TcpRelay，段边界校验不再用 buf.size
        if (dport == 53) {
            TcpRelay.relay(buf, ipHdrLen, src, dst, version == 6, DnsTcpServer.connectAddr(), len)
            return
        }
        if (LanBlock.shouldDrop(dst, version)) {
            Stats.drops.incrementAndGet(); return
        }
        TcpRelay.relay(buf, ipHdrLen, src, dst, version == 6, null, len)
    }

    // 【N5 补充修复】只入队、不阻塞：队列满丢弃并计数，绝不把调用方卡在 TUN 写上
    internal fun writeBack(packet: ByteArray) {
        if (!alive) return
        // 【修复批·分项记账】写队列满单独计数：这一项持续增长＝回包发不出去（TUN 侧堵死）
        if (!enqueueWrite(packet)) {
            Stats.dropsWriteQueue.incrementAndGet()
            Stats.drops.incrementAndGet()
        }
    }

    // 【v3.6.9 M28 对照修复】双队列常量：总容量与原单队列一致（1024）
    private val WRITE_QUEUE_CAP = 1024
    private val SMALL_PKT_MAX = 256       // ≤256B 视为小包（DNS 应答/TCP ACK/纯头包）
    private val SMALL_RUN_MAX = 64        // 连续服务 64 个小包后强制轮询一次大队列

    /** 【v3.6.9 M28 对照修复】入队分类：小包走优先队列；FIN/RST 与大包走普通队列保同流顺序 */
    private fun enqueueWrite(packet: ByteArray): Boolean {
        synchronized(qLock) {
            if (writeSmall.size + writeBig.size >= WRITE_QUEUE_CAP) return false
            val wasEmpty = writeSmall.isEmpty() && writeBig.isEmpty()
            if (packet.size <= SMALL_PKT_MAX && !isTcpFinRst(packet)) writeSmall.addLast(packet)
            else writeBig.addLast(packet)
            if (wasEmpty) qLock.notifyAll()
            return true
        }
    }

    /** 【v3.6.9 M28 对照修复】出队：小包优先；连续 64 个小包后强制轮询大队列一次防饿 */
    private fun dequeueWrite(): ByteArray? {
        synchronized(qLock) {
            while (true) {
                if (!alive || writer !== Thread.currentThread()) return null
                if (writeSmall.isEmpty() && writeBig.isEmpty()) {
                    try { qLock.wait() } catch (_: InterruptedException) { return null }
                    continue
                }
                val pkt = if (smallRun < SMALL_RUN_MAX && writeSmall.isNotEmpty()) {
                    smallRun++; writeSmall.removeFirst()
                } else if (writeBig.isNotEmpty()) {
                    smallRun = 0; writeBig.removeFirst()
                } else {
                    smallRun = 0; writeSmall.removeFirst()
                }
                return pkt
            }
        }
    }

    /** 【v3.6.9 M28 对照修复】TCP FIN/RST 识别（v4/v6，本工程自建包无扩展头）：
     *  这类包不能越过本连接已有数据先写，否则客户端按乱序丢弃造成丢数据 */
    private fun isTcpFinRst(p: ByteArray): Boolean {
        if (p.size < 34) return false
        val off = when ((p[0].toInt() ushr 4) and 0xF) {
            4 -> if (p[9] == 6.toByte()) 20 else return false
            6 -> if (p[6] == 6.toByte()) 40 else return false
            else -> return false
        }
        if (off + 14 > p.size) return false
        return (p[off + 13].toInt() and 0x05) != 0   // FIN|0x01 或 RST|0x04
    }

    private fun clearWriteQueues() {
        synchronized(qLock) { writeSmall.clear(); writeBig.clear(); smallRun = 0 }
    }
}

internal const val TUN_MTU = 1400
@Volatile private var activeMtu: Int = TUN_MTU
internal fun currentTunMtu(): Int = activeMtu

internal object Stats {
    val queries = AtomicLong()
    val answered = AtomicLong()
    val failures = AtomicLong()
    val relayed = AtomicLong()
    val drops = AtomicLong()
    // 【v8 B3·重绑定拦截统计】装机数据用于确认是否误伤运营商网段（100.64/10、198.18/15）
    val rebindBlocked = AtomicLong()
    // 【修复批·丢弃分项】原来所有丢弃都记在 drops 一个总数里，装机无法区分
    // 「DNS 池打满丢包（致命）」与「限流丢包」——这是本次故障无法自证的主因。
    val dropsPoolFull = AtomicLong()      // DNS 解析池队列打满丢包
    val dropsRateLimit = AtomicLong()     // 三路径限流丢弃（已改为回 SERVFAIL）
    val dropsWriteQueue = AtomicLong()    // TUN 写队列满丢包
    // 【vc120·反射防护】组播/受限广播目的 UDP 包不中继的拦截计数（防本机被当反射板）
    val reflectBlocked = AtomicLong()
    // 【vc123·旧状态回收】启动前置闸判定残留并硬回收的次数（开启/自启/始终开启共用）
    val staleRevive = AtomicLong()
}

/** 本地 DNS-over-TCP 使用实际绑定的环回端口，端口占用不能将查询交给其他进程。 */
internal object DnsTcpServer {
    @Volatile private var server: ServerSocket? = null
    private val clients = ConcurrentHashMap.newKeySet<Socket>()
    private val pool = ThreadPoolExecutor(0, 8, 30L, TimeUnit.SECONDS, SynchronousQueue<Runnable>()) { r ->
        Thread(r, "dns-tcp").apply { isDaemon = true }
    }
    fun connectAddr(): InetSocketAddress? = server?.localSocketAddress as? InetSocketAddress

    fun start(dead: () -> Unit) {
        val s = ServerSocket()
        server = s
        s.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
        Thread({
            while (server === s) {
                val c = try { s.accept() } catch (_: Exception) { break }
                clients.add(c)
                try {
                    check(server === s)
                    pool.execute {
                        try { if (server === s) handle(c) }
                        finally { clients.remove(c); runCatching { c.close() } }
                    }
                } catch (_: Exception) {
                    clients.remove(c)
                    runCatching { c.close() }
                }
            }
            if (server === s) dead()
        }, "dns-tcp-accept").apply { isDaemon = true }.start()
    }

    fun stop() {
        val previous = server
        server = null
        runCatching { previous?.close() }
        clients.forEach { runCatching { it.close() } }
    }

    private fun handle(sock: Socket) {
        try {
            sock.soTimeout = 5000
            val inp = sock.getInputStream()
            val out = sock.getOutputStream()
            val lenHi = inp.read(); val lenLo = inp.read()
            if (lenHi < 0 || lenLo < 0) return
            val qlen = ((lenHi and 0xFF) shl 8) or (lenLo and 0xFF)
            // 【N10 修复】放宽到 4096，EDNS 大查询不再被拒
            if (qlen < 12 || qlen > 4096) return
            val query = ByteArray(qlen)
            var off = 0
            while (off < qlen) {
                val n = inp.read(query, off, qlen - off)
                if (n < 0) return
                off += n
            }
            val resp0 = DohClient.resolve(query)
            // 【N8 修复】上游失败回 SERVFAIL，不再静默断开
            if (resp0 == null || resp0.size < 12 || resp0.size > 65535) {
                sendServfail(out, query)
                return
            }
            // 【N1 修复】缓存响应的 ID 属于首次填充缓存的查询，必须重写为本次查询的 ID；
            // copyOf 避免污染缓存里的原始数组
            val resp = resp0.copyOf()
            resp[0] = query[0]; resp[1] = query[1]
            out.write((resp.size ushr 8) and 0xFF)
            out.write(resp.size and 0xFF)
            out.write(resp)
            out.flush()
        } catch (_: Throwable) {
        } finally {
            try { sock.close() } catch (_: Throwable) {}
        }
    }

    // 构造最小 SERVFAIL：复制查询 ID 与 question 段，QR=1、保留 RD、RA=1、RCODE=2
    private fun sendServfail(out: OutputStream, query: ByteArray) {
        try {
            if (query.size < 12) return
            var i = 12
            while (i < query.size) {
                val l = query[i].toInt() and 0xFF
                if (l == 0) { i += 1; break }
                if (l and 0xC0 != 0) return // 查询 question 段不应出现压缩指针
                i += 1 + l
            }
            i += 4 // QTYPE + QCLASS
            if (i > query.size) return
            val q = query.copyOfRange(12, i)
            val resp = ByteArray(12 + q.size)
            resp[0] = query[0]; resp[1] = query[1]
            resp[2] = (0x80 or (query[2].toInt() and 0x01)).toByte()
            resp[3] = 0x82.toByte()
            resp[5] = 1 // QDCOUNT=1
            System.arraycopy(q, 0, resp, 12, q.size)
            out.write((resp.size ushr 8) and 0xFF)
            out.write(resp.size and 0xFF)
            out.write(resp)
            out.flush()
        } catch (_: Throwable) {}
    }
}
