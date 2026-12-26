package com.baidongdoh.pioneer

import android.app.Activity
import android.content.Intent
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.View
import android.widget.TextView
import android.widget.Toast

/**
 * Activity、广播、Job、VPN 服务均在同一进程。只在主线程提交命令和发布状态。
 * 页面仅订阅可见期，重建后立即回放最近状态。ON 表示转发器已启动，不保证公网连通。
 */
internal object VpnStatus {
    enum class State { OFF, STARTING, ON, WAITING_NETWORK, REBUILDING, STOPPING, FAILED, REVOKED }

    @Volatile var state = State.OFF
        private set
    var revision = 0L
        private set
    private val listeners = mutableSetOf<() -> Unit>()
    private val main = Handler(Looper.getMainLooper())
    private var pendingDelivery: Runnable? = null

    fun observe(listener: () -> Unit) {
        listeners.add(listener)
        listener()
    }

    fun unobserve(listener: () -> Unit) {
        listeners.remove(listener)
    }

    /** 仅在系统接受了启动/停止命令后调用。超时只解除 UI 等待，不猜测已经成功。 */
    fun submitted(start: Boolean) {
        val previous = state
        publish(if (start) State.STARTING else State.STOPPING)
        val timeout = Runnable {
            SafeLogger.w("svc", "服务未确认开关指令，可重试")
            applyState(if (start) State.FAILED else previous)
        }
        pendingDelivery = timeout
        main.postDelayed(timeout, 10_000L)
    }

    /** 服务接单也要发布一次，即使同为 STARTING / STOPPING，也可取消未送达计时。 */
    fun publish(next: State) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            main.post { publish(next) }
            return
        }
        // 关闭请求已提交时，姗姗来迟的换网、就绪、重建通知不应恢复“关闭”按钮。
        if (state == State.STOPPING && (next == State.ON || next == State.WAITING_NETWORK ||
                    next == State.REBUILDING)) return
        applyState(next)
    }

    private fun applyState(next: State) {
        pendingDelivery?.let { main.removeCallbacks(it) }
        pendingDelivery = null
        if (next == state) return
        state = next
        revision++
        listeners.toList().forEach { it() }
    }

    fun destroyed() {
        if (state != State.REVOKED && state != State.FAILED) publish(State.OFF)
    }
}

class MainActivity : Activity() {

    private companion object {
        const val REQUEST_VPN = 1001
        const val AUTH_REVISION = "vpn_auth_revision"
        val exporting = java.util.concurrent.atomic.AtomicBoolean(false)
    }

    private val observer: () -> Unit = { render() }
    private var authRevision = -1L
    private val awaitingConsent: Boolean get() = authRevision == VpnStatus.revision
    private var statusDot: TextView? = null
    private var statusText: TextView? = null
    private var actionButton: TextView? = null
    private var alwaysOnHint: TextView? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AppPrefs.init(this)
        authRevision = savedInstanceState?.getLong(AUTH_REVISION, -1L) ?: -1L
        // 进程重建后服务状态从 OFF 开始，等待系统将授权结果交还给新页面。
        if (authRevision >= 0L && VpnStatus.revision == 0L) authRevision = 0L
        if (!awaitingConsent && !AppPrefs.userStopped) bootSelfCheck()
        showMain()
    }

    /** 若此前已启用却疑似错过开机广播，补挂一次联网任务，不修改用户开关。 */
    private fun bootSelfCheck() {
        try {
            val nowElapsed = android.os.SystemClock.elapsedRealtime()
            val lastElapsed = AppPrefs.lastBootElapsed
            if (lastElapsed >= 0 && nowElapsed < lastElapsed) {
                AppPrefs.autoStartedThisBoot = false
            }
            AppPrefs.lastBootElapsed = nowElapsed
            if (!AppPrefs.autoStartedThisBoot && VpnStatus.state == VpnStatus.State.OFF) {
                Autostart.schedule(this)
            }
            AppPrefs.save(this)
        } catch (t: Throwable) {
            SafeLogger.e("ui", "自启自检失败", t)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        if (awaitingConsent) outState.putLong(AUTH_REVISION, authRevision)
        super.onSaveInstanceState(outState)
    }

    override fun onStart() {
        super.onStart()
        VpnStatus.observe(observer)
    }

    override fun onStop() {
        VpnStatus.unobserve(observer)
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        render()
    }

    private fun isAlwaysOn(): Boolean = try {
        TunnelVpnService.activeService?.isAlwaysOn == true
    } catch (_: Exception) {
        false
    }

    /** 绑定主页视图并接上点击 */
    private fun showMain() {
        setContentView(R.layout.activity_main)
        statusDot = findViewById(R.id.statusDot)
        statusText = findViewById(R.id.statusText)
        actionButton = findViewById(R.id.actionButton)
        alwaysOnHint = findViewById(R.id.alwaysOnHint)

        actionButton?.setOnClickListener { onAction() }
        findViewById<View>(R.id.logLink)?.setOnClickListener { showLog() }
        findViewById<View>(R.id.settingsLink)?.setOnClickListener {
            try {
                startActivity(Intent(this, SettingsActivity::class.java))
            } catch (t: Throwable) {
                SafeLogger.e("ui", "打开设置页失败", t)
            }
        }
        // 【第十六批】监测入口：设置右边，进网络历史阈值监测页
        findViewById<View>(R.id.monitorLink)?.setOnClickListener {
            try {
                startActivity(Intent(this, MonitorActivity::class.java))
            } catch (t: Throwable) {
                SafeLogger.e("ui", "打开监测页失败", t)
            }
        }
        alwaysOnHint?.setOnClickListener {
            try {
                startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
            } catch (t: Throwable) {
                SafeLogger.e("ui", "打开系统 VPN 设置失败", t)
                Toast.makeText(this, "请手动到系统设置 → VPN", Toast.LENGTH_SHORT).show()
            }
        }
        render()
    }

    private fun onAction() {
        if (awaitingConsent) return
        when (VpnStatus.state) {
            VpnStatus.State.STARTING, VpnStatus.State.STOPPING -> {
                // 【vc123】状态进行中但无活服务＝旧状态残留，不再忽略点击：
                // 交由服务启动前置闸回收后重启，避免状态卡死时按钮永远无响应。
                if (!TunnelVpnService.serviceRunning && TunnelVpnService.activeService == null) {
                    SafeLogger.w("ui", "状态卡在 ${VpnStatus.state} 且无活服务，回收后重启")
                    sendCommand(start = true)
                }
            }
            VpnStatus.State.ON, VpnStatus.State.WAITING_NETWORK, VpnStatus.State.REBUILDING ->
                sendCommand(start = false)
            else -> try {
                val request = VpnService.prepare(this)
                if (request == null) {
                    sendCommand(start = true)
                } else {
                    authRevision = VpnStatus.revision
                    render()
                    startActivityForResult(request, REQUEST_VPN)
                }
            } catch (e: Exception) {
                authRevision = -1L
                SafeLogger.e("ui", "VPN 授权请求失败 ${e.javaClass.simpleName}")
                Toast.makeText(this, "无法请求 VPN 授权", Toast.LENGTH_SHORT).show()
                render()
            }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_VPN) return
        val current = awaitingConsent
        authRevision = -1L
        // 等待授权期间，另一个窗口或系统可能已开启、关闭或撤销 VPN。
        if (!current) {
            render()
            return
        }
        val granted = resultCode == RESULT_OK && try {
            VpnService.prepare(this) == null
        } catch (_: Exception) {
            false
        }
        if (granted) {
            sendCommand(start = true)
        } else {
            Toast.makeText(this, "未取得 VPN 授权", Toast.LENGTH_SHORT).show()
            render()
        }
    }

    private fun sendCommand(start: Boolean) {
        // 服务和 Activity 同一主线程。分发被拒时，绝不能先把运行线程的停止标志置真。
        try {
            val intent = Intent(this, TunnelVpnService::class.java)
            val accepted = if (start) {
                startForegroundService(intent)
            } else {
                startService(intent.setAction(TunnelVpnService.ACTION_STOP))
            }
            checkNotNull(accepted)
        } catch (e: Exception) {
            val label = if (start) "开启" else "关闭"
            SafeLogger.e("ui", "${label}请求未送达 ${e.javaClass.simpleName}")
            Toast.makeText(this, "${label}失败，请重试", Toast.LENGTH_SHORT).show()
            render()
            return
        }
        AppPrefs.userStopped = !start
        try {
            AppPrefs.save(this)
        } catch (e: Exception) {
            SafeLogger.w("ui", "开关选择未能保存 ${e.javaClass.simpleName}")
        }
        VpnStatus.submitted(start)
        Autostart.cancel(this)
    }

    private fun render() {
        val button = actionButton ?: return
        val state = VpnStatus.state
        val (status, action) = if (awaitingConsent) "等待 VPN 授权" to "授权中…" else when (state) {
            VpnStatus.State.OFF -> "未保护" to "开启"
            VpnStatus.State.STARTING -> "正在建立隧道" to "开启中…"
            VpnStatus.State.ON -> "隧道已建立" to "关闭"
            VpnStatus.State.WAITING_NETWORK -> "等待可用网络" to "关闭"
            VpnStatus.State.REBUILDING -> "正在重建隧道" to "关闭"
            VpnStatus.State.STOPPING -> "正在关闭" to "关闭中…"
            VpnStatus.State.FAILED -> "隧道启动或运行失败" to "重试"
            VpnStatus.State.REVOKED -> "VPN 授权已撤销" to "重新授权"
        }
        statusText?.text = status
        button.text = action
        // 【vc123】状态卡在进行中但无活服务时按钮保持可点，用户点击即触发回收后重启。
        val stalePending = (state == VpnStatus.State.STARTING || state == VpnStatus.State.STOPPING) &&
            !TunnelVpnService.serviceRunning && TunnelVpnService.activeService == null
        button.isEnabled = !awaitingConsent &&
            (stalePending || (state != VpnStatus.State.STARTING && state != VpnStatus.State.STOPPING))
        button.alpha = if (button.isEnabled) 1f else 0.65f
        val on = state == VpnStatus.State.ON
        // statusDot 是空 TextView，实际可见颜色由背景决定。
        statusDot?.setBackgroundColor(when {
            on -> 0xFF34D07C.toInt()
            state == VpnStatus.State.OFF && !awaitingConsent -> 0xFF5B6672.toInt()
            else -> 0xFFF0B658.toInt()
        })
        (button.background?.mutate() as? GradientDrawable)?.setColor(
            if (on) 0xFF12332A.toInt() else 0xFF1C2733.toInt()
        )
        alwaysOnHint?.visibility = if (isAlwaysOn()) View.VISIBLE else View.GONE
    }

    /** 日志页：错误钉在最上方，正文只读内存缓冲，不读磁盘历史；返回即回主页 */
    private fun showLog() {
        statusDot = null
        statusText = null
        actionButton = null
        alwaysOnHint = null
        setContentView(R.layout.activity_log)
        val logText = findViewById<TextView>(R.id.logText)
        val fpText = findViewById<TextView>(R.id.fpText)

        fun powerText(reset: Boolean): String {
            val level = runCatching {
                getSystemService(android.os.BatteryManager::class.java)
                    .getIntProperty(android.os.BatteryManager.BATTERY_PROPERTY_CAPACITY)
            }.getOrNull()?.takeIf { it in 0..100 } ?: -1
            val point = PowerSample(android.os.SystemClock.elapsedRealtime(),
                android.os.Process.getElapsedCpuTime(), level, Stats.queries.get(),
                Stats.dropsWriteQueue.get(), DohClient.powerCounters(), UdpNat.powerCounters())
            return PowerComparison.read(point, reset)
        }
        val panel = findViewById<TextView>(R.id.energySummary)
        panel?.text = powerText(false)
        findViewById<View>(R.id.energyReset)?.setOnClickListener {
            panel?.text = powerText(true)
        }
        val sb = StringBuilder()
        val pinned = SafeLogger.pinnedSnapshot()
        if (pinned.isNotEmpty()) {
            sb.append("── 错误（钉住，清空日志时一并清除）──\n")
            sb.append(pinned.joinToString("\n"))
            sb.append("\n\n")
        }
        val body = SafeLogger.snapshot()
        sb.append(if (body.isEmpty()) "暂无日志" else body.joinToString("\n"))
        logText?.text = sb.toString()

        // 每次进日志页都展示当前生效的 SPKI 指纹
        fpText?.text = DohClient.fingerprintLines().joinToString("\n")
        findViewById<View>(R.id.backLink)?.setOnClickListener { showMain() }
        findViewById<View>(R.id.refreshLink)?.setOnClickListener { showLog() }
        findViewById<View>(R.id.exportLink)?.setOnClickListener {
            if (!exporting.compareAndSet(false, true)) return@setOnClickListener
            val app = applicationContext
            Thread({
                val name = try {
                    SafeLogger.exportToDownload(app)
                } catch (_: Exception) {
                    null
                } finally {
                    exporting.set(false)
                }
                Handler(Looper.getMainLooper()).post {
                    Toast.makeText(app,
                        if (name != null) "已导出到下载：$name" else "未能导出日志",
                        Toast.LENGTH_SHORT).show()
                }
            }, "log-export").start()
        }
        findViewById<View>(R.id.clearLink)?.setOnClickListener {
            SafeLogger.clear()
            showLog()
        }
    }
}
