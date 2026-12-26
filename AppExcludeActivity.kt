package com.baidongdoh.pioneer

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.ListView
import android.widget.TextView
import android.widget.Toast

/**
 * AppExcludeActivity（v3.6.13·排除隧道（含搜索+锁定模式警告））
 *
 * 勾选的应用不进入白洞隧道，由系统直连物理网络（addDisallowedApplication）。
 * 列表只在进页时后台查一次，勾选只写内存偏好并落盘——零常驻、零轮询。
 * 排除列表在隧道建立时读取；运行中的隧道需重启才生效。页面提供重启按钮：
 * 复用主页同一套启停指令，先停、等状态回落（服务收尾完成）再拉起——
 * 停止是异步收尾的，停完立刻启动会被服务当作过期命令吞掉，必须等 OFF 再开。
 * 重启监听挂在进程级 VpnStatus 上，离开页面也能收尾；15 秒兜底超时防悬挂。
 */
class AppExcludeActivity : Activity() {

    private class AppRow(val pkg: String, val label: String, val icon: Drawable?)

    private val rows = mutableListOf<AppRow>()
    private val shown = mutableListOf<AppRow>()
    private var query = ""
    private var adapter: AppAdapter? = null
    private var restartPending = false
    private var restartWatcher: (() -> Unit)? = null
    private val main = Handler(Looper.getMainLooper())

    private val observer: () -> Unit = { onRestartStateChange() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AppPrefs.init(this)
        setContentView(R.layout.activity_exclude)

        findViewById<View>(R.id.backLink)?.setOnClickListener { finish() }
        findViewById<View>(R.id.restartLink)?.setOnClickListener { restartTunnel() }

        val list = findViewById<ListView>(R.id.appList)
        adapter = AppAdapter()
        list.adapter = adapter
        refreshHint()

        // 搜索框：按应用名或包名实时过滤，纯内存匹配，零额外开销
        findViewById<EditText>(R.id.searchBox)?.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                query = s?.toString()?.trim() ?: ""
                applyFilter()
            }
        })

        // 应用列表查询较重（逐包读权限），丢后台线程，查完回主线程刷列表
        Thread({
            val loaded = loadApps()
            runOnUiThread {
                rows.clear()
                rows.addAll(loaded)
                applyFilter()
            }
        }, "exclude-load").start()
    }

    override fun onDestroy() {
        // 兜底：页面销毁时若重启还挂着，15 秒后解除监听并提示手动开关
        if (restartPending) {
            main.postDelayed({
                if (restartPending) {
                    restartPending = false
                    detachWatcher()
                    Toast.makeText(applicationContext, "重启未完成，请到主页手动开关", Toast.LENGTH_SHORT).show()
                }
            }, 15_000L)
        }
        super.onDestroy()
    }

    private fun detachWatcher() {
        restartWatcher?.let { VpnStatus.unobserve(it) }
        restartWatcher = null
    }

    private fun loadApps(): List<AppRow> {
        val pm = packageManager
        val out = mutableListOf<AppRow>()
        try {
            for (info in pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)) {
                val requested = info.requestedPermissions ?: continue
                if (!requested.contains(android.Manifest.permission.INTERNET)) continue
                val app = info.applicationInfo ?: continue
                val label = try {
                    app.loadLabel(pm)?.toString().takeUnless { it.isNullOrEmpty() } ?: info.packageName
                } catch (_: Throwable) {
                    info.packageName
                }
                val icon = try {
                    app.loadIcon(pm)
                } catch (_: Throwable) {
                    null
                }
                out.add(AppRow(info.packageName, label, icon))
            }
        } catch (_: Throwable) {
            // 查询失败保留空列表，页面仍可返回；不重试不轮询
        }
        out.sortBy { it.label.lowercase() }
        return out
    }

    private fun refreshHint() {
        findViewById<TextView>(R.id.restartHint)?.visibility =
            if (AppPrefs.excludePackages.isEmpty()) View.GONE else View.VISIBLE
    }

    /** 搜索过滤：应用名或包名包含关键词（忽略大小写）即显示；空关键词显示全量。 */
    private fun applyFilter() {
        shown.clear()
        if (query.isEmpty()) {
            shown.addAll(rows)
        } else {
            val q = query.lowercase()
            for (r in rows) {
                if (r.label.lowercase().contains(q) || r.pkg.lowercase().contains(q)) shown.add(r)
            }
        }
        adapter?.notifyDataSetChanged()
    }

    private fun onChecked(pkg: String, checked: Boolean) {
        val next = AppPrefs.excludePackages.toMutableSet()
        if (checked) next.add(pkg) else next.remove(pkg)
        AppPrefs.excludePackages = next
        try {
            AppPrefs.save(this)
        } catch (_: Exception) {
        }
        refreshHint()
        SafeLogger.i("exc", "排除隧道列表 -> ${next.size} 个应用")
    }

    /** 重启隧道：先停，等状态回落再拉起；隧道未运行时只提示，不动任何状态。 */
    private fun restartTunnel() {
        if (restartPending) return
        when (VpnStatus.state) {
            VpnStatus.State.ON, VpnStatus.State.WAITING_NETWORK, VpnStatus.State.REBUILDING -> {}
            else -> {
                Toast.makeText(this, "隧道未在运行，改动将在下次开启时生效", Toast.LENGTH_SHORT).show()
                return
            }
        }
        try {
            val accepted = startService(
                Intent(this, TunnelVpnService::class.java)
                    .setAction(TunnelVpnService.ACTION_STOP)
            )
            checkNotNull(accepted)
        } catch (e: Exception) {
            SafeLogger.e("exc", "停止请求未送达 ${e.javaClass.simpleName}")
            Toast.makeText(this, "重启失败，请到主页手动开关", Toast.LENGTH_SHORT).show()
            return
        }
        restartPending = true
        val watcher: () -> Unit = { onRestartStateChange() }
        restartWatcher = watcher
        VpnStatus.observe(watcher)
        VpnStatus.submitted(false)
        Toast.makeText(this, "正在重启隧道…", Toast.LENGTH_SHORT).show()
    }

    private fun onRestartStateChange() {
        if (!restartPending) return
        val s = VpnStatus.state
        if (s != VpnStatus.State.OFF && s != VpnStatus.State.FAILED && s != VpnStatus.State.REVOKED) return
        restartPending = false
        detachWatcher()
        main.removeCallbacksAndMessages(null)
        startAgain()
    }

    private fun startAgain() {
        try {
            AppPrefs.userStopped = false
            try {
                AppPrefs.save(this)
            } catch (_: Exception) {
            }
            startForegroundService(Intent(applicationContext, TunnelVpnService::class.java))
        } catch (e: Exception) {
            SafeLogger.e("exc", "拉起请求未送达 ${e.javaClass.simpleName}")
            Toast.makeText(applicationContext, "重启失败，请到主页手动开启", Toast.LENGTH_SHORT).show()
            return
        }
        VpnStatus.submitted(true)
        Toast.makeText(applicationContext, "隧道已重启，排除列表生效", Toast.LENGTH_SHORT).show()
    }

    private inner class AppAdapter : BaseAdapter() {
        override fun getCount(): Int = shown.size
        override fun getItem(position: Int): AppRow = shown[position]
        override fun getItemId(position: Int): Long = position.toLong()
        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
            val row = shown[position]
            val view = convertView ?: layoutInflater.inflate(R.layout.item_exclude_app, parent, false)
            val icon = view.findViewById<ImageView>(R.id.appIcon)
            val label = view.findViewById<TextView>(R.id.appLabel)
            val pkg = view.findViewById<TextView>(R.id.appPkg)
            val cb = view.findViewById<CheckBox>(R.id.appCheck)
            icon?.setImageDrawable(row.icon)
            label?.text = row.label
            pkg?.text = row.pkg
            // 先摘监听再回填状态，防止复用滚动时误触发
            cb?.setOnCheckedChangeListener(null)
            cb?.isChecked = AppPrefs.excludePackages.contains(row.pkg)
            cb?.setOnCheckedChangeListener { _, checked -> onChecked(row.pkg, checked) }
            return view
        }
    }
}
