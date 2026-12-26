package com.baidongdoh.pioneer

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.widget.Switch
import android.widget.TextView

class SettingsActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AppPrefs.init(this)
        setContentView(R.layout.activity_settings)

        val swAli = findViewById<Switch>(R.id.swAli)
        val swTencent = findViewById<Switch>(R.id.swTencent)

        // 两张上游卡合并成一张：强制开启，只显示不可改
        swAli?.isChecked = true
        swAli?.isEnabled = false
        swTencent?.isChecked = true
        swTencent?.isEnabled = false

        retextCard(swAli, "DoH 上游（内置三家合并）", "阿里＋腾讯＋SM（腾讯国密）；默认强制开启，超时即立即换路")
        hideCard(swTencent)

        // 旧的两行提示已不适用：合并后不存在「都关掉」，SM 也已加入
        walk(window.decorView) { v ->
            if (v is TextView) {
                val t = v.text?.toString() ?: ""
                if (t.contains("两家都关掉") || t.contains("第三家上游")) v.visibility = View.GONE
            }
        }

        val swUdp = findViewById<Switch>(R.id.swUdp)
        val swBlockLan = findViewById<Switch>(R.id.swBlockLan)

        // 【第四批·强制防护】UDP 中继强制开启，只显示不可改
        swUdp?.isChecked = true
        swUdp?.isEnabled = false
        retextCard(swUdp, "UDP 中继（QUIC/HTTP3）", "非 53 端口 UDP 流量照常转发；已强制开启")

        swBlockLan?.isChecked = AppPrefs.blockLanOnPublicWifi
        swBlockLan?.setOnCheckedChangeListener { _, checked ->
            AppPrefs.blockLanOnPublicWifi = checked
            AppPrefs.save(this)
            SafeLogger.i("set", "公共WiFi防局域网扫描 -> ${if (checked) "开" else "关"}")
        }

        // 【第四批·强制防护】DNS 重绑定防护强制开启，只显示不可改
        val swRebind = findViewById<Switch>(R.id.swRebind)
        swRebind?.isChecked = true
        swRebind?.isEnabled = false
        retextCard(swRebind, "DNS 重绑定防护", "拦截公网域名解析到内网地址的应答，防恶意网站探测内网；已强制开启，正常上网不受影响")

        // 【第五批·日志瘦身】调试日志开关：默认关，开着才记连接明细
        val swDebug = findViewById<Switch>(R.id.swDebug)
        swDebug?.isChecked = AppPrefs.debugLog
        swDebug?.setOnCheckedChangeListener { _, checked ->
            AppPrefs.debugLog = checked
            SafeLogger.debugEnabled = checked
            AppPrefs.save(this)
            SafeLogger.i("set", "调试日志 -> ${if (checked) "开" else "关"}")
        }

        // 【第十四批·伪装模式】攻击特征目标黑洞伪装：默认关，拨动即时生效（无需重启 VPN）
        val swDisguise = findViewById<Switch>(R.id.swDisguise)
        swDisguise?.isChecked = AppPrefs.disguiseMode
        swDisguise?.setOnCheckedChangeListener { _, checked ->
            AppPrefs.disguiseMode = checked
            AppPrefs.save(this)
            try { EngineBridge.engineSetDisguise(if (checked) 1 else 0) } catch (_: Throwable) {}
            SafeLogger.i("set", "伪装模式 -> ${if (checked) "开" else "关"}")
        }

        // 【v3.6.11·排除隧道】入口卡：跳转应用排除列表
        findViewById<View>(R.id.cardExclude)?.setOnClickListener {
            try {
                startActivity(Intent(this, AppExcludeActivity::class.java))
            } catch (t: Throwable) {
                SafeLogger.e("set", "打开排除页失败", t)
            }
        }

        findViewById<View>(R.id.backLink)?.setOnClickListener { finish() }
    }

    /** 改卡片文案：卡内前两个 TextView 分别当标题、说明；仅在小卡片内生效，避免误伤整页 */
    private fun retextCard(sw: Switch?, title: String, subtitle: String) {
        val card = sw?.parent as? ViewGroup ?: return
        if (card.childCount > 5) return
        var seen = 0
        for (i in 0 until card.childCount) {
            val c = card.getChildAt(i)
            if (c is TextView && c !== sw) {
                when (seen) {
                    0 -> c.text = title
                    1 -> c.text = subtitle
                }
                seen++
            }
        }
    }

    private fun hideCard(sw: Switch?) {
        val card = sw?.parent as? ViewGroup ?: return
        if (card.childCount <= 5) card.visibility = View.GONE
    }

    private fun walk(v: View, action: (View) -> Unit) {
        action(v)
        if (v is ViewGroup) for (i in 0 until v.childCount) walk(v.getChildAt(i), action)
    }
}
