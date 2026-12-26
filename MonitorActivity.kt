package com.baidongdoh.pioneer

import android.app.Activity
import android.os.Bundle
import android.view.View
import android.widget.TextView

/**
 * 【vc120】监测页对齐白洞装机版布局：DDoS 防护 + 反射 DDoS 防护 + 内网屏蔽三张防护卡 + 延迟曲线 + ms 阈值正常值曲线（预警线）。
 * 防护卡展示真实存在的拦截计数：
 * DDoS 防护（Stats.dropsRateLimit，SpeedGate 每源限流，强制开启）、
 * 反射 DDoS 防护（Stats.reflectBlocked，UdpNat 组播/受限广播不中继，强制开启）、
 * 内网屏蔽（LanBlock.blockedCount，跟随设置开关）。
 * 页面只在前台随真实样本更新（NetWatch.onUpdate 回调），不挂定时轮询。
 * 【vc122】新增第三张图：建连 RTT 与 RST/失败 时间相关性（RttView，数据来自 RttStats 被动聚合）。
 */
class MonitorActivity : Activity() {

    private val listener: () -> Unit = { runOnUiThread { refresh() } }
    private var guardDdos: TextView? = null
    private var guardReflect: TextView? = null
    private var guardLan: TextView? = null
    private var chart: WaveformView? = null
    private var threshold: ThresholdView? = null
    private var rtt: RttView? = null
    private var refreshing = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AppPrefs.init(this)
        setContentView(R.layout.activity_monitor)
        guardDdos = findViewById(R.id.guardDdos)
        guardReflect = findViewById(R.id.guardReflect)
        guardLan = findViewById(R.id.guardLan)
        chart = findViewById(R.id.waveRate)
        threshold = findViewById(R.id.thresholdView)
        rtt = findViewById(R.id.rttView)
        findViewById<View>(R.id.backLink)?.setOnClickListener { finish() }
    }

    override fun onResume() {
        super.onResume()
        refreshing = true
        NetWatch.onUpdate = listener
        refresh()
    }

    override fun onPause() {
        refreshing = false
        if (NetWatch.onUpdate === listener) NetWatch.onUpdate = null
        super.onPause()
    }

    private fun refresh() {
        if (!refreshing) return
        // 拦截计数实时刷新：有流量时 NetWatch 每批回调一次，计数跟着走
        guardDdos?.text =
            "DDoS防护：开启｜已限流 ${Stats.dropsRateLimit.get()} 次"
        guardReflect?.text =
            "反射DDoS防护：开启｜已拦截 ${Stats.reflectBlocked.get()} 次"
        guardLan?.text =
            "内网屏蔽：${if (AppPrefs.blockLanOnPublicWifi) "开启" else "关闭"}｜已拦截 ${LanBlock.blockedCount.get()} 次"
        chart?.invalidate()
        threshold?.invalidate()
        rtt?.invalidate()
    }
}
