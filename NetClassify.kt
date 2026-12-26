package com.baidongdoh.pioneer

import android.net.ConnectivityManager
import android.net.NetworkCapabilities

/**
 * 【2.0批·网络分类】WiFi / 蜂窝 / WiFi热点 三分记账
 *
 * 只读系统报告的网络能力，零探测流量（红线：不主动探测）：
 * - WiFi 且系统标不计费 → WiFi(不计费)
 * - WiFi 但系统标计费（本机开热点、或连了被标计费的热点）→ WiFi热点(计费)
 * - 蜂窝 → 蜂窝(计费)
 * - 其余 → 其他(计费/不计费)
 * 宁紧勿松：系统没标不计费的一律按计费算。
 */
internal object NetClassify {

    fun describe(caps: NetworkCapabilities?): String {
        if (caps == null) return "未知"
        val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ->
                if (metered) "WiFi热点(计费)" else "WiFi(不计费)"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "蜂窝(计费)"
            else -> if (metered) "其他(计费)" else "其他(不计费)"
        }
    }

    /** 仅供开机广播判断能否即刻启动。无明确前台默认网时交给系统一次性联网任务。 */
    fun hasPhysicalNet(cm: ConnectivityManager?): Boolean {
        if (cm == null) return false
        return try {
            val active = cm.activeNetwork ?: return false
            val c = cm.getNetworkCapabilities(active) ?: return false
            !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED) &&
                !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        } catch (_: Exception) { false }
    }
}
