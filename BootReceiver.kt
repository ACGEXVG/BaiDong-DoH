package com.baidongdoh.pioneer

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        AppPrefs.init(context)
        // 重启保留用户主动关闭和系统撤权的选择，只有手动成功提交开启请求才清除。
        if (AppPrefs.userStopped) {
            Autostart.cancel(context)
            return
        }
        if (NetClassify.hasPhysicalNet(context.getSystemService(ConnectivityManager::class.java))) {
            Autostart.cancel(context)
            Autostart.startIfNeeded(context)
        } else {
            Autostart.schedule(context)
        }
    }
}
