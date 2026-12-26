package com.baidongdoh.pioneer

import android.app.Application

/** 退出日志仅保留错误类别，不写线程名称、系统描述、异常消息。 */
class App : Application() {

    override fun onCreate() {
        super.onCreate()
        AppPrefs.init(this)
        // 【v3.6.9 M58/M36 对照修复】物理网绑定助手拿上下文（出站套接字 bindSocket 用）
        PhysNet.init(this)
        logLastExitReason()
        val systemHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { t, e ->
            try {
                SafeLogger.e("crash", "未捕获异常 ${e.javaClass.simpleName}")
                SafeLogger.flushNow()
                // io 线程是异步落盘，稍等一下让崩溃原因真正写进文件再退
                Thread.sleep(300)
            } catch (_: Throwable) {}
            systemHandler?.uncaughtException(t, e)
        }
    }

    /**
     * 【v3.6.8 P0-11】上次进程退出原因：原日志三次「进程启动」无 [crash]，
     * 无法区分 native 崩溃/系统杀/OOM/ANR。API 30+ 用 ApplicationExitInfo 读取，
     * 老系统降级跳过。只记最近一次，避免刷屏。
     */
    private fun logLastExitReason() {
        try {
            if (android.os.Build.VERSION.SDK_INT < 30) return
            val am = getSystemService(android.app.ActivityManager::class.java) ?: return
            val exits = am.getHistoricalProcessExitReasons(packageName, 0, 1)
            val info = exits.firstOrNull() ?: return
            val reasonName = when (info.reason) {
                android.app.ApplicationExitInfo.REASON_CRASH -> "CRASH(java崩溃)"
                android.app.ApplicationExitInfo.REASON_CRASH_NATIVE -> "CRASH_NATIVE(native崩溃)"
                android.app.ApplicationExitInfo.REASON_ANR -> "ANR(无响应)"
                android.app.ApplicationExitInfo.REASON_LOW_MEMORY -> "LOW_MEMORY(内存不足)"
                android.app.ApplicationExitInfo.REASON_SIGNALED -> "SIGNALED(被信号杀死)"
                android.app.ApplicationExitInfo.REASON_USER_REQUESTED -> "USER_REQUESTED(用户/系统主动停止)"
                android.app.ApplicationExitInfo.REASON_OTHER -> "OTHER"
                else -> "REASON_${info.reason}"
            }
            SafeLogger.e("crash", "上次进程退出：$reasonName")
        } catch (_: Throwable) {}
    }
}
