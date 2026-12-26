package com.baidongdoh.pioneer

import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService

/** 开机没有网络时交给系统等一次联网。已有任务不重新挂载，服务启动不再反向创建任务。 */
internal object Autostart {
    private const val JOB_ID = 2001

    // 【vc123】放宽自启条件：不再要求状态机为 OFF。状态残留非 OFF 而服务已死时
    // 照常拉起，由 TunnelVpnService 启动前置闸统一回收后重建，避免始终开启下无人接手。
    private fun canStart(): Boolean =
        !AppPrefs.userStopped && !TunnelVpnService.serviceRunning

    fun schedule(ctx: Context) {
        if (!canStart()) return
        try {
            val js = ctx.getSystemService(JobScheduler::class.java) ?: return
            if (js.getPendingJob(JOB_ID) != null) return
            val job = JobInfo.Builder(JOB_ID, ComponentName(ctx, AutostartJobService::class.java))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPersisted(true)
                .build()
            if (js.schedule(job) != JobScheduler.RESULT_SUCCESS) {
                SafeLogger.w("svc", "系统未接受联网自启任务")
            }
        } catch (e: Exception) {
            SafeLogger.w("svc", "联网自启任务挂载失败 ${e.javaClass.simpleName}")
        }
    }

    fun cancel(ctx: Context) {
        try {
            ctx.getSystemService(JobScheduler::class.java)?.cancel(JOB_ID)
        } catch (e: Exception) {
            SafeLogger.w("svc", "撤销联网任务失败 ${e.javaClass.simpleName}")
        }
    }

    /** 和界面使用同一状态。后台不弹授权框，也不在系统拒绝后循环拉起。 */
    fun startIfNeeded(ctx: Context) {
        if (!canStart()) return
        try {
            if (VpnService.prepare(ctx) != null) {
                SafeLogger.i("svc", "自启跳过，需用户授权 VPN")
                return
            }
            checkNotNull(ctx.startForegroundService(Intent(ctx, TunnelVpnService::class.java)))
            VpnStatus.submitted(start = true)
        } catch (e: Exception) {
            SafeLogger.w("svc", "未能自启，请从主页开启 ${e.javaClass.simpleName}")
        }
    }
}
