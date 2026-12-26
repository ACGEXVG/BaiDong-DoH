package com.baidongdoh.pioneer

import android.app.job.JobService
import android.app.job.JobParameters

/** 系统按网络条件交付一次。即使是升级前遗留的任务，也会重查用户选择和授权。 */
class AutostartJobService : JobService() {
    override fun onStartJob(params: JobParameters?): Boolean {
        AppPrefs.init(this)
        Autostart.startIfNeeded(this)
        return false
    }

    override fun onStopJob(params: JobParameters?): Boolean = false
}
