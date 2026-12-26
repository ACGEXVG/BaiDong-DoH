package com.baidongdoh.pioneer

import android.content.Context

internal object AppPrefs {
    private const val FILE = "settings"
    private const val KEY_UDP = "udp_relay_enabled"
    private const val KEY_USER_STOPPED = "user_stopped"
    
    // 【新增】LAN 拦截开关
    private const val KEY_BLOCK_LAN = "block_lan_on_public_wifi"

    // 【白洞新增】DNS 重绑定防护开关
    private const val KEY_REBIND = "rebind_filter_enabled"

    // 【第五批·日志瘦身】调试日志开关：默认关，关掉时调试级日志零成本
    private const val KEY_DEBUG_LOG = "debug_log_enabled"

    // 【第十四批·伪装模式】攻击特征目标黑洞伪装：默认关，即时生效
    private const val KEY_DISGUISE = "disguise_mode_enabled"
    private const val KEY_AUTO_BOOT = "auto_started_this_boot"
    private const val KEY_LAST_BOOT_ELAPSED = "last_boot_elapsed"

    // 【v3.6.11·排除隧道】不进隧道、直连物理网络的包名集合；默认空集＝全部应用照常走白洞
    private const val KEY_EXCLUDE = "exclude_packages"

    // 【v7 清理】aliEnabled/tencentEnabled 已删除：DohClient.providers 固定三家，
    // 这两个字段无任何读取方（死配置），设置页也无引用
    @Volatile var udpRelayEnabled = true
    // 新装首次需手动开启，覆盖升级保留用户原有选择。
    @Volatile var userStopped = true
    
    // 【新增】默认开启（防扫描）
    @Volatile var blockLanOnPublicWifi = true

    // 【白洞新增】默认开启（防重绑定）
    @Volatile var rebindFilterEnabled = true

    // 【第五批·日志瘦身】默认关
    @Volatile var debugLog = false

    // 【第十四批·伪装模式】默认关
    @Volatile var disguiseMode = false

    // 【2.2批·自启自检】本次开机周期服务是否已被自动拉起（服务 onCreate 置位）；
    // 手动打开 App 时若仍为 false，说明自启链路没走通——记账并补挂联网任务
    @Volatile var autoStartedThisBoot = false
    // 上次记录的开机时长快照：重启后 elapsedRealtime 归零，据此识别新开机周期
    @Volatile var lastBootElapsed = -1L

    // 【v3.6.11·排除隧道】仅在隧道建立（startTunnel）与用户勾选时读写，无任何轮询
    @Volatile var excludePackages: Set<String> = emptySet()

    @Volatile private var loaded = false

    fun init(ctx: Context) {
        if (loaded) return
        synchronized(this) {
            if (loaded) return
            val p = ctx.getSharedPreferences(FILE, Context.MODE_PRIVATE)
            userStopped = p.getBoolean(KEY_USER_STOPPED, true)
            // 默认值设为 true
            blockLanOnPublicWifi = p.getBoolean(KEY_BLOCK_LAN, true)
            // 【第四批·强制防护】UDP 中继与 DNS 重绑定防护强制开启：
            // 不读旧存档、不提供关闭入口，无论历史值是什么一律为 true
            udpRelayEnabled = true
            rebindFilterEnabled = true
            debugLog = p.getBoolean(KEY_DEBUG_LOG, false)
            disguiseMode = p.getBoolean(KEY_DISGUISE, false)
            autoStartedThisBoot = p.getBoolean(KEY_AUTO_BOOT, false)
            lastBootElapsed = p.getLong(KEY_LAST_BOOT_ELAPSED, -1L)
            excludePackages = p.getStringSet(KEY_EXCLUDE, emptySet())?.toSet() ?: emptySet()
            loaded = true
        }
        SafeLogger.init(ctx)
        SafeLogger.debugEnabled = debugLog
    }

    fun save(ctx: Context) {
        // 【v7 压温】commit() 改 apply()：主线程调用不再同步写盘卡 UI/掉帧；
        // userStopped 等关键标记由 SharedPreferences 内存态先行，异步落盘足够
        ctx.getSharedPreferences(FILE, Context.MODE_PRIVATE).edit()
            .putBoolean(KEY_UDP, true) // 【第四批·强制防护】恒为 true
            .putBoolean(KEY_USER_STOPPED, userStopped)
            .putBoolean(KEY_BLOCK_LAN, blockLanOnPublicWifi) // 写入
            .putBoolean(KEY_REBIND, true) // 【第四批·强制防护】恒为 true
            .putBoolean(KEY_DEBUG_LOG, debugLog) // 【第五批·日志瘦身】
            .putBoolean(KEY_DISGUISE, disguiseMode) // 【第十四批·伪装模式】
            .putBoolean(KEY_AUTO_BOOT, autoStartedThisBoot) // 【2.2批·自启自检】
            .putLong(KEY_LAST_BOOT_ELAPSED, lastBootElapsed) // 【2.2批·自启自检】
            .putStringSet(KEY_EXCLUDE, excludePackages) // 【v3.6.11·排除隧道】
            .apply()
    }
}
