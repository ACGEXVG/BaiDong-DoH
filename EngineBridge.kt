package com.baidongdoh.pioneer

/**
 * Go 引擎桥（v7 诊断批）：握手 + TUN 读循环接管 + 环回交接 + 收包计量 + protect 桥端口
 *
 * - System.loadLibrary 找的是 jniLibs/arm64-v8a/libengine.so
 * - engineVersion 对应 Go 侧 //export Java_com_baidongdoh_pioneer_EngineBridge_engineVersion
 * - 【v22】engineStart：把 detach 后的 TUN fd 交给 Go（铁律①：归属权移交，Go 侧 os.NewFile 包装）
 * - 【v23】engineStart 增加会话令牌（tokHi/tokLo）：Go 每包携带经环回交 Kotlin，防本机注包；
 *   【防重放批】交接头扩 16 字节（令牌+递增序号），Kotlin 校验序号严格递增，会话内重放同样被丢
 * - 【v6/迁Go第一片】engineStart 增加 bridgePort：protect 桥控制端口（方案 B：控制通道代持），
 *   0 = 桥未起，20261309 起由 Kotlin 统一回退
 * - 【v22】engineStop：铁律②——Go 先 close(done) 再 Close(fd)，阻塞读被唤醒退出
 * - 【v22】enginePackets / engineGoroutines：包量普查 + 泄漏验证（铁律④：结果经返回值回传）
 * - 【v24 诊断】engineRelayed：Go 成功环回交接的包数（区分「Go 交不出」与「Kotlin 收不到」）
 * - 【v6/迁Go第一片】engineDirect：Go 经 protect 桥直发的非 53 UDP 包数（含回包写回）
 * - 【v7 诊断批】engineUdpFlows：Go 直发 UDP 流表当前条数（普查行观察流建立/回收）
 */
object EngineBridge {
    init {
        System.loadLibrary("engine")
    }

    external fun engineVersion(): Int

    /**
     * 把 detach 后的 TUN fd 交给 Go 启动读循环。
     * tokHi/tokLo：64 位会话令牌两半，Go 环回交包时携带，Kotlin 逐一校验。
     * bridgePort：protect 桥控制端口（ProtectBridge.start 返回值），0 = 无桥回落。
     * 20261309 起：移入 fd 由 Go 接管，不论返回值都不可复用，重试需全新 dup。
     * 0=已启动，1=已有循环在跑，-1=Go 内部异常，2=fd 无效，3=交接 socket 建立失败，4=保护桥无效
     * 【v12·S1】mtu：Kotlin 探测的物理网卡 MTU（1280~1500，回退 1400），Go 侧读缓冲/超 MTU 判断/分片对齐
     */
    external fun engineStart(fd: Int, tokHi: Int, tokLo: Int, bridgePort: Int, mtu: Int): Int

    /** 停止 Go 读循环并关闭 fd（Kotlin 停止/重启隧道时必须显式调用） */
    external fun engineStop()

    /** 20261309：底层路径切换时回收旧流和旧网状态，保留 TUN 和会话令牌。 */
    external fun engineNetworkChanged()

    /** 仅在调用期间借用 fd。返回 1 表示 Go 已复制，原 fd 均由 Kotlin 关闭。 */
    external fun engineOfferFd(requestId: Long, fd: Int): Int

    /** Go 读循环累计收包数 */
    external fun enginePackets(): Long

    /** Go 成功环回交接的包数（53 DNS + 全部 TCP） */
    external fun engineRelayed(): Long

    /** Go 经 protect 桥直发的非 53 UDP 包数（回包写回计入） */
    external fun engineDirect(): Long

    /** Go 运行时 goroutine 数（泄漏验证：重启几轮后应回落基线） */
    external fun engineGoroutines(): Int

    /** 【v7 诊断批】Go 直发 UDP 流表当前条数（观察流建立/回收节奏） */
    external fun engineUdpFlows(): Int

    /** 【v55 迁Go第二片】Go TCP 流表当前条数（观察转发接管节奏） */
    external fun engineTcpFlows(): Int

    /** 【2.4批·假死自愈】Go 回包写TUN失败累计数（普查线程判据：单窗口增长≥10 判写通道坏死） */
    external fun engineTunWriteFails(): Long

    /**
     * 【v55 切路信号】喂入 DoH 查询 RTT 样本（铁律④：结果经参数单向传入，Go 不回调）。
     * idx：上游序号（0=阿里 1=腾讯）；rttMicros：往返微秒。
     * 仅复用连接样本（无握手噪声），Go 侧进滚动中位数基线，禁用静态阈值。
     */
    external fun engineRttSample(idx: Int, rttMicros: Int)

    /** 【v55】同网重建挂起 Go TCP 连接（对齐 Kotlin TcpForwarder.freeze 语义，亮屏假死时调用） */
    external fun engineTcpFreeze()

    /**
     * 【第十四批·伪装模式】设置攻击特征目标黑洞伪装开关（1=开 0=关）。
     * 即时生效，无需重启隧道；开启后伪造端口/保留地址目标回 SYN-ACK 后静默挂起，
     * 随机 60–120 秒无声移除，不回 RST——对端视角＝连上了但对端死了。
     */
    external fun engineSetDisguise(on: Int)

    /**
     * 【20261226 误报回写】把目标 IPv4 写入 Go 侧误报豁免表（进程内生效，重启清零）。
     * ipv4：目标地址按大端打包的 32 位整数（如 172.217.3.10 → 0xACD9030A）。
     * 返回写入后的豁免条数；L1/L4 命中该目标时只记「豁免命中【不动手】」不再执行切路。
     */
    external fun enginePwExempt(ipv4: Long): Int

    /**
     * 【第二十二批·投毒自愈】换网清引擎侧投毒表：旧网络判定的假 IP 对新网络可能是冤案。
     * PoisonWatch.reset() 在网络变更钩子里调用（对齐 engineTcpFreeze 时机），进程内生效，重启自然清零。
     */
    external fun enginePoisonClear()

    /**
     * 【1.9批·弱网挡】弱网渐变挡开关（1=开 0=关）。
     * NetWatch 判定弱网渐变（连续 WARN 渐变、非突变）时开挡：pathWatch 的重建流/整隧道重建
     * 改为只记录不执行——弱网下重建是添乱；突变（ALERT）时立即关挡让路。换网随会话清零。
     */
    external fun engineWeakNetMode(mode: Int)
}
