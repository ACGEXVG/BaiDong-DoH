# 白洞先锋版（Baidong Pioneer）

一个纯本地、零外部依赖的 Android 加密 DNS（DoH）防劫持工具，附带省电优化的 VPN 隧道引擎。
Kotlin 应用层 + Go 引擎层（JNI 桥接），全部源码开放，仅供学习交流。

> ⚠️ 使用前必读 [DISCLAIMER.md](DISCLAIMER.md)（免责声明）。

## 项目定位

- **只防不攻**：仅做被动防护（加密 DNS、防劫持、防污染、防重绑定），不反击、不主动探测任何目标。
- **免 root**：仅以 Android VpnService 方式运行，不要求 root 权限。
- **不降级**：DoH 加密查询不回退明文 53 端口。
- **零外部依赖**：Kotlin 侧只用系统 API（线程 + SSLSocket + 系统通知），Go 引擎编译为单个 `libengine.so`。
- **面向中国境内网络环境设计**：DoH 预设为中国境内公共 DNS 服务商。

## 架构总览

```
┌────────────────────────────────────────────┐
│  Kotlin 应用层（com.baidongdoh.pioneer）     │
│                                            │
│  TunnelVpnService ─ VPN 隧道建立与生命周期    │
│  DohClient / DohCache ─ DoH 加密查询与缓存   │
│  DnsHijack ─ 明文 DNS 劫持重定向             │
│  RebindFilter / LanBlock ─ 防重绑定/LAN 封禁 │
│  PoisonWatch / NetWatch / QosWatch ─ 网络观测│
│  SafeLogger ─ 脱敏日志（HMAC 链式签名）      │
│  SpeedGate / UdpNat / TcpRelay ─ 流量治理   │
│  EngineBridge ─ JNI 桥接 Go 引擎            │
└──────────────────┬─────────────────────────┘
                   │ JNI（libengine.so）
┌──────────────────▼─────────────────────────┐
│  Go 引擎层（main.go，约 4000 行）            │
│                                            │
│  TCP/UDP 转发、连接台账与采样                │
│  假死熔断、僵尸连接清道、慢速判定             │
│  守门员（网关 ARP 冒充嫌疑，只报警不动手）     │
│  线级异常报警（只报警不动手）                 │
│  TOFU 证书钉扎、上游健康诊断                 │
└────────────────────────────────────────────┘
```

## 目录结构

```
baidong-pioneer/
├── app/src/main/java/com/baidongdoh/pioneer/   # Kotlin 源码（33 个文件）
│   ├── TunnelVpnService.kt    # VPN 服务：隧道建立、路由、生命周期
│   ├── DohClient.kt           # DoH 客户端：多供应商、内置端点
│   ├── DohCache.kt            # DNS 响应缓存（跳过 TSIG 等不可复用报文）
│   ├── DnsHijack.kt           # 明文 DNS 劫持
│   ├── RebindFilter.kt        # DNS 重绑定防护
│   ├── LanBlock.kt            # 局域网地址封禁（公共 WiFi 模式）
│   ├── SafeLogger.kt          # 日志脱敏：五元组掩码 + HMAC 链式完整性
│   ├── EngineBridge.kt        # JNI 桥：与 Go 引擎通信
│   └── ...
├── main.go                                     # Go 引擎全部源码
├── libengine-new.h                             # JNI 头文件
├── app/build.gradle.kts                        # 模块构建配置
├── build.gradle.kts / settings.gradle.kts      # 根构建配置
└── app/src/main/jniLibs/                       # 预编译引擎库
```

## 核心设计

### 加密 DNS（DoH）
- 多供应商预设（含内置端点），HTTPS 承载 DNS 报文，不降级明文。
- 证书校验失败即拒绝，支持 TOFU（首次信任）模式。
- 缓存只复用可安全改写的普通查询报文。

### 防劫持体系
- **重绑定防护**：公网域名解析到私网/CGNAT 地址即拦截。
- **LAN 封禁**：公共 WiFi 下可屏蔽局域网访问（用户可开关）。
- **污染观测**：对解析结果做被动观测记录。

### 流量治理（Go 引擎）
- 逐连接台账 + 采样，假死连接熔断（在途无进展超时即 RST）。
- 僵尸连接清道、慢速流判定、空闲超时分级。
- 守门员与线级报警均为**只报警不动手**，符合被动防护红线。

### 省电设计（先锋版主线）
- 空闲时段不唤醒，有 DNS 查询才发起。
- 熄屏保温期释放 DoH 连接、有包才检查更新等唤醒频率优化。

### 日志脱敏
- 五元组与计数器脱敏规范：日志中的 IP 一律掩码输出。
- 日志文件带 HMAC 链式签名，防篡改；密钥运行时生成，不入库不入源码。

## 构建说明

- Kotlin 侧：Android Studio / Gradle 直接构建，`compileSdk = 36`，JVM 目标 1.8，无第三方依赖。
- Go 引擎：交叉编译 Android arm64 c-shared 动态库（`GOOS=android GOARCH=arm64`，`buildmode=c-shared`），产物为 `libengine.so`，放入 `app/src/main/jniLibs/arm64-v8a/`。
- 注意：本仓库随附的 `jniLibs` 为对应版本的预编译产物；修改 Go 源码后需自行重新编译引擎，Kotlin 与引擎的桥协议有代际字段，**新旧版本不可混用**。

## 版本

本仓库对应封存版 **vc124 / 3.6.20-pioneer（versionCode 124）**。

## 作者与版权

- **原作者：ACGEXVG**（GitHub：https://github.com/ACGEXVG）
- 本项目的全部原始代码由原作者独立编写。转载、修改、再分发时请保留原作者署名与原仓库来源，**不得冒称原创**。
- 版权与许可见 [LICENSE](LICENSE)；作品来源声明见 [NOTICE](NOTICE)。

## 许可与免责

- 许可证见 [LICENSE](LICENSE)。
- 免责声明见 [DISCLAIMER.md](DISCLAIMER.md)，使用本软件即视为已阅读并同意其中全部内容。

## 项目性质与能力边界

- 本项目是纯本地的加密 DNS（DoH）解析工具，仅将设备自身的 DNS 查询加密发送至用户选择或自行配置的 DoH 服务器（含内置预设），防止 DNS 响应被篡改或劫持。
- VPN 隧道仅在本机转发流量：业务数据只做转发与连接状态治理，不解析内容、不保存、不外发；除 DNS 劫持重定向外不修改任何数据包。
- 只防不攻：不具备端口扫描、漏洞利用、流量注入、拒绝服务等任何攻击能力；对扫描与攻击流量的处理方式仅为静默丢弃，不回应、不反击、不溯源。
- 不降级：DoH 查询失败时不会回退为明文 DNS，不存在「加密外衣、明文实底」的运行状态。
- 不联网上报：不收集、不传输任何用户数据，所有配置与日志仅保存在设备本地；除用户选择或自行配置的 DoH 服务器（含内置预设）外，不与任何第三方通信。

## 数据流向

设备的 DNS 查询 → 本机加密（DoH/TLS）→ 用户选择或自行配置的 DoH 服务器（含内置预设）→ 加密返回本机。其余业务流量经本机 VPN 隧道原样转发，不经过开发者控制的任何服务器或中转节点。

## 风险披露与适用范围

- 本项目仅供学习交流，使用前请阅读 DISCLAIMER.md。
- 加密 DNS 可能影响部分网络环境下的正常解析（如企业内网、校园网强制认证页面），请自行评估适用性。
- 使用者应遵守所在地的法律法规，利用本工具从事违法活动的责任由使用者自行承担。

## 关于衍生版本

本项目（本仓库）无任何官方衍生版本或授权分发渠道。以「白洞官方」「白洞授权」等名义发布的修改版、二次分发版均与本项目开发者无关。