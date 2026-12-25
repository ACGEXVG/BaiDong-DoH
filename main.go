package main

/*
// 最小 JNI 类型声明（不依赖 jni.h，装机环境更稳）
typedef struct _JNIEnv JNIEnv;
typedef void* jobject;
typedef int jint;
typedef long long jlong;
*/
import "C"

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// 【20261227 DeepSeek 优化】限核降功耗 + 放宽 GC 降低 CPU 占用
func init() {
	runtime.GOMAXPROCS(3)
	debug.SetGCPercent(200)
}

// 引擎版本号：每次交付批次递增，Kotlin 侧读回即握手成功
// （20261210 = 旁路闸门批：非 53 UDP 改环回交 Kotlin，UID 闸门统一在 Kotlin 侧）
// （20261212 = 迁 Go 第二批修复：engineStop 快速清场＋切路日志 IPv4 目标可读）
// （20261213 = 保护桥并发出借：每请求独立连接，消除不可达 IP 4 秒超时的队头阻塞）
// （20261214 = TCP 窗口缩放协商：解析客户端 wscale、SYN-ACK 回告、在途上限 4MB、读缓冲 32KB——修下载限速）
// （20261215 = 诊断防护批：在途上限回退 128KB、在途满/假死 RST 计数进统计行、切路重建上限 2→1 次后只提示）
// （20261216 = 动态切路·只打日志批：重建守门员 TOFU＋线级报警＋L4 整隧道重建待命＋统计行独立定时打印；
//
//	本批切路动作全部只记录不执行，先验证判定质量再放行动作）
//
// （20261217 = 验证修正批·仍只打日志：统计行节流戳拆分修复 TCP统计 永远被吞；
//
//	塌方判定加在途数据护栏——纯停顿不判，桥连失败路径不变。动作批仍待放行）
//
// （20261218 = 全自动挡放行批：L1 重建流真执行（RST 目标全部流）；
//
//	升级挡 L4 整隧道重建真执行（指数退避 30s→240s＋每小时限 3 次，守门员先拦 ARP）。
//	放行依据：v57.2 日志定性——抖音节点 203.0.113.10（已脱敏） 被外部掐（19 次连不上＋3 次对端复位），
//	引擎判定干净，用户拍板「只要网络流畅」）
//
// （20261219 = 静默假死熔断批：app 全静默后 L1 无对象可判的盲区补上——设备在活动
//
//	（DoH 查询/新建连）但数据路下行持续无进展＋旁证健康，连续 2 分钟 → 自动 L4 整隧道重建换路
//	（退避与限次保险照常生效，守门员先拦 ARP）。顺带修复 pwRttWin 从未按窗复位的潜在 bug
//	——修复前 DoH RTT 观测是全程累计均值，旁证「健康」恒成立无判别力）
//
// （20261220 = 僵尸清道批：攻击流量冲着隧道来，每波都在状态池留垃圾——sendRstAndKill
//
//	只杀不清（条目滞留等元组复用）、冻结条目只在下次 tcpFreezeAll 才扫。每 30s 巡池：
//	已关闭滞留/冻结超时未恢复/非冻结 10 分钟无活动 → RST＋清除；污染度上统计行
//	（僵尸清=累计清除，上轮=最近一轮清除数）。定位＝防隧道自己闷死，与熔断（防外部掐死）互补）
//
// （20261221 = 慢速连接治理批：v57.5 装机实锤清道对「活着的占坑」无效——在途满 484→15528
//
//	持续攀升、假死RST仅7＝连接活着不干活（用户定性「慢速DoS」）。新增慢速清道（每 30s）：
//	①在途无进展（有未确认数据但 60s 内 ACK 一次未前进）②零窗滞留（客户端窗口 0 持续 60s）
//	→ RST＋清除，客户端重连即退回正常服务。配套攻击专项日志（用户 12-05 拍板「日志精细化，
//	专查攻击和问题」）：攻击面统计行独立打印（L1切路/L4重建/ARP拦/上游RST/在途满/假死RST/
//	慢速清），清道事件日志带目的地与停滞时长，不再与通用诊断抢 30s 节流额度）
//
// （20261222 = 流量台账批：用户 12-05 拍板「声明和反查做全，专查上下行流量，判 bug 还是攻击」。
//
//	①每流声明：TCP 流关闭打台账行（五元组+上行/下行字节+存活+关闭原因），长流水不丢账；
//	②SNI 嗅探：443 流首包抓 ClientHello SNI（明文，QUIC 不适用）；
//	③域名反查/应用归属/脱敏由 Kotlin 富化（DNS 反查表与 UID 查询是 Android 侧能力；
//	默认脱敏、可疑流明文——对端复位或零流量握手即断）。台账限速 20261224 动态宽松：正常流 50/100/300ms 按速率自动选档，可疑独立 50ms，溢出进统计行）
//
// （20261225 = 台账 SNI 脱敏批：用户 12-05 拍板「先脱敏，保留域名就行」。Go 侧台账行 SNI 原为明文直落盘
//
//	（Kotlin 富化只盖反查域名，盖不到 Go 原始行），本批补齐：正常流 SNI 掩码（SHA-256 前 4 字节 hex＋保留末段域名后缀，
//	与 Kotlin maskDomain 同口径同格式）；可疑流（对端复位/零流量<10s）保持明文——排查优先）
//
// （20261226 = 误报回写＋UDP观测＋档位放宽批：用户 12-05 拍板「行一起做顺便把宽松动态调整一下」。
//
//	①误报回写豁免：固定限速下正常洪峰溢出堆积、形状像攻击（「不宽松设备永远误报为攻击」），
//	新增进程内豁免表（enginePwExempt 写入，重启清零），L1/L4 命中只记「豁免命中【不动手】」不执行，
//	豁免命中进攻击面统计行；②UDP观测补盲：非53 UDP 20261210 起环回交 Kotlin（UID 查询所限），
//	Go 侧 udpFlows 恒 0 属架构现状非缺陷，Kotlin UdpForwarder 补流数/收发计数进普查行；
//	③动态限速放宽：正常流三档阈值 100/300→120/360（装机日志溢出 0.9x＝中档覆盖不住），
//	台账桶 2400→3000/分钟配套）
//
// （20261227 = DNS 前门批（洄游）：UDP/53 解析校验＋全局令牌桶限速前置到 Go——
//
//	格式非法包与超量洪峰在引擎就地拦下，不再环回交 Kotlin；合法查询照旧交接，
//	Kotlin DnsHijack/DdosGuard 原样保留作第二道防线。本文件由巡声 go-engine 导出
//	源码改名 JNI 挂载点而来（com.xunshengdoh→com.huiyoudoh），引擎源码自此留档）
//
// （20261232 = 提速批：针对「下载传输效率＋网页打开慢」。四刀：
//
//	①上行合并写：drain 队列时把积压的多个包攒进同一块缓冲（≤32KB）一次 write，
//	  逐包 syscall 变批量 syscall——上传与双向吞吐受益，单包路径零改动；
//	②上游读缓冲 32KB→64KB：下载场景单次排空更多，循环与锁竞争减半；
//	③Kotlin 侧 DNS 刷新提前：命中且剩余有效期<30s 的热域名后台静默续期，
//	  热站点永远命中满血缓存，网页打开不再撞上过期重查；
//	④解析路径零改动（红线）：缓存命中即返回，刷新只走后台线程）
//
// （20261237 = 假死自愈批：engineTunWriteFails 导出——写TUN失败计数交给 Kotlin 普查线程，
//
//	单窗口增长即 TUN 写通道坏死的直接证据（12-09 实锤：写TUN失败后引擎整体冻结 15 分钟，
//	DoH 无查询、保护探针仍通，探针侧自愈全程失明）。引擎逻辑零改动，仅加只读出口）
//
//export Java_com_baidongdoh_pioneer_EngineBridge_engineVersion
func Java_com_baidongdoh_pioneer_EngineBridge_engineVersion(env *C.JNIEnv, clazz C.jobject) (rc C.jint) {
	defer func() { recover() }() // 铁律③：panic 不出 cgo 边界
	return 20261309              // v3.6.9 热修：网络代际、读退出通知及桥协议一起升级
}

// 【1.9批·弱网挡】弱网渐变挡：Kotlin NetWatch 判定弱网渐变（连续 WARN 渐变、非突变）时开挡，
// pathWatch 的重建流（L1）/整隧道重建（L4）改为只记录不执行——弱网下重建是添乱。
// 突变（ALERT）时 Kotlin 立即关挡让路；换网 reset（pwReset 调用处）随会话清零。
var weakNetMode atomic.Int32

// 弱网挡累计暂缓动作次数（进日志观察）
var weakNetHoldN atomic.Uint64

// 【20261230 伪装模式批】伪装开关：Kotlin 设置页拨动后经 JNI 即时写入，无需重启隧道。
// 只影响攻击特征目标的处理方式，真实查询路径一个字节都不变。
var disguiseOn atomic.Int32

// 当前黑洞挂起中的连接数（限并发，防状态滞涨）与累计黑洞数（进攻击面统计行）
var disguiseHeld atomic.Int64
var disguiseTotal atomic.Uint64

// 并发黑洞上限：超出回退原行为（RST 快速失败）。攻击探针约每分钟一条，正常到不了这个数
const disguiseHoldCap = 128

//export Java_com_baidongdoh_pioneer_EngineBridge_engineSetDisguise
func Java_com_baidongdoh_pioneer_EngineBridge_engineSetDisguise(env *C.JNIEnv, clazz C.jobject, on C.jint) {
	defer func() { recover() }() // 铁律③：panic 不出 cgo 边界
	disguiseOn.Store(int32(on))
}

// 收包计数：Go 读循环唯一写，Kotlin 经 JNI 读（铁律④：不回调 Java，结果经返回值回传）
var packetsRead atomic.Uint64

// 环回交接计数：成功交到 Kotlin 管线（53 DNS + 全部 TCP）的包数
var packetsRelayed atomic.Uint64

// Go 直发计数：非 53 UDP 经 protect 桥直接转发的包数（迁 Go 第一片）
var packetsDirect atomic.Uint64

// 【v11】dispatch panic 拦截计数：readLoop recover 处累加，30s 节流日志可观察
var dispatchPanic atomic.Uint64

// 本地交接端口：Kotlin relayLoop 监听 127.0.0.1:5354（环回流量不进 TUN，无需 protect）
const relayPort = 5354

// tunnel：fd 归属单一化（铁律②）——重启先 Stop 旧再 Start 新，防 double-close
type tunnel struct {
	mu         sync.Mutex
	f          *os.File
	done       chan struct{}
	relay      *net.UDPConn
	bridgePort int
	readerDone chan struct{}
	writer     *tunWriter
}

var cur tunnel

// 【v12·S1 MTU 自适应】Kotlin 探测传入的生效 MTU（1280~1500，回退 1400）；
// udpReplyMTU/tcpMTU 的回包上限、分片长度随它对齐
var tunMTU atomic.Int32

//export Java_com_baidongdoh_pioneer_EngineBridge_engineStart
func Java_com_baidongdoh_pioneer_EngineBridge_engineStart(env *C.JNIEnv, clazz C.jobject, fd C.jint, tokHi C.jint, tokLo C.jint, bridgePort C.jint, mtu C.jint) (rc C.jint) {
	// fd 所有权从 JNI 入口即转移，任何返回码均不得复用该整数。
	if fd < 0 {
		return 2
	}
	cur.mu.Lock()
	defer cur.mu.Unlock()
	var f *os.File
	var rconn *net.UDPConn
	published := false
	defer func() {
		if recover() != nil {
			rc = -1
		}
		if !published {
			if rconn != nil {
				rconn.Close()
			}
			if f != nil {
				f.Close()
			} else {
				syscall.Close(int(fd))
			}
		}
	}()
	if cur.f != nil {
		return 1
	}
	if syscall.SetNonblock(int(fd), true) != nil {
		return 2
	}
	f = os.NewFile(uintptr(fd), "tun")
	if f == nil || f.SetReadDeadline(time.Time{}) != nil {
		return 2
	}
	// 【v12·S1 MTU 自适应】Kotlin 探测物理网卡 MTU（1280~1500，回退 1400）传入，
	// 读缓冲/超 MTU 判断/UDP 分片对齐；怪值防御性夹紧
	tunMTU.Store(int32(mtu))
	if v := tunMTU.Load(); v < 1280 || v > 1500 {
		tunMTU.Store(1400)
	}
	var err error
	rconn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return 3
	}
	if bridgePort <= 0 || bridgePort > 65535 {
		return 4 // Kotlin 统一回退，避免 Go 已接流却没有保护桥
	}
	lazyMu.Lock()
	lazyLastSweep, lazyLastArp, lazyLastStat, lazyLastRead, lazyLastPath = 0, 0, 0, 0, 0
	lazyMu.Unlock()
	dnsTokMu.Lock()
	dnsTokens, dnsTokLast = dnsBucketCap, 0
	dnsTokMu.Unlock()
	diagLogAt.Store(0)
	packetsRead.Store(0)
	packetsRelayed.Store(0)
	packetsDirect.Store(0)
	dispatchPanic.Store(0) // 【v11】panic 计数随会话重置
	// 【1.7批·诊断】写TUN失败/队列满计数随会话重置（对齐 pwReset：网络维度＝隧道会话生命周期），
	// 上传窗口的证据不再被历史累计污染
	tunWriteFail.Store(0)
	tunWriteDrop.Store(0)
	// 【v10·可观测性】统计行节流戳与会话首条标记随会话重置：重建后统计行立即可打印，
	// 不再被上一会话的节流戳压住 30 秒（同进程重建场景）
	diagStatUdpAt.Store(0)
	diagStatTcpAt.Store(0)
	diagStatAttackAt.Store(0)
	diagStatDnsAt.Store(0)
	statsFirstFired.Store(false)
	// 【v3.6.8 P0-8】会话计数全面重置：原 engineStart 漏清 dnsQ*/TCP 计数/熔断状态/
	// v6 失败表/logOnce 节流戳——上一会话的旧账污染新会话统计与判定
	dnsQOK.Store(0)
	dnsQBad.Store(0)
	dnsQLimit.Store(0)
	relayWriteFail.Store(0)
	udpHandoffN.Store(0)
	udpHandoffBytes.Store(0)
	udpHandoffFail.Store(0)
	poisonCheckN.Store(0)
	poisonSameN.Store(0)
	poisonPoisonN.Store(0)
	asyncDropN.Store(0)
	tcpConnectOK.Store(0)
	tcpDenied.Store(0)
	tcpConnectFail.Store(0)
	tcpRstSent.Store(0)
	tcpUpBytes.Store(0)
	tcpDownBytes.Store(0)
	tcpWriteFail.Store(0)
	tcpFreezeN.Store(0)
	tcpResumeN.Store(0)
	tcpInflightWt.Store(0)
	tcpStallRst.Store(0)
	tcpUpReset.Store(0)
	tcpZombieCleanN.Store(0)
	tcpZombieLastN.Store(0)
	tcpSlowRstN.Store(0)
	tcpSlowLastN.Store(0)
	pwL1N.Store(0)
	pwL4N.Store(0)
	gkBlockN.Store(0)
	tcpLedgerN.Store(0)
	tcpLedgerSeq.Store(0)
	tcpLedgerSkip.Store(0)
	tcpLedgerBridgeOK.Store(0)
	tcpEvictions.Store(0)
	tcpWorkerDrop.Store(0)
	tcpLedgerDropN.Store(0)
	tcpPktTooBig.Store(0)
	tcpUpOversize.Store(0)
	weakNetHoldN.Store(0)
	disguiseTotal.Store(0)
	disguiseHeld.Store(0)
	pwExemptHitN.Store(0)
	ledgerLastAt.Store(0)
	ledgerSuspLastAt.Store(0)
	ledgerWinStart.Store(0)
	ledgerWinTry.Store(0)
	logOnceAt.Store(0)
	lineAlarmMu.Lock()
	lineAlarmAt = map[string]int64{} // 线级报警节流表随会话清
	lineAlarmMu.Unlock()
	func() { // v6 快速失败表随会话清（旧网络死段对新网络不再适用）
		v6FailMu.Lock()
		v6FailN = map[string]int{}
		v6FastUntil = map[string]int64{}
		v6FailMu.Unlock()
	}()
	pwReset() // 【20261211】切路检测基线随会话重建（网络维度＝隧道会话生命周期）
	// 【1.9批·弱网挡】换网/重启随会话清零：旧网络的弱网渐变判定对新网络不再适用
	if weakNetMode.Swap(0) == 1 {
		logLine("弱网挡随会话重置清零")
	}
	token := uint64(uint32(tokHi))<<32 | uint64(uint32(tokLo))
	cur.f, cur.relay, cur.bridgePort = f, rconn, int(bridgePort)
	cur.done, cur.readerDone = make(chan struct{}), make(chan struct{})
	cur.writer = startTunWriter(f, cur.done)
	setTun(f)
	udpRelay = rconn
	b := newBridge(int(bridgePort), uint32(tokHi), uint32(tokLo), cur.writer, rconn)
	activePath.Store(b)
	published = true
	diagLog("Go 引擎生效 MTU=%d", tunMTU.Load())
	go readLoop(f, rconn, token, cur.done, cur.readerDone)
	return 0
}

//export Java_com_baidongdoh_pioneer_EngineBridge_engineStop
func Java_com_baidongdoh_pioneer_EngineBridge_engineStop(env *C.JNIEnv, clazz C.jobject) {
	defer func() { recover() }() // 铁律③
	cur.mu.Lock()
	defer cur.mu.Unlock()
	if cur.done != nil {
		close(cur.done) // 铁律②：先 close(done)
	}
	if cur.relay != nil {
		cur.relay.Close()
	}
	if cur.f != nil {
		cur.f.Close() // 再 Close(fd)：阻塞读被唤醒返回
	}
	if cur.readerDone != nil {
		<-cur.readerDone // 只等已取消的本地 TUN 读循环，不等远端建连或桥日志
	}
	if old := activePath.Swap(nil); old != nil {
		old.cancel()
	}
	setTun(nil)
	cur.f, cur.relay, cur.done, cur.readerDone, cur.writer = nil, nil, nil, nil, nil
	closeUdpAll()
	closeTcpAll()
}

//export Java_com_baidongdoh_pioneer_EngineBridge_engineNetworkChanged
func Java_com_baidongdoh_pioneer_EngineBridge_engineNetworkChanged(env *C.JNIEnv, clazz C.jobject) {
	defer func() { recover() }()
	cur.mu.Lock()
	defer cur.mu.Unlock()
	old := activePath.Load()
	if old == nil || cur.f == nil {
		return
	}
	next := newBridge(old.port, old.hi, old.lo, cur.writer, cur.relay)
	// 与新 SYN 入表共用一把锁。后来的流只挂新路径，旧连接的迟到结果不再上报。
	tcpMu.Lock()
	stale := tcpConns
	tcpConns = map[tcpConnKey]*tcpConn{}
	activePath.Store(next)
	tcpMu.Unlock()
	old.cancel()
	for _, c := range stale {
		c.mu.Lock()
		var rst []byte
		if !c.closed && !c.disguised && c.state != stConnecting {
			rst = c.buildPacketLocked(c.ourNext, c.clientNext, tcpRst|tcpAck, 0, nil)
		}
		c.killLocked()
		c.mu.Unlock()
		c.closeUpstream()
		// 只通知本地已握手的旧流，不重建 TUN、不触碰新流或外部目标。
		if rst != nil && next.submit(rst, false) {
			tcpRstSent.Add(1)
		}
	}
	v6FailMu.Lock()
	v6FailN, v6FastUntil = map[string]int{}, map[string]int64{}
	v6FailMu.Unlock()
	pwReset()
	poisonClearAll()
	weakNetMode.Store(0)
	logLine("物理网络变化，已回收旧 TCP 流 %d 条，TUN 保留", len(stale))
}

//export Java_com_baidongdoh_pioneer_EngineBridge_enginePackets
func Java_com_baidongdoh_pioneer_EngineBridge_enginePackets(env *C.JNIEnv, clazz C.jobject) (rc C.jlong) {
	defer func() { recover() }() // 铁律③
	return C.jlong(packetsRead.Load())
}

//export Java_com_baidongdoh_pioneer_EngineBridge_engineRelayed
func Java_com_baidongdoh_pioneer_EngineBridge_engineRelayed(env *C.JNIEnv, clazz C.jobject) (rc C.jlong) {
	defer func() { recover() }() // 铁律③
	return C.jlong(packetsRelayed.Load())
}

//export Java_com_baidongdoh_pioneer_EngineBridge_engineDirect
func Java_com_baidongdoh_pioneer_EngineBridge_engineDirect(env *C.JNIEnv, clazz C.jobject) (rc C.jlong) {
	defer func() { recover() }() // 铁律③
	return C.jlong(packetsDirect.Load())
}

//export Java_com_baidongdoh_pioneer_EngineBridge_engineGoroutines
func Java_com_baidongdoh_pioneer_EngineBridge_engineGoroutines(env *C.JNIEnv, clazz C.jobject) (rc C.jint) {
	defer func() { recover() }() // 铁律③
	return C.jint(runtime.NumGoroutine())
}

//export Java_com_baidongdoh_pioneer_EngineBridge_engineUdpFlows
func Java_com_baidongdoh_pioneer_EngineBridge_engineUdpFlows(env *C.JNIEnv, clazz C.jobject) (rc C.jint) {
	defer func() { recover() }() // 铁律③
	udpMu.Lock()
	defer udpMu.Unlock()
	return C.jint(len(udpFlows))
}

//export Java_com_baidongdoh_pioneer_EngineBridge_engineTcpFlows
func Java_com_baidongdoh_pioneer_EngineBridge_engineTcpFlows(env *C.JNIEnv, clazz C.jobject) (rc C.jint) {
	defer func() { recover() }() // 铁律③
	tcpMu.Lock()
	defer tcpMu.Unlock()
	return C.jint(len(tcpConns))
}

//export Java_com_baidongdoh_pioneer_EngineBridge_engineTunWriteFails
func Java_com_baidongdoh_pioneer_EngineBridge_engineTunWriteFails(env *C.JNIEnv, clazz C.jobject) (rc C.jlong) {
	defer func() { recover() }() // 铁律③
	return C.jlong(tunWriteFail.Load())
}

//export Java_com_baidongdoh_pioneer_EngineBridge_engineRttSample
func Java_com_baidongdoh_pioneer_EngineBridge_engineRttSample(env *C.JNIEnv, clazz C.jobject, idx C.jint, rttMicros C.jint) {
	defer func() { recover() }() // 铁律③
	i := int(idx)
	if i < 0 || i > 2 || rttMicros <= 0 { // 【v3.6.8】允许 idx 0..2（三家上游）
		return
	}
	pwFeedRtt(i, float64(rttMicros)/1000.0) // 微秒 → 毫秒
}

//export Java_com_baidongdoh_pioneer_EngineBridge_engineTcpFreeze
func Java_com_baidongdoh_pioneer_EngineBridge_engineTcpFreeze(env *C.JNIEnv, clazz C.jobject) {
	defer func() { recover() }() // 铁律③
	tcpFreezeAll()
}

// 【20261226 误报回写】写豁免表：ipv4 为目标地址按大端打包的 32 位整数（Kotlin 解析点分串后传入，
// 规避最小 JNI 声明无 jstring 支持）。进程内生效，重启清零；返回当前豁免条数。
//
//export Java_com_baidongdoh_pioneer_EngineBridge_enginePwExempt
func Java_com_baidongdoh_pioneer_EngineBridge_enginePwExempt(env *C.JNIEnv, clazz C.jobject, ipv4 C.jlong) (rc C.jint) {
	defer func() { recover() }() // 铁律③：panic 不出 cgo 边界
	u := uint32(uint64(ipv4))
	key := string([]byte{byte(u >> 24), byte(u >> 16), byte(u >> 8), byte(u)})
	pwMu.Lock()
	pwExempt[key] = time.Now().UnixMilli()
	n := len(pwExempt)
	pwMu.Unlock()
	logLine("豁免写入：目标 %s 已加入误报豁免表（L1/L4 命中只记不动手，重启清零），当前豁免 %d 条",
		pwKeyStr(key), n)
	return C.jint(n)
}

// 【第二十二批·投毒自愈】换网清投毒表：旧网络判定的假 IP 对新网络可能是冤案，
// Kotlin 在网络变更钩子里调用（对齐 engineTcpFreeze 的调用时机）。进程内生效，重启自然清零
//
//export Java_com_baidongdoh_pioneer_EngineBridge_enginePoisonClear
func Java_com_baidongdoh_pioneer_EngineBridge_enginePoisonClear(env *C.JNIEnv, clazz C.jobject) {
	defer func() { recover() }() // 铁律③：panic 不出 cgo 边界
	poisonClearAll()
}

// 【1.9批·弱网挡】Kotlin NetWatch 弱网渐变判定写入：1=开挡（pathWatch 动作只记录不执行）0=关挡。
// 突变（ALERT）时 Kotlin 立即关挡让路；换网 reset 时 Go 侧随会话清零（见 engineStart 的 pwReset 调用处）。
//
//export Java_com_baidongdoh_pioneer_EngineBridge_engineWeakNetMode
func Java_com_baidongdoh_pioneer_EngineBridge_engineWeakNetMode(env *C.JNIEnv, clazz C.jobject, mode C.jint) {
	defer func() { recover() }() // 铁律③：panic 不出 cgo 边界
	m := int32(mode)
	if m != 0 && m != 1 {
		return
	}
	prev := weakNetMode.Swap(m)
	if prev != m {
		if m == 1 {
			logLine("弱网挡开启：监测判弱网渐变，pathWatch 重建动作改为只记录不执行")
		} else {
			logLine("弱网挡关闭：恢复 pathWatch 正常动作（累计暂缓 %d 次）", weakNetHoldN.Load())
		}
	}
}

// 【防重放批】交接序号：会话内严格递增，Kotlin 侧校验，重放包序号不增即丢。
// 仅读循环 goroutine 递增发送（环回本就保序）；若日后启用多 worker 回落路径，需改滑动窗口。
var relaySeq atomic.Uint64

// stampSeq：往交接头 [8:16] 盖当前序号——每次发送前调用，保证逐包唯一递增
func stampSeq(full []byte) {
	if len(full) >= 16 {
		binary.BigEndian.PutUint64(full[8:16], relaySeq.Add(1))
	}
}

// 非 53 TCP 交给 Go，DNS 和其他 UDP 经环回交给 Kotlin。
func readLoop(f *os.File, relay *net.UDPConn, token uint64, done, readerDone chan struct{}) {
	defer close(readerDone)
	defer func() {
		if recover() != nil {
			dispatchPanic.Add(1)
		}
		select {
		case <-done:
			return
		default:
			if b := activePath.Load(); b != nil {
				b.notifyDead()
			}
		}
	}()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relayPort}
	// buf 前 16 字节放交接头：令牌(8B) + 会话内递增序号(8B)，包体从 buf[16:] 起
	// 【防重放批】序号每发一次盖一次，Kotlin 校验严格递增：本机捕获重放的同令牌包因序号不增被丢
	buf := make([]byte, 16+65536)
	binary.BigEndian.PutUint64(buf[:8], token)
	if runtime.GOOS != "android" {
		go gatekeeperCheck()
	} // 无 root 的 Android 16 不读取受限 /proc/net
	// 【先锋版 v1·零空闲唤醒】pathWatchLoop/arpWatchLoop/statPrintLoop 三个常驻 ticker 已移除，
	// 维护工作改由 readLoop 内 lazyMaintenance() 搭数据包顺风车：无流量即零唤醒
	var nextCheck time.Time
	for {
		n, err := f.Read(buf[16:])
		select {
		case <-done:
			return
		default:
		}
		if err != nil {
			return // 异常退出走上面的 D 信号，显式 Stop 不发送
		}
		if n <= 0 {
			continue
		}
		packetsRead.Add(1)
		full := buf[:16+n]
		pkt := buf[16 : 16+n]
		if dispatch(pkt, full, relay, dst) {
			packetsRelayed.Add(1)
		}
		// 有包才检查。先用读循环局部的单调时钟截流，游戏小包无需逐包抢维护锁。
		if now := time.Now(); !now.Before(nextCheck) {
			nextCheck = now.Add(500 * time.Millisecond)
			lazyMaintenance()
		}
		// 交接失败（本地管线未就绪等）静默丢包：客户端重试，绝不阻塞读循环
	}
}

// dispatch：包分流。返回 true = 已环回交接 Kotlin（计入 relayed）。
// 非 53 UDP 仍统一环回 Kotlin，不能绕过 UID 闸门。
func dispatch(pkt, full []byte, relay *net.UDPConn, dst *net.UDPAddr) bool {
	if len(pkt) < 1 {
		return false
	}
	var proto int
	var off int
	var src, dstIp []byte
	isV4 := pkt[0]>>4 == 4
	if isV4 {
		if len(pkt) < 20 {
			return false
		}
		ihl := int(pkt[0]&0x0F) * 4
		if ihl < 20 || len(pkt) < ihl+8 {
			return false
		}
		// 非首片（分片偏移>0）无传输层头，无法分流，丢弃（客户端重传）
		if (uint16(pkt[6]&0x1F)<<8 | uint16(pkt[7])) != 0 {
			return false
		}
		proto = int(pkt[9])
		off = ihl
		src = pkt[12:16]
		dstIp = pkt[16:20]
	} else if pkt[0]>>4 == 6 {
		if len(pkt) < 48 {
			return false
		}
		src = pkt[8:24]
		dstIp = pkt[24:40]
		// 【GLM评审#2】逐跳走 IPv6 扩展头链，与 Kotlin dispatch6 对齐：
		// Hop-by-Hop(0)/Routing(43)/DestOpts(60)/AH(51) 继续走链；
		// Fragment(44) 只放行原子片（offset=0 且 M=0）；No Next(59) 丢弃
		proto = int(pkt[6])
		off = 40
		hops := 0
		for {
			if proto == 0 || proto == 43 || proto == 60 {
				if off+2 > len(pkt) {
					return false
				}
				proto = int(pkt[off])
				off += (int(pkt[off+1]) + 1) * 8
			} else if proto == 51 {
				if off+4 > len(pkt) {
					return false
				}
				proto = int(pkt[off])
				off += (int(pkt[off+1]) + 2) * 4
			} else if proto == 44 {
				if off+8 > len(pkt) {
					return false
				}
				fragOff := int(binary.BigEndian.Uint16(pkt[off+2:off+4])) >> 3
				if fragOff != 0 || pkt[off+3]&0x01 != 0 {
					return false
				}
				proto = int(pkt[off])
				off += 8
			} else {
				break
			}
			hops++
			if hops > 8 || off >= len(pkt) {
				return false
			}
		}
		if proto == 59 {
			return false
		}
	} else {
		return false
	}
	// 【v11·GLM评审P1-1】传输层头边界检查：IPv6 扩展头链退出后 off 可能距包尾不足 4 字节，
	// 下方 case 6 读 dport（pkt[off+2]/pkt[off+3]）会越界 panic——readLoop 的 recover 接住后
	// goroutine 退出、TUN 读循环停摆（GLM v10 评审第十二节实锤）。off+8 覆盖 TCP/UDP 头最小前 8 字节
	if off+8 > len(pkt) {
		return false
	}
	switch proto {
	case 6: // TCP：53 交 Kotlin DNS 网关，其余 Go 转发（迁 Go 第二片）
		dport := uint16(pkt[off+2])<<8 | uint16(pkt[off+3])
		if dport == 53 {
			stampSeq(full)
			if _, werr := relay.WriteToUDP(full, dst); werr != nil {
				relayWriteFail.Add(1) // 【v3.6.8】交接失败可见：不计入成功口径
				return false
			}
			return true
		}
		pwCountPkt(dstIp)
		if len(pkt) >= off+20 {
			flags := pkt[off+13] & 0x3F
			key := makeTcpKey(src, uint16(pkt[off])<<8|uint16(pkt[off+1]), dstIp, dport)
			tcpMu.Lock()
			c, known := tcpConns[key]
			tcpMu.Unlock()
			if known {
				if c.isDisguised() {
					// 【20261230 伪装模式】黑洞挂起：一切客户端包静默吞掉——
					// 不补 SYN-ACK、不应答、不 RST，对端视角＝连上了但对端死了
					return false
				}
				if flags&tcpSyn != 0 && flags&tcpAck == 0 {
					c.onSynRetrans() // SYN 重传：补发 SYN-ACK（对齐 Kotlin onSyn 语义）
					return false
				}
				if seg, ok := parseTcpSeg(pkt, off, isV4); ok {
					c.onPacket(&seg)
					return false
				}
			} else if flags&tcpSyn != 0 && flags&tcpAck == 0 {
				// 新连接：Go 接管（桥不可用时内部回落环回交 Kotlin）
				tcpOnSyn(pkt, off, full, src, dstIp, isV4)
				return false
			}
		}
		// 其余（Kotlin 管线既有流/解析失败）：环回交接
		stampSeq(full)
		if _, werr := relay.WriteToUDP(full, dst); werr != nil {
			relayWriteFail.Add(1) // 【v3.6.8】交接失败可见
			return false
		}
		return true
	case 17: // UDP
		dport := uint16(pkt[off+2])<<8 | uint16(pkt[off+3])
		if dport == 53 {
			// 【20261227 DNS 前门批】解析校验＋令牌桶限速前置到 Go：
			// 格式非法与超量洪峰就地拦下，不再环回交 Kotlin；合法查询照旧交接
			if len(pkt) < off+8 {
				return false
			}
			udpLen := int(binary.BigEndian.Uint16(pkt[off+4 : off+6]))
			if udpLen < 20 || off+udpLen > len(pkt) { // UDP 头 8 + DNS 头 12
				dnsQBad.Add(1)
				diagLog("DNS前门拦下（格式非法，累计 %d）", dnsQBad.Load())
				return false
			}
			if !dnsValid(pkt[off+8 : off+udpLen]) {
				dnsQBad.Add(1)
				diagLog("DNS前门拦下（格式非法，累计 %d）", dnsQBad.Load())
				return false
			}
			if !dnsAllow() {
				n := dnsQLimit.Add(1)
				diagLog("DNS前门拦下（令牌桶限速，累计 %d）", n)
				return false
			}
			dnsQOK.Add(1)
			stampSeq(full)
			if _, werr := relay.WriteToUDP(full, dst); werr != nil {
				relayWriteFail.Add(1) // 【v3.6.8】DNS 交接失败可见：Kotlin 管线未就绪/端口不可达不再静默黑洞
				return false
			}
			return true
		}
		if len(pkt) <= off+8 {
			return false
		}
		// 【20261210 旁路闸门批】非 53 UDP 改环回交 Kotlin：UID 归属查询
		// （getConnectionOwnerUid）是 Android API，Go 侧无法执行，闸门只能统一在
		// Kotlin（SpeedGate.gateForward）。Go 直发路径停用保留（submitUdp/handleUdpJob
		// 不再被 dispatch 调用，桥回退逻辑原样保留作参考）。
		stampSeq(full)
		if n, werr := relay.WriteToUDP(full, dst); werr != nil || n != len(full) {
			relayWriteFail.Add(1)
			udpHandoffFail.Add(1)
			return false
		}
		udpHandoffN.Add(1)
		udpHandoffBytes.Add(uint64(len(pkt)))
		return true
	}
	return false
}

// ---------- DNS 前门（20261227 批）：解析校验＋令牌桶限速 ----------
//
// UDP/53 在引擎就地验收：格式非法（超短/响应位/压缩指针/题目数异常）与令牌桶
// 超量的查询直接拦下，不再环回交 Kotlin——正常查询只付几个字节判断的成本，
// 洪峰与垃圾包不再占用交接管线与 Kotlin 线程池。Kotlin 侧 DdosGuard（每源窗口）
// 与 DnsHijack 校验原样保留作第二道防线。失败模式＝客户端重试（抗攻红线）。

var dnsQOK atomic.Uint64    // 放行交接数
var dnsQBad atomic.Uint64   // 格式非法拦下数
var dnsQLimit atomic.Uint64 // 令牌桶限速拦下数
// 【v3.6.8 P0-2】环回交接写失败计数：原三处 relay.WriteToUDP 错误被丢弃，
// Kotlin 管线未监听/端口不可达时 DNS 查询被静默黑洞而 packetsRelayed 照常增长——
// 日志「看起来交接成功」实际全丢，断网不可定案。改为：失败计数＋不计入成功口径
var relayWriteFail atomic.Uint64

// TUN 出来的非 53 UDP，只统计 Go 写入本机环回。IP 字节不含 16 B 交接头，不等于计费流量。
var udpHandoffN, udpHandoffBytes, udpHandoffFail atomic.Uint64

// 令牌桶：全局一桶。容量 240（容忍开机/联网瞬间的应用齐发突发），
// 每秒回填 40（正常手机 DNS 峰值远低于此，只有持续洪峰摸得到顶）
const (
	dnsBucketCap    = 240.0
	dnsRefillPerSec = 40.0
)

var (
	dnsTokMu   sync.Mutex
	dnsTokens  = dnsBucketCap
	dnsTokLast int64
)

func dnsAllow() bool {
	dnsTokMu.Lock()
	defer dnsTokMu.Unlock()
	now := nowMs()
	if dnsTokLast == 0 {
		dnsTokLast = now
	}
	dnsTokens += float64(now-dnsTokLast) / 1000.0 * dnsRefillPerSec
	dnsTokLast = now
	if dnsTokens > dnsBucketCap {
		dnsTokens = dnsBucketCap
	}
	if dnsTokens >= 1 {
		dnsTokens--
		return true
	}
	return false
}

// dnsValid：DNS 查询结构校验（零分配）。合法查询＝头部 12 字节完整、QR=0、
// 题目数 1~32、题目段标签 ≤63 且无压缩指针、全程不越界
func dnsValid(p []byte) bool {
	if len(p) < 12 {
		return false
	}
	if p[2]&0x80 != 0 { // QR=1：客户端不该发响应
		return false
	}
	qd := int(binary.BigEndian.Uint16(p[4:6]))
	if qd < 1 || qd > 32 {
		return false
	}
	off := 12
	for i := 0; i < qd; i++ {
		for hops := 0; ; hops++ {
			if hops > 128 || off >= len(p) {
				return false
			}
			l := int(p[off])
			if l == 0 {
				off++
				break
			}
			if l&0xC0 != 0 || l > 63 || off+1+l > len(p) { // 查询名无压缩指针
				return false
			}
			off += 1 + l
		}
		if off+4 > len(p) { // qtype + qclass
			return false
		}
		off += 4
	}
	return true
}

// ---------- Go 直发：非 53 UDP 转发（迁 Go 第一片） ----------
//
// 出站套接字由 Kotlin protect 桥代建（Go 无法调 VpnService.protect）：
// 每条流（源→目的五元组）对应一个受保护且已 connect 的 UDP socket，
// Go 拿 fd 后 os.NewFile + net.FilePacketConn 包装自行收发；
// 回包按流还原成「原目的→原源」写回 TUN。
// 与 Kotlin UdpForwarder 同款约定：H21 不校验源地址仅弃链路本地源；
// 流表有界逐出最旧；空闲 120s 回收；回包超 MTU 丢弃。

type udpJob struct {
	full    []byte // 令牌+完整包（桥不可用时回落环回交接用）
	payload []byte // UDP 载荷
	src     []byte
	dst     []byte
	sport   uint16
	dport   uint16
	isV4    bool
}

type udpSession struct {
	key      string
	file     *os.File // 包住 Kotlin 交来的 fdN（归属：Go 用完自己 close）
	conn     *net.UDPConn
	fd       int
	srcIp    []byte
	srcPort  uint16
	dstIp    []byte
	dstPort  uint16
	isV4     bool
	lastUsed atomic.Int64 // unix ms
}

const (
	udpFlowTimeoutMs = int64(120_000)
	udpMaxFlows      = 256
	// 【v12·S1】回包上限随 tunMTU 动态对齐（Kotlin 探测传入，回退 1400），超 MTU 回包会被 TUN 丢弃
	udpReplyMTUFallback = 1400
	udpWorkerN          = 8
	udpJobQueue         = 512
)

// udpReplyMTU：当前生效回包上限（v12 起随 tunMTU 动态）
func udpReplyMTU() int32 {
	if v := tunMTU.Load(); v > 0 {
		return v
	}
	return udpReplyMTUFallback
}

var (
	udpMu    sync.Mutex
	udpFlows = map[string]*udpSession{}
	udpJobs  chan udpJob
	udpRelay *net.UDPConn // 环回交接口（桥不可用时回落用）
	ipID     atomic.Uint32
)

// TUN 写端：读写都可能有并发（读循环 setTun、写线程 getTun），统一加锁
var tunMu sync.RWMutex
var udpTun *os.File

func setTun(f *os.File) {
	tunMu.Lock()
	udpTun = f
	tunMu.Unlock()
}

func getTun() *os.File {
	tunMu.RLock()
	defer tunMu.RUnlock()
	return udpTun
}

// 【诊断批】回包写 TUN 串行化：单写 goroutine + 有界 channel（对齐 Kotlin TunWriter v35）。
// 各 receiveLoop 只投递不写，队列满丢包计数（客户端重试），杜绝多 goroutine 交叉写 TUN。
type tunItem struct {
	path *bridgeClient
	pkt  []byte
}
type tunWriter struct {
	queue chan tunItem
	done  <-chan struct{}
	dead  atomic.Bool
}

var tunWriteDrop atomic.Uint64
var tunWriteFail atomic.Uint64

// 【回程诊断】流级收发计数：区分「发了没回」与「回包没写进 TUN」
var udpSendOK atomic.Uint64      // sendUdp 成功出站包数
var udpRecvPkt atomic.Uint64     // receiveLoop 收到上游回包数
var udpReplyTooBig atomic.Uint64 // 回包超 MTU 被丢弃数

func startTunWriter(f *os.File, done <-chan struct{}) *tunWriter {
	w := &tunWriter{queue: make(chan tunItem, 1024), done: done}
	go func() {
		defer func() {
			if recover() != nil {
				if path := activePath.Load(); path != nil && path.writer == w {
					path.notifyDead()
				}
			}
		}()
		consecutive := 0
		for {
			select {
			case <-done:
				return
			case item := <-w.queue:
				if item.path != activePath.Load() {
					continue
				}
				n, err := f.Write(item.pkt)
				if item.path != activePath.Load() {
					continue
				}
				if err != nil || n != len(item.pkt) {
					select {
					case <-done:
						return
					default:
					}
					tunWriteFail.Add(1)
					consecutive++
					if consecutive >= 10 {
						item.path.notifyDead()
					}
				} else {
					consecutive = 0
				}
			}
		}
	}()
	return w
}

// 数据段由连接工人做有限背压，控制段不阻塞唯一读循环。绝不写入后继会话。
func (b *bridgeClient) submit(pkt []byte, wait bool) bool {
	if b == nil || b != activePath.Load() || pkt == nil {
		return false
	}
	item := tunItem{b, pkt}
	select {
	case b.writer.queue <- item:
		return true
	default:
	}
	if wait {
		timer := time.NewTimer(20 * time.Millisecond)
		defer timer.Stop()
		select {
		case b.writer.queue <- item:
			return true
		case <-b.ctx.Done():
			return false
		case <-timer.C:
		}
	}
	tunWriteDrop.Add(1)
	return false
}

// 只供未启用的 UDP 直发代码保留。
func tunWriteAsync(pkt []byte) {
	activePath.Load().submit(pkt, false)
}

// 【诊断批】Go 侧诊断日志：经桥 L 命令写 Kotlin SafeLogger，30s 节流防刷屏
var diagLogAt atomic.Int64

func diagLog(format string, args ...interface{}) {
	now := time.Now().UnixMilli()
	last := diagLogAt.Load()
	if now-last < 30_000 || !diagLogAt.CompareAndSwap(last, now) {
		return
	}
	asyncCmd("L " + fmt.Sprintf(format, args...)) // 【v3.6.8】读循环异步化：入队不阻塞
}

// 【回程诊断】统计行独立节流，不与错误日志抢额度
// 【20261217 修复】原实现 UDP/TCP 两行共用一个节流戳：UDP 行先占坑，TCP 行永远被
// 30s 节流吞掉（装机日志 TCP统计 零条实锤）——在途满/假死RST/异常复位等关键计数
// 因此全程不可见。改为每行独立计时戳。
var diagStatUdpAt atomic.Int64
var diagStatTcpAt atomic.Int64
var diagStatAttackAt atomic.Int64 // 【20261221】攻击面统计行独立节流戳
var diagStatDnsAt atomic.Int64    // 【20261227】DNS 前门统计行独立节流戳
var statsFirstFired atomic.Bool   // 【v10】会话首条统计行标记（恢复打印可观测）

func statLine(stamp *atomic.Int64, format string, args ...interface{}) {
	now := time.Now().UnixMilli()
	last := stamp.Load()
	if now-last < 30_000 || !stamp.CompareAndSwap(last, now) {
		return
	}
	asyncCmd("L " + fmt.Sprintf(format, args...)) // 【v3.6.8】读循环异步化
}

var udpSweepAt atomic.Int64
var udpStarted atomic.Bool

func startUdpWorkers(done chan struct{}) {
	udpJobs = make(chan udpJob, udpJobQueue)
	udpStarted.Store(true)
	for i := 0; i < udpWorkerN; i++ {
		go func() {
			defer func() { recover() }() // 铁律③
			for {
				select {
				case <-done:
					return
				case j := <-udpJobs:
					handleUdpJob(j)
				}
			}
		}()
	}
}

func submitUdp(full, payload, src, dst []byte, sport, dport uint16, isV4 bool) {
	// H21 教训：链路本地源（fe80::/10）回包无法经 TUN 路由，静默丢弃
	if !isV4 && isLinkLocalV6(src) {
		return
	}
	j := udpJob{
		full:    append([]byte(nil), full...),
		payload: append([]byte(nil), payload...),
		src:     append([]byte(nil), src...),
		dst:     append([]byte(nil), dst...),
		sport:   sport,
		dport:   dport,
		isV4:    isV4,
	}
	select {
	case udpJobs <- j:
		// 已提交工作池
	default:
		// 队列满直接丢：客户端重试，绝不阻塞读循环
		udpJobDrop.Add(1)
		diagLog("UDP任务队列满已丢#%d", udpJobDrop.Load())
	}
}

func handleUdpJob(j udpJob) {
	defer func() { recover() }() // 铁律③
	maybeSweepUdp()
	key := udpKey(j.src, j.sport, j.dst, j.dport)
	udpMu.Lock()
	s := udpFlows[key]
	udpMu.Unlock()
	if s != nil {
		s.lastUsed.Store(time.Now().UnixMilli())
		sendUdp(s, j)
		return
	}
	udpMu.Lock()
	if len(udpFlows) >= udpMaxFlows {
		victim := evictOldestUdpLocked()
		udpMu.Unlock()
		if victim != nil {
			victim.close()
		}
	} else {
		udpMu.Unlock()
	}
	ns := newUdpSession(key, j)
	if ns == nil {
		// 桥不可用：回落环回交接，非 53 UDP 仍走 Kotlin 转发器
		relayFallback(j)
		return
	}
	udpMu.Lock()
	curFlow, dup := udpFlows[key]
	if !dup {
		udpFlows[key] = ns
		udpMu.Unlock()
		go udpReceiveLoop(ns)
		sendUdp(ns, j)
		return
	}
	udpMu.Unlock()
	ns.close() // 并发建流：保留已有，关掉新建
	curFlow.lastUsed.Store(time.Now().UnixMilli())
	sendUdp(curFlow, j)
}

var udpJobDrop atomic.Uint64
var udpSendFail atomic.Uint64

func sendUdp(s *udpSession, j udpJob) {
	s.conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
	if _, err := s.conn.Write(j.payload); err != nil {
		// 上游发送失败：关流（与 Kotlin UdpForwarder 一致），客户端重试重建
		n := udpSendFail.Add(1)
		removeUdpFlow(s)
		// 【诊断批】带目的地节流日志：治 Go 侧失明（此前发送失败静默无日志）
		diagLog("UDP直发发送失败#%d %s", n, errnoToken(err))
		return
	}
	udpSendOK.Add(1)
}

func newUdpSession(key string, j udpJob) *udpSession {
	conn, file, fd, err := activePath.Load().openUdp(net.IP(j.dst).String(), int(j.dport))
	if err != nil {
		return nil
	}
	s := &udpSession{
		key:     key,
		file:    file,
		conn:    conn,
		fd:      fd,
		srcIp:   append([]byte(nil), j.src...),
		srcPort: j.sport,
		dstIp:   append([]byte(nil), j.dst...),
		dstPort: j.dport,
		isV4:    j.isV4,
	}
	s.lastUsed.Store(time.Now().UnixMilli())
	return s
}

func udpReceiveLoop(s *udpSession) {
	defer func() { recover() }() // 铁律③
	buf := make([]byte, udpReplyMTU())
	for {
		n, err := s.conn.Read(buf)
		if err != nil {
			return // 流已关（超时逐出/发送失败/隧道停止）
		}
		if n <= 0 {
			continue
		}
		udpRecvPkt.Add(1)
		pkt := buildUdpReply(s, buf[:n])
		if pkt == nil {
			// 【v6 视频批】v4 超大回包改走 IP 分片（客户端内核重组，应用层无感）；
			// v6 仍丢弃并计数（分片扩展头后续批再做）
			if s.isV4 {
				writeFragmentedReplyV4(s, buf[:n])
			} else {
				udpReplyTooBig.Add(1)
			}
			continue
		}
		if getTun() != nil {
			packetsDirect.Add(1)
			tunWriteAsync(pkt) // 【诊断批】回包只投递，专职写线程串行写 TUN
		}
	}
}

// conn 与 file 各自只关自己持有的编号，Kotlin 端没有长期登记表。
func (s *udpSession) close() {
	s.conn.Close()
	s.file.Close()
}

func removeUdpFlow(s *udpSession) {
	udpMu.Lock()
	curFlow, ok := udpFlows[s.key]
	if ok && curFlow == s {
		delete(udpFlows, s.key)
	}
	udpMu.Unlock()
	if ok && curFlow == s {
		s.close()
	}
}

func evictOldestUdpLocked() *udpSession {
	var oldest *udpSession
	var oldestKey string
	var oldestTime int64 = 1 << 62
	for k, v := range udpFlows {
		t := v.lastUsed.Load()
		if oldest == nil || t < oldestTime {
			oldest, oldestKey, oldestTime = v, k, t
		}
	}
	if oldest != nil {
		delete(udpFlows, oldestKey)
	}
	return oldest
}

// ---------- 【先锋版 v1·零空闲唤醒】惰性维护 ----------
// 原三个常驻 ticker（statPrintLoop 30s / pathWatchLoop 5s / arpWatchLoop 30s）无论有无流量
// 每轮都唤醒 CPU，是空闲耗电主源。改为搭 readLoop 数据包顺风车：有包才检查，各任务按
// 各自节流窗口执行；完全无流量时统计行/ARP 巡检/切路检测全部暂停（用户拍板口径：空闲
// 不唤醒，有 DNS 查询才干活）。
// 代价说明：无流量期间不再有统计行输出、ARP 表不再巡检、切路基线不更新——恢复流量后自动接续。
// 重活全部放临时 goroutine（各带 recover，铁律③），绝不阻塞读循环。

var (
	lazyMu        sync.Mutex
	lazyLastSweep int64  // 上次清道（tcpSweepZombies+tcpSweepSlow）时刻
	lazyLastArp   int64  // 上次 ARP 巡检时刻
	lazyLastStat  int64  // 上次统计打印时刻
	lazyLastRead  uint64 // 上次统计时的 packetsRead 快照（无变化不打印）
	lazyLastPath  int64  // 上次切路检测时刻
)

const (
	lazySweepEveryMs = 60 * 1000 // 清道：原 30s 减频为 60s
	lazyArpEveryMs   = 30 * 1000 // ARP：维持 30s 节流
	lazyStatEveryMs  = 30 * 1000 // 统计：维持 30s 节流，但仅在包计数变化时打印
)

func lazyMaintenance() {
	now := nowMs()
	lazyMu.Lock()
	runSweep := now-lazyLastSweep >= lazySweepEveryMs
	if runSweep {
		lazyLastSweep = now
	}
	runArp := runtime.GOOS != "android" && now-lazyLastArp >= lazyArpEveryMs
	if runArp {
		lazyLastArp = now
	}
	curRead := packetsRead.Load()
	runStat := now-lazyLastStat >= lazyStatEveryMs && curRead != lazyLastRead
	if runStat {
		lazyLastStat = now
		lazyLastRead = curRead
	}
	runPath := now-lazyLastPath >= int64(pwWindow/time.Millisecond)
	if runPath {
		lazyLastPath = now
	}
	lazyMu.Unlock()
	if runSweep {
		go func() {
			defer func() { recover() }() // 铁律③
			tcpSweepZombies()
			tcpSweepSlow()
		}()
	}
	if runArp {
		go func() {
			defer func() { recover() }() // 铁律③
			arpCheck()
		}()
	}
	if runStat {
		go func() {
			defer func() {
				if r := recover(); r != nil { // 铁律③＋【v10】panic 不再无声吞掉：统计行停摆现场留痕
					logLine("统计行打印异常 panic: %v", r)
				}
			}()
			printStats()
			// 【v10·可观测性】会话首条统计行落标记日志：重启/重建后统计行是否恢复，装机日志一眼可判
			if statsFirstFired.CompareAndSwap(false, true) {
				logLine("统计行随流量恢复打印（会话首条）")
			}
		}()
	}
	if runPath {
		go func() {
			defer func() { recover() }() // 铁律③
			pathWatchTick()
		}()
	}
}

// tcpSweepZombies：【20261220 僵尸清道】攻击流量冲着隧道来，每波都在状态池留垃圾。
// 三类滞留条目：①已关闭仍在池（sendRstAndKill 只杀不清，等元组复用才有人收）；
// ②冻结超 60s 未恢复（原 tcpSweepFrozen 只在 tcpFreezeAll 开头被调，挂起后无人再扫）；
// ③非冻结连接 10 分钟无活动（工人存活时 3 分钟即 RST，能熬到 10 分钟必是工人已死）。
// 统一 RST＋清除；污染度进统计行（僵尸清=累计，上轮=最近一轮）。
func tcpSweepZombies() {
	defer func() { recover() }() // 铁律③
	now := nowMs()
	tcpMu.Lock()
	var stale []*tcpConn
	for _, c := range tcpConns {
		c.mu.Lock()
		dead := false
		if c.closed {
			dead = true
		} else if c.disguised {
			dead = now >= c.disguiseUntil
		} else if c.frozen {
			dead = now-c.freezeAt > tcpFreezeIdleMs
		} else {
			dead = now-c.lastActivity > tcpZombieIdleMs
		}
		if dead {
			stale = append(stale, c)
		}
		c.mu.Unlock()
	}
	tcpMu.Unlock()
	if len(stale) == 0 {
		tcpZombieLastN.Store(0)
		return
	}
	for _, c := range stale {
		c.ledgerEmit("僵尸清道") // 【20261222 台账】滞留条目清除
		c.killAndRemove()
	}
	tcpZombieCleanN.Add(uint64(len(stale)))
	tcpZombieLastN.Store(uint64(len(stale)))
	diagLog("僵尸清道：本轮清除 %d 条（累计 %d）", len(stale), tcpZombieCleanN.Load())
}

// tcpSweepSlow：【20261221 慢速连接治理】v57.5 清道管「死连接」，这刀管「活着的占坑」。
// 12-04 23:36–23:53 装机实锤：在途满 484→15528 持续攀升、假死RST仅7＝大量连接活着不干活
// （用户定性「慢速DoS」）。两类占坑模式：
//
//	①在途无进展：有未确认数据（in-flight>0）但 60s 内 ACK 一次都没前进——慢速滴漏，
//	  收包方装死不确认，占住 in-flight 缓冲；
//	②零窗滞留：客户端通告窗口为 0 持续 60s——慢读攻击，占住发送侧与上游 socket。
//
// 动作＝RST＋清除，客户端重连即退回正常服务（抗攻红线：失败模式＝退回正常服务）。
// 误伤评估：正常弱网 ACK 延迟远小于 60s；工人存活时在途满 30s 即假死 RST（tcpStallRst），
// 能熬到 60s 的必是工人已退出或数据面停滞的连接。事件日志带目的地与停滞时长（好排查约定）。
func tcpSweepSlow() {
	defer func() { recover() }() // 铁律③
	now := nowMs()
	tcpMu.Lock()
	var slow []*tcpConn
	var reasons []string
	for _, c := range tcpConns {
		c.mu.Lock()
		if !c.closed && !c.frozen && c.state == stEstablished {
			inflight := seqDelta(c.ourNext, c.clientAcked)
			reason := ""
			stall := int64(0)
			if inflight > 0 && now-c.ackProgressAt > tcpSlowStallMs {
				reason = "在途无进展"
				stall = (now - c.ackProgressAt) / 1000
			} else if c.clientWin == 0 && c.zeroWinAt > 0 && now-c.zeroWinAt > tcpSlowStallMs {
				reason = "零窗滞留"
				stall = (now - c.zeroWinAt) / 1000
			}
			if reason != "" {
				slow = append(slow, c)
				reasons = append(reasons, fmt.Sprintf("%s %ds（%s 在途%dB）",
					maskIp(net.IP(c.dstIp).String()), stall, reason, inflight))
			}
		}
		c.mu.Unlock()
	}
	tcpMu.Unlock()
	if len(slow) == 0 {
		tcpSlowLastN.Store(0)
		return
	}
	for _, c := range slow {
		c.ledgerEmit("慢速清道") // 【20261222 台账】占坑连接清除
		c.sendRstAndKill()
	}
	tcpSlowRstN.Add(uint64(len(slow)))
	tcpSlowLastN.Store(uint64(len(slow)))
	// 攻击专项事件：logLine 直写不节流（每 30s 一轮，频率低），不被通用诊断挤掉
	logLine("慢速清道：本轮清除 %d 条（累计 %d）——%s", len(slow), tcpSlowRstN.Load(), strings.Join(reasons, "；"))
}

func printStats() {
	tcpMu.Lock()
	tcpFlows := len(tcpConns)
	tcpMu.Unlock()
	statLine(&diagStatUdpAt, "UDP交接统计：非DNS环回成功%d IP字节%d 交接失败%d Go写TUN失败%d 队列满%d",
		udpHandoffN.Load(), udpHandoffBytes.Load(), udpHandoffFail.Load(), tunWriteFail.Load(), tunWriteDrop.Load())
	statLine(&diagStatTcpAt, "TCP统计：流%d 建连OK%d 失败%d 其中桥拒绝%d RST%d 上行%d 下行%d 写失败%d 冻结%d 恢复%d 在途满%d 假死RST%d 队列满%d 异常复位%d 僵尸清%d 上轮%d 台账%d 台账限速丢弃%d 普通抽样跳过%d 台账桥确认%d 逐出%d 工人满%d 超MTU%d 超缓冲%d 异步队满%d",
		tcpFlows, tcpConnectOK.Load(), tcpConnectFail.Load(), tcpDenied.Load(), tcpRstSent.Load(),
		tcpUpBytes.Load(), tcpDownBytes.Load(), tcpWriteFail.Load(),
		tcpFreezeN.Load(), tcpResumeN.Load(),
		tcpInflightWt.Load(), tcpStallRst.Load(), tunWriteDrop.Load(), tcpUpReset.Load(),
		tcpZombieCleanN.Load(), tcpZombieLastN.Load(),
		tcpLedgerN.Load(), tcpLedgerDropN.Load(), tcpLedgerSkip.Load(), tcpLedgerBridgeOK.Load(), tcpEvictions.Load(), tcpWorkerDrop.Load(),
		tcpPktTooBig.Load(), tcpUpOversize.Load(), asyncDropN.Load())
	// 【20261221 攻击面统计】专查攻击和问题：切路/守门员/慢速治理计数独立成行，
	// 与常规流量统计分开看——攻击发生时这一行就是战况
	statLine(&diagStatAttackAt, "攻击面统计：L1切路%d L4重建%d ARP拦%d 上游RST%d 在途满%d 假死RST%d 慢速清%d 伪装黑洞%d 上轮%d 豁免%d 缓存复核%d 未确认%d 改路%d",
		pwL1N.Load(), pwL4N.Load(), gkBlockN.Load(), tcpUpReset.Load(),
		tcpInflightWt.Load(), tcpStallRst.Load(), tcpSlowRstN.Load(), disguiseTotal.Load(), tcpSlowLastN.Load(),
		pwExemptHitN.Load(), poisonCheckN.Load(), poisonSameN.Load(), poisonPoisonN.Load())
	// 【20261227 DNS 前门】放行/拦格式/限速三计数独立成行，洪峰一眼可见
	statLine(&diagStatDnsAt, "DNS统计：放行%d 拦格式%d 限速%d 环回写失败%d",
		dnsQOK.Load(), dnsQBad.Load(), dnsQLimit.Load(), relayWriteFail.Load())
}

func maybeSweepUdp() {
	now := time.Now().UnixMilli()
	last := udpSweepAt.Load()
	if now-last < 30_000 {
		return
	}
	if !udpSweepAt.CompareAndSwap(last, now) {
		return
	}
	udpMu.Lock()
	var expired []*udpSession
	for k, v := range udpFlows {
		if now-v.lastUsed.Load() > udpFlowTimeoutMs {
			delete(udpFlows, k)
			expired = append(expired, v)
		}
	}
	udpMu.Unlock()
	for _, v := range expired {
		v.close()
	}
}

func closeUdpAll() {
	if !udpStarted.Load() {
		return
	}
	udpMu.Lock()
	all := udpFlows
	udpFlows = map[string]*udpSession{}
	udpMu.Unlock()
	for _, v := range all {
		v.close()
	}
}

func relayFallback(j udpJob) {
	if udpRelay != nil {
		dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relayPort}
		stampSeq(j.full) // 【防重放批】发送前盖序号（本路径休眠保留，启用时同样受 Kotlin 序号校验约束）
		udpRelay.WriteToUDP(j.full, dst)
	}
}

func udpKey(src []byte, sport uint16, dst []byte, dport uint16) string {
	return fmt.Sprintf("%v:%d>%v:%d", net.IP(src), sport, net.IP(dst), dport)
}

func isLinkLocalV6(ip []byte) bool {
	return len(ip) == 16 && ip[0] == 0xFE && ip[1]&0xC0 == 0x80
}

// buildUdpReply：回包构造——源=原目的（服务器），目的=原源（客户端），端口对调
func buildUdpReply(s *udpSession, payload []byte) []byte {
	udpLen := 8 + len(payload)
	hdrLen := 20
	if !s.isV4 {
		hdrLen = 40
	}
	if hdrLen+udpLen > int(udpReplyMTU()) {
		return nil
	}
	pkt := make([]byte, hdrLen+udpLen)
	if s.isV4 {
		pkt[0] = 0x45
		pkt[8] = 64 // TTL
		pkt[9] = 17
		id := ipID.Add(1)
		pkt[4] = byte(id >> 8)
		pkt[5] = byte(id)
		binary.BigEndian.PutUint16(pkt[2:4], uint16(hdrLen+udpLen))
		copy(pkt[12:16], s.dstIp)
		copy(pkt[16:20], s.srcIp)
		cs := onesComplement(pkt[:20])
		pkt[10] = byte(cs >> 8)
		pkt[11] = byte(cs)
	} else {
		pkt[0] = 0x60
		pkt[6] = 17
		pkt[7] = 64 // hop limit
		binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
		copy(pkt[8:24], s.dstIp)
		copy(pkt[24:40], s.srcIp)
	}
	u := hdrLen
	binary.BigEndian.PutUint16(pkt[u:u+2], s.dstPort)   // 源端口=原目的端口
	binary.BigEndian.PutUint16(pkt[u+2:u+4], s.srcPort) // 目的端口=原源端口
	binary.BigEndian.PutUint16(pkt[u+4:u+6], uint16(udpLen))
	copy(pkt[u+8:], payload)
	// 校验和：伪头 + UDP 头 + 载荷（IPv6 强制非零，v4 顺带一致）
	var pseudo []byte
	if s.isV4 {
		pseudo = make([]byte, 0, 12+udpLen)
		pseudo = append(pseudo, s.dstIp...)
		pseudo = append(pseudo, s.srcIp...)
		pseudo = append(pseudo, 0, 17, byte(udpLen>>8), byte(udpLen))
	} else {
		pseudo = make([]byte, 0, 40+udpLen)
		pseudo = append(pseudo, s.dstIp...)
		pseudo = append(pseudo, s.srcIp...)
		pseudo = append(pseudo, byte(udpLen>>24), byte(udpLen>>16), byte(udpLen>>8), byte(udpLen), 0, 0, 0, 17)
	}
	pseudo = append(pseudo, pkt[u:u+8]...)
	pseudo = append(pseudo, payload...)
	cs := onesComplement(pseudo)
	if cs == 0 {
		cs = 0xFFFF
	}
	pkt[u+6] = byte(cs >> 8)
	pkt[u+7] = byte(cs)
	return pkt
}

func onesComplement(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

// 【v6 视频批】writeFragmentedReplyV4：超 MTU 的 v4 回包不再静默丢弃，改走 IP 分片。
// 做法：把完整 UDP 数据报（UDP 头+载荷）按每片 ≤1400 切成 IP 分片（MF 标志+8 字节对齐偏移），
// 客户端内核重组后应用层无感——QUIC/视频长连接不再被黑洞卡死。
// UDP 校验和按完整数据报算一次，只放首片（RFC 768：分片重组前不校验）。
func writeFragmentedReplyV4(s *udpSession, payload []byte) {
	defer func() { recover() }() // 铁律③
	const ipHdr = 20
	perFrag := (int(udpReplyMTU()) - ipHdr) / 8 * 8 // 8 字节对齐（非末片偏移须对齐）
	total := 8 + len(payload)                       // 可分片部分＝UDP 头+载荷
	if total <= perFrag {
		return // 不该发生（能装下单包就不会走到这），兜底防死循环
	}
	// UDP 头：源端口=原目的端口，目的端口=原源端口（与 buildUdpReply 一致）
	udpH := make([]byte, 8)
	binary.BigEndian.PutUint16(udpH[0:2], s.dstPort)
	binary.BigEndian.PutUint16(udpH[2:4], s.srcPort)
	binary.BigEndian.PutUint16(udpH[4:6], uint16(total))
	pseudo := make([]byte, 0, 12+total)
	pseudo = append(pseudo, s.dstIp...)
	pseudo = append(pseudo, s.srcIp...)
	pseudo = append(pseudo, 0, 17, byte(total>>8), byte(total))
	pseudo = append(pseudo, udpH...)
	pseudo = append(pseudo, payload...)
	cs := onesComplement(pseudo)
	if cs == 0 {
		cs = 0xFFFF
	}
	udpH[6] = byte(cs >> 8)
	udpH[7] = byte(cs)
	dgram := append(udpH, payload...)
	id := ipID.Add(1)
	for off := 0; off < len(dgram); {
		end := off + perFrag
		last := false
		if end >= len(dgram) {
			end = len(dgram)
			last = true
		}
		frag := make([]byte, ipHdr+end-off)
		frag[0] = 0x45
		binary.BigEndian.PutUint16(frag[2:4], uint16(ipHdr+end-off))
		frag[4] = byte(id >> 8)
		frag[5] = byte(id)
		flags := uint16(off >> 3) // 片偏移（8 字节单位）
		if !last {
			flags |= 0x2000 // MF＝还有后续片
		}
		binary.BigEndian.PutUint16(frag[6:8], flags)
		frag[8] = 64               // TTL
		frag[9] = 17               // proto=UDP
		copy(frag[12:16], s.dstIp) // 源=服务器（NAT 后视角）
		copy(frag[16:20], s.srcIp) // 目的=客户端
		copy(frag[ipHdr:], dgram[off:end])
		csh := onesComplement(frag[:ipHdr])
		frag[10] = byte(csh >> 8)
		frag[11] = byte(csh)
		if getTun() != nil {
			packetsDirect.Add(1)
			tunWriteAsync(frag)
		}
		off = end
	}
}

// ---------- TCP 转发（迁 Go 第二片，2026-12-04 批） ----------
//
// Kotlin TcpForwarder v11 的等价移植：TUN 侧微型 TCP 状态机（对客户端是服务端），
// 上游经 protect 桥 C 命令代建（Kotlin 建 Socket → protect → connect → 交 fd）。
// 沿用装机实测修过的全部缺陷：N2 序号回绕掩码比较、N3 窗口语义、N5 TUN 写移出锁外、
// N14 仅 ACK 前进时唤醒（Go 版以 100ms 轮询替代 Cond 定时等待，仅窗口满背压时生效）、
// N15 仅末块置 PSH、H28 重活不进 TUN 读线程（onPacket 只做查表与提交，状态机全在连接 goroutine）。
// 【v11 冻结热迁移】同款语义：freeze 挂起（goroutine 退出、上游 socket 与连接表条目保留），
// 客户端重传/新数据命中原连接即热恢复续传；挂起上限 64 条、60 秒未恢复清理。
// 失败模式＝退回正常服务（抗攻红线）：桥不可用时 SYN 回落环回交接 Kotlin 管线，
// 已建连接继续由 Go 撑着，绝不主动拦用户流量。
// 【好排查约定】异常日志全部带目的地与节流；30s 统计行覆盖建连/收发/冻结/恢复全链路。

const (
	// 【v12·S1】tcpMTU/tcpMSS 随 tunMTU 动态对齐（Kotlin 探测传入，回退 1400）；
	// MSS = MTU - IP头(20) - TCP头(20)。
	// 【v3.6.8 P0-7】tcpMSS6 不再固定 1340：随 tunMTU 收缩（min(1340, tunMTU-60)，下限 1220），
	// 否则 tunMTU=1280 时 v6 包 40+20+1340=1400 超限被丢，v6 连接卡死
	tcpMTUFallback    = 1400
	tcpMSSFallback    = 1360
	tcpMaxConns       = 256
	tcpConnectTimeout = 4000
	tcpIdleTimeoutMs  = int64(180_000)
	tcpZombieIdleMs   = int64(600_000) // 【20261220】僵尸判定：非冻结连接 10 分钟无活动（工人存活时 3 分钟即 RST，能到 10 分钟必是工人已死的滞留条目）
	tcpSlowStallMs    = int64(30_000)  // 【v9 B3】慢速判定 60s→30s：12-15 抖音实锤——203.0.113.11（已脱敏） 在途 24B 无进展熬满 60s 才清，视频流等不起；工人存活时在途满 30s 即假死 RST，能熬到 30s 必是数据面停滞
	tcpFreezeMax      = 64
	tcpFreezeIdleMs   = int64(60_000)
	tcpWinCap         = 65535
	tcpUpQueueCap     = 256
	tcpMaxInFlight    = 256 * 1024 // 【20261233 通畅批】128KB→256KB（DeepSeek 审阅方案A）：128KB 是每连接吞吐硬上限（50ms RTT 封顶约 2.5MB/s），实测在途满 9629 次实锤；256 连接×256KB=64MB 可接受，512KB=128MB 不采纳
	tcpReadBuf        = 64 * 1024  // 【20261232 提速批】32KB→64KB：下载场景单次排空更多，循环与锁竞争减半
	upCoalesceCap     = 32 * 1024  // 【20261232 提速批】上行合并写缓冲：积压包攒到 32KB 一次 write
)

// tcpMTU/tcpMSS：当前生效值（v12 起随 tunMTU 动态）
func tcpMTU() int32 {
	if v := tunMTU.Load(); v > 0 {
		return v
	}
	return tcpMTUFallback
}

// tcpMSS6Now：【v3.6.8 P0-7】v6 MSS 随生效 MTU：min(1340, tunMTU-60)，下限 1220
func tcpMSS6Now() int32 {
	m := tunMTU.Load() - 60
	if m > 1340 {
		m = 1340
	}
	if m < 1220 {
		m = 1220
	}
	return m
}

func tcpMSS() int32 {
	if v := tunMTU.Load(); v >= 1280 {
		return int32(v) - 40
	}
	return tcpMSSFallback
}

const (
	tcpFin = 1
	tcpSyn = 2
	tcpRst = 4
	tcpPsh = 8
	tcpAck = 16

	stConnecting  = 0
	stSynRcvd     = 1
	stEstablished = 2
)

type tcpConn struct {
	path          *bridgeClient
	wake          chan struct{}
	waitingRead   bool
	disguiseUntil int64
	key           tcpConnKey
	srcIp         []byte
	sport         uint16
	dstIp         []byte
	dport         uint16
	isV4          bool

	mu           sync.Mutex
	ourIsn       uint32
	ourNext      uint32
	clientNext   uint32
	clientAcked  uint32
	clientWin    uint32
	clientScale  uint8 // 【20261214】客户端 SYN 通告的窗口缩放因子（未协商=0）
	synScale     bool  // 【20261214】客户端 SYN 携带 wscale 选项（协商开关）
	state        int
	clientFin    bool
	upClosed     bool
	finSent      bool
	closed       bool
	disguised    bool  // 【20261230 伪装模式】黑洞挂起中：不应答不 RST，定时器到点无声移除（c.mu 保护）
	lastActivity int64 // unix ms
	frozen       bool
	freezeAt     int64
	workerExited bool

	// 【20261221 慢速治理】ACK 进展时钟与零窗计时：慢速清道的判定依据
	ackProgressAt int64 // clientAcked 最后一次前进的时刻（unix ms；0=尚未建立后未更新）
	zeroWinAt     int64 // 客户端通告窗口变为 0 的时刻（0=窗口开启中）

	// 【20261222 流量台账】每流上下行字节、创建时刻、SNI 与台账去重
	upBytes    atomic.Uint64 // 客户端→上游载荷字节（worker 写）
	downBytes  atomic.Uint64 // 上游→客户端载荷字节（worker 写）
	createdAt  int64         // 创建时刻（unix ms；创建后只读）
	sni        string        // TLS ClientHello SNI（443 流；c.mu 保护）
	sniDone    bool          // SNI 已捕获或确认无（c.mu 保护）
	ledgerDone bool          // 台账已打（c.mu 保护，防重复）

	// 【v9 埋点】GLM Q1：connMs=建连耗时（C 请求到 connect OK）；
	// firstUpMs=上游首字节到达时刻（相对 createdAt）；firstDownMs=客户端首字节到达时刻。
	// 判读：connMs 高+firstUpMs 低＝建连慢数据面正常（B1 有效）；connMs 低+firstUpMs 高/无＝数据面停滞
	connMs         int64 // 建连耗时 ms（c.mu 保护；0=未记录）
	firstUpMs      int64 // 上游首字节到达（c.mu 保护；0=未到达）
	firstDownMs    int64 // 客户端首字节到达（c.mu 保护；0=未到达）
	inflightLogged bool  // 【v9 埋点·GLM Q2】在途满节流日志已打（c.mu 保护，每连接一次）

	upQueue     chan []byte
	queuedBytes atomic.Int32
	socket      net.Conn // 上游（桥代建；nil=尚未建）
}

var (
	tcpMu    sync.Mutex
	tcpConns = map[tcpConnKey]*tcpConn{}
)

// 【好排查】TCP 全链路计数（30s 统计行 + 异常节流日志）
var (
	tcpConnectOK      atomic.Uint64
	tcpConnectFail    atomic.Uint64
	tcpRstSent        atomic.Uint64
	tcpUpBytes        atomic.Uint64
	tcpDownBytes      atomic.Uint64
	tcpWriteFail      atomic.Uint64
	tcpFreezeN        atomic.Uint64
	tcpResumeN        atomic.Uint64
	tcpInflightWt     atomic.Uint64 // 【20261215】在途满进入等待次数（>0ms 才计）：区分「窗口背压」与「真丢包」
	tcpStallRst       atomic.Uint64 // 【20261215】在途满 30s 等死 RST 次数：连接假死的直接证据
	tcpUpReset        atomic.Uint64 // 【20261216】上游 ECONNRESET：伪造RST/中途掐断的可见症状（线级报警眼②）
	tcpZombieCleanN   atomic.Uint64 // 【20261220】僵尸清道累计清除条数（污染度：攻击波次留垃圾的总量）
	tcpZombieLastN    atomic.Uint64 // 【20261220】最近一轮清道清除条数（0=池子干净）
	tcpSlowRstN       atomic.Uint64 // 【20261221】慢速清道累计清除条数（在途无进展/零窗滞留的占坑连接）
	tcpSlowLastN      atomic.Uint64 // 【20261221】最近一轮慢速清除条数（0=无占坑）
	pwL1N             atomic.Uint64 // 【20261221】L1 重建流执行次数（攻击面统计）
	pwL4N             atomic.Uint64 // 【20261221】L4 整隧道重建执行次数（攻击面统计）
	gkBlockN          atomic.Uint64 // 【20261221】守门员拦截次数（疑似 ARP 冒充，动作只报警）
	tcpLedgerN        atomic.Uint64 // 通过原有限速的台账数，含下方抽样跳过的普通流
	tcpLedgerSeq      atomic.Uint64
	tcpLedgerSkip     atomic.Uint64
	tcpLedgerBridgeOK atomic.Uint64 // 桥确认 L 请求，不能据此推断日志已落盘
	tcpLedgerDropN    atomic.Uint64 // 【20261222】台账限速溢出条数（洪峰时抽样，总量看这里）
	tcpEvictions      atomic.Uint64
	tcpWorkerDrop     atomic.Uint64
	tcpPktTooBig      atomic.Uint64 // 【20261233】下行组包超 MTU 丢弃计数（原静默分支补可见性）
	tcpUpOversize     atomic.Uint64 // 【20261233】上行超合并缓冲 item 直写计数（防御路径，正常应为 0）
)

// 【20261222 流量台账】每流关闭打一行声明；限速防桥过载（每条日志=一次桥往返）。
// 【20261224 动态宽松】正常流间隔按最近 1 秒台账尝试速率自动选档：
// ≤120/秒→50ms（空闲看全）；≤360/秒→100ms；>360/秒→300ms（洪峰保桥）。
// 【20261226 放宽】装机日志溢出 0.9x＝中档覆盖不住常见速率，阈值 100/300→120/360。
// 可疑流（对端复位/零流量握手即断）独立通道固定 50ms，不参与降档、不与正常互抢。
// 用户 12-05 建议「动态宽松」：平时看得清，洪峰让位稳定性。溢出量仍进统计行
var ledgerLastAt atomic.Int64     // 正常流通道上次打行时刻
var ledgerSuspLastAt atomic.Int64 // 可疑流通道上次打行时刻
var ledgerWinStart atomic.Int64   // 速率观测窗口起点
var ledgerWinTry atomic.Uint64    // 窗口内尝试次数
var ledgerIv atomic.Int64         // 当前正常流间隔档位（默认 50ms）

// ledgerDynIv：【20261224 动态宽松】按最近 1 秒台账尝试速率自动选档，
// 无锁 CAS 窗口翻转，CAS 失败直接用当前档位（晚一拍无妨）
func ledgerDynIv(now int64) int64 {
	ledgerWinTry.Add(1)
	start := ledgerWinStart.Load()
	if start != 0 && now-start < 1000 {
		return ledgerIv.Load()
	}
	if ledgerWinStart.CompareAndSwap(start, now) {
		rate := ledgerWinTry.Load()
		ledgerWinTry.Store(0)
		iv := int64(50)
		if rate > 360 {
			iv = 300
		} else if rate > 120 {
			iv = 100
		}
		ledgerIv.Store(iv)
	}
	return ledgerIv.Load()
}

func (c *tcpConn) ledgerEmit(reason string) {
	now := nowMs()
	c.mu.Lock()
	if c.ledgerDone {
		c.mu.Unlock()
		return
	}
	// 限速前即认领本流唯一一次台账，具体原因与兜底关闭不会重复计丢弃。
	c.ledgerDone = true
	sni := c.sni
	up := c.upBytes.Load()
	down := c.downBytes.Load()
	created := c.createdAt
	connMs := c.connMs
	firstUpMs := c.firstUpMs
	firstDownMs := c.firstDownMs
	c.mu.Unlock()
	// 可疑判定：对端复位，或零流量存活<10s（握手即断）——与 Kotlin 富化明文口径一致
	suspicious := reason == "对端复位" || (up == 0 && down == 0 && now-created < 10000)
	if suspicious {
		last := ledgerSuspLastAt.Load()
		if now-last < 50 || !ledgerSuspLastAt.CompareAndSwap(last, now) {
			tcpLedgerDropN.Add(1)
			return
		}
	} else {
		iv := ledgerDynIv(now)
		last := ledgerLastAt.Load()
		if now-last < iv || !ledgerLastAt.CompareAndSwap(last, now) {
			tcpLedgerDropN.Add(1)
			return
		}
	}
	tcpLedgerN.Add(1)
	// 将 Kotlin 原 1/30 采样前移到哈希、格式化、入队及 TCP 桥连接之前。
	// 已采样的普通行使用独立前缀，兼容旧版 Kotlin 对 "[台账]" 的过滤。
	prefix := "[台账]"
	if !strings.Contains(reason, "连不上") && !strings.Contains(reason, "复位") {
		if tcpLedgerSeq.Add(1)%30 != 0 {
			tcpLedgerSkip.Add(1)
			return
		}
		prefix = "[台账抽样]"
	}
	logLine("%s TCP 目的=%s 上行=%dB 下行=%dB 存活=%dms connMs=%d firstUpMs=%d firstDownMs=%d 关闭=%s SNI=%s",
		prefix, maskIp(net.IP(c.dstIp).String()), up, down, now-created, connMs, firstUpMs, firstDownMs, reason, maskSni(sni))
}

// maskSni：【20261225 SNI 脱敏】SHA-256 前 4 字节 hex＋保留末段域名后缀，格式 [d:xxxxxxxx.tld]，
// 与 Kotlin SafeLogger.maskDomain 同口径同格式（同域名两侧掩码一致，对得上账）。空 SNI 原样返回
func maskSni(s string) string {
	if s == "" {
		return ""
	}
	h := sha256.Sum256([]byte(s))
	tld := ""
	if i := strings.LastIndex(s, "."); i >= 0 && i < len(s)-1 {
		tld = s[i+1:]
	}
	if tld == "" {
		return fmt.Sprintf("[d:%s]", hex.EncodeToString(h[:4]))
	}
	return fmt.Sprintf("[d:%s.%s]", hex.EncodeToString(h[:4]), tld)
}

// maskIp：【v3.6.8 P0-5】IP 掩码——SHA-256 前 4 字节 hex，格式 [i:xxxxxxxx]；与 SNI 掩码同思路
func maskIp(ip string) string {
	if ip == "" {
		return ""
	}
	h := sha256.Sum256([]byte(ip))
	return fmt.Sprintf("[i:%s]", hex.EncodeToString(h[:4]))
}

// P 仅核对 Kotlin 已有缓存；未确认（含无缓存）不代表已经排除问题。
// 不为复核创建网络请求，也不根据一次 CDN 答案不同改写目的地址。
var (
	poisonMu       sync.Mutex
	poisonLastChk  = map[string]int64{}
	poisonChecking int
	poisonCheckN   atomic.Uint64
	poisonSameN    atomic.Uint64
	poisonPoisonN  atomic.Uint64
)

const (
	poisonCheckGap int64 = 10 * 60 * 1000
	poisonCheckCap       = 4
)

func poisonCheckAsync(b *bridgeClient, fakeIp, sni string) {
	if sni == "" || b != activePath.Load() {
		return
	}
	key := fakeIp + "|" + sni
	now := nowMs()
	poisonMu.Lock()
	if now-poisonLastChk[key] < poisonCheckGap || poisonChecking >= poisonCheckCap {
		poisonMu.Unlock()
		return
	}
	if len(poisonLastChk) >= 512 {
		for k, ts := range poisonLastChk {
			if now-ts >= poisonCheckGap {
				delete(poisonLastChk, k)
			}
		}
		if len(poisonLastChk) >= 512 {
			poisonMu.Unlock()
			return
		}
	}
	poisonLastChk[key] = now
	poisonCheckN.Add(1) // 【v3.6.8】触发计数（限频后实际发起）
	poisonChecking++
	poisonMu.Unlock()
	go func() {
		defer func() {
			recover() // 铁律③
			poisonMu.Lock()
			poisonChecking--
			poisonMu.Unlock()
		}()
		resp, err := b.request(fmt.Sprintf("P %s %s", fakeIp, sni))
		if err == nil && b == activePath.Load() && resp == "SAME" {
			poisonSameN.Add(1)
		}
	}()
}

// poisonClearAll：【第二十二批】换网清表——旧网络的投毒判定对新网络可能是冤案，不留过夜账
func poisonClearAll() {
	poisonMu.Lock()
	poisonLastChk = map[string]int64{}
	poisonMu.Unlock()
}

// sniffQueuedSni：【第二十二批】失败路径补抓 SNI——旧版 worker 卡在 openTcp 期间，
// 客户端 ClientHello 只进队列未过嗅探（maybeSniffSni 在 drain 循环里，够不着），
// 失败即 RST，台账 SNI 恒空。此处非阻塞排空队列逐包嗅探，数据本身随 RST 丢弃
func (c *tcpConn) sniffQueuedSni() {
	for {
		select {
		case item := <-c.upQueue:
			c.queuedBytes.Add(-int32(len(item)))
			c.maybeSniffSni(item)
		default:
			return
		}
	}
}

// maybeSniffSni：【20261222 流量台账】443 流首包抓 SNI（worker 串行调用，c.mu 只护写）。
// ClientHello 跨段解析不了就放弃（best effort），QUIC（UDP）不适用本路径
func (c *tcpConn) maybeSniffSni(payload []byte) {
	if len(payload) == 0 || c.dport != 443 {
		return
	}
	c.mu.Lock()
	done := c.sniDone
	c.mu.Unlock()
	if done {
		return
	}
	sni := ""
	if payload[0] == 0x16 { // TLS handshake record 才值得解析
		sni = tlsSniFromClientHello(payload)
	}
	c.mu.Lock()
	if !c.sniDone {
		c.sni = sni
		c.sniDone = true
	}
	c.mu.Unlock()
}

// tlsSniFromClientHello：从 TLS ClientHello 提取 SNI（只解析首个 record 的首个 handshake；
// 解析失败返回空串，调用方标记已尝试不重试）
func tlsSniFromClientHello(b []byte) string {
	if len(b) < 9 || b[0] != 0x16 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	end := 5 + recLen
	if end > len(b) {
		end = len(b)
	}
	if end < 9 || b[5] != 0x01 { // 非 ClientHello
		return ""
	}
	p := b[9:end] // 跳过 handshake 头 4 字节
	if len(p) < 34 {
		return ""
	}
	p = p[34:] // client_version(2) + random(32)
	if len(p) < 1 {
		return ""
	}
	l := int(p[0])
	p = p[1:] // session_id
	if len(p) < l {
		return ""
	}
	p = p[l:]
	if len(p) < 2 {
		return ""
	}
	l = int(binary.BigEndian.Uint16(p))
	p = p[2:] // cipher_suites
	if len(p) < l {
		return ""
	}
	p = p[l:]
	if len(p) < 1 {
		return ""
	}
	l = int(p[0])
	p = p[1:] // compression_methods
	if len(p) < l {
		return ""
	}
	p = p[l:]
	if len(p) < 2 {
		return ""
	}
	p = p[2:] // extensions 长度
	for len(p) >= 4 {
		extType := binary.BigEndian.Uint16(p)
		extLen := int(binary.BigEndian.Uint16(p[2:4]))
		p = p[4:]
		if len(p) < extLen {
			return ""
		}
		if extType == 0x0000 { // server_name
			sp := p[:extLen]
			if len(sp) >= 5 && sp[2] == 0 {
				nl := int(binary.BigEndian.Uint16(sp[3:5]))
				if nl > 0 && nl <= 253 && 5+nl <= len(sp) {
					for _, x := range sp[5 : 5+nl] {
						if !(x >= 'a' && x <= 'z' || x >= 'A' && x <= 'Z' ||
							x >= '0' && x <= '9' || x == '.' || x == '-') {
							return ""
						}
					}
					return string(sp[5 : 5+nl])
				}
			}
			return ""
		}
		p = p[extLen:]
	}
	return ""
}

func nowMs() int64 { return time.Now().UnixNano() / int64(time.Millisecond) }

// 【20261227 DeepSeek 优化】结构体键替代字符串拼接，免分配免哈希字符串
type tcpConnKey struct {
	src   [16]byte
	dst   [16]byte
	sport uint16
	dport uint16
}

func makeTcpKey(src []byte, sport uint16, dst []byte, dport uint16) tcpConnKey {
	var k tcpConnKey
	copy(k.src[:], src)
	copy(k.dst[:], dst)
	k.sport = sport
	k.dport = dport
	return k
}

// tcpSeg：只在读循环内借用 TUN 缓冲，接受排队的上行数据才复制
type tcpSeg struct {
	sport   uint16
	dport   uint16
	seq     uint32
	ack     uint32
	flags   uint8
	win     uint16
	payload []byte
}

// 不持有接收缓冲，必须在下次 TUN 读取前同步处理。
func parseTcpSeg(pkt []byte, off int, isV4 bool) (tcpSeg, bool) {
	if len(pkt) < off+20 {
		return tcpSeg{}, false
	}
	var segLen int
	if isV4 {
		segLen = int(binary.BigEndian.Uint16(pkt[2:4])) - off
	} else {
		segLen = int(binary.BigEndian.Uint16(pkt[4:6])) - (off - 40)
	}
	if segLen < 20 || off+segLen > len(pkt) {
		return tcpSeg{}, false
	}
	dataOff := int(pkt[off+12]>>4) * 4
	if dataOff < 20 || dataOff > segLen {
		return tcpSeg{}, false
	}
	s := tcpSeg{
		sport: binary.BigEndian.Uint16(pkt[off : off+2]),
		dport: binary.BigEndian.Uint16(pkt[off+2 : off+4]),
		seq:   binary.BigEndian.Uint32(pkt[off+4 : off+8]),
		ack:   binary.BigEndian.Uint32(pkt[off+8 : off+12]),
		flags: pkt[off+13] & 0x3F,
		win:   binary.BigEndian.Uint16(pkt[off+14 : off+16]),
	}
	if payloadLen := segLen - dataOff; payloadLen > 0 {
		s.payload = pkt[off+dataOff : off+segLen : off+segLen]
	}
	return s, true
}

// tcpSynWscale：【20261214】解析 SYN 选项中的窗口缩放因子（kind=3, len=3）；未携带返回 (0,false)
func tcpSynWscale(pkt []byte, off int) (int, bool) {
	if len(pkt) < off+20 {
		return 0, false
	}
	dataOff := int(pkt[off+12]>>4) * 4
	if dataOff < 20 || off+dataOff > len(pkt) {
		return 0, false
	}
	for i := off + 20; i < off+dataOff; {
		kind := pkt[i]
		if kind == 0 { // EOL：选项结束
			return 0, false
		}
		if kind == 1 { // NOP
			i++
			continue
		}
		if i+1 >= off+dataOff {
			return 0, false
		}
		ln := int(pkt[i+1])
		if ln < 2 || i+ln > off+dataOff {
			return 0, false
		}
		if kind == 3 && ln == 3 {
			v := int(pkt[i+2])
			if v > 14 {
				v = 14
			}
			return v, true
		}
		i += ln
	}
	return 0, false
}

// 序号运算：统一掩码到 32 位，比较一律走回绕安全函数（N2）
func seqDelta(a, b uint32) uint32 { return a - b }
func seqBefore(a, b uint32) bool  { d := b - a; return d >= 1 && d < 0x80000000 }
func seqAfter(a, b uint32) bool   { return seqBefore(b, a) }

func tcpOnSyn(pkt []byte, off int, full []byte, srcIp, dstIp []byte, isV4 bool) {
	seg, ok := parseTcpSeg(pkt, off, isV4)
	if !ok {
		return
	}
	key := makeTcpKey(srcIp, seg.sport, dstIp, seg.dport)
	scShift, scSyn := tcpSynWscale(pkt, off) // 【20261214】协商窗口缩放
	tcpMu.Lock()
	if old, ok := tcpConns[key]; ok {
		tcpMu.Unlock()
		if old.isEstablished() {
			old.killAndRemove()
		} else {
			old.onSynRetrans()
		}
		return
	}
	if len(tcpConns) >= tcpMaxConns {
		tcpEvictOldestLocked()
	}
	c := &tcpConn{
		path:         activePath.Load(),
		wake:         make(chan struct{}, 1),
		key:          key,
		srcIp:        append([]byte(nil), srcIp...),
		sport:        seg.sport,
		dstIp:        append([]byte(nil), dstIp...),
		dport:        seg.dport,
		isV4:         isV4,
		clientScale:  uint8(scShift),
		synScale:     scSyn,
		ourIsn:       rand.Uint32(),
		ourNext:      0, // 下方按 ourIsn 初始化
		clientNext:   seg.seq + 1,
		clientAcked:  0,
		clientWin:    tcpWinCap,
		state:        stConnecting,
		lastActivity: nowMs(),
		createdAt:    nowMs(), // 【20261222 流量台账】存活时长起点
		upQueue:      make(chan []byte, tcpUpQueueCap),
	}
	c.ourNext = c.ourIsn
	c.clientAcked = c.ourIsn
	c.ackProgressAt = nowMs() // 【20261221】慢速治理时钟起点：建立即计时，ACK 前进时刷新
	tcpConns[key] = c
	tcpMu.Unlock()
	if c.path == nil {
		tcpRemove(c)
		return
	}
	select {
	case c.path.workers <- struct{}{}:
	default:
		tcpWorkerDrop.Add(1)
		tcpRemove(c)
		return
	}
	// 20261309 要求桥就绪。无需在 goroutine 中异步复制已被下次 read 复用的 full 缓冲。
	go func() {
		defer func() { <-c.path.workers; recover() }()
		c.run(nil)
	}()
}

func tcpRemove(c *tcpConn) {
	tcpMu.Lock()
	if cur, ok := tcpConns[c.key]; ok && cur == c {
		delete(tcpConns, c.key)
	}
	tcpMu.Unlock()
}

// isDisguised：【20261230 伪装模式】黑洞挂起中且未关闭（dispatch 侧静默吞包的判据）
func (c *tcpConn) isDisguised() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.disguised && !c.closed
}

// disguiseTarget：【20261230 伪装模式】攻击特征目标判定，口径对齐 Kotlin ProtectBridge——
// 伪造端口 x3861（13861–63861 步进 10000）与保留地址（0.0.0.*、255.255.255.255）。
// 这些目标 12-04 起反复出现，真实 IP 配假端口、零上下行、纯钓鱼探测。
func disguiseTarget(ip []byte, port int) bool {
	if port >= 13861 && port <= 63861 && port%10000 == 3861 {
		return true
	}
	if len(ip) == 4 {
		if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 { // 0.0.0.*
			return true
		}
		if ip[0] == 255 && ip[1] == 255 && ip[2] == 255 && ip[3] == 255 {
			return true
		}
	}
	return false
}

func tcpEvictOldestLocked() {
	var oldest *tcpConn
	var oldestKey tcpConnKey
	var oldestTime int64 = 1 << 62
	for k, v := range tcpConns {
		t := v.lastActivityAt()
		if oldest == nil || t < oldestTime {
			oldest, oldestKey, oldestTime = v, k, t
		}
	}
	if oldest != nil {
		tcpEvictions.Add(1)
		delete(tcpConns, oldestKey)
		oldest.ledgerEmit("表满逐出") // 【20261222 台账】连接表满，逐出最旧
		go oldest.killAndRemove() // 不在持锁状态做关闭动作
	}
}

func closeTcpAll() {
	tcpMu.Lock()
	all := make([]*tcpConn, 0, len(tcpConns))
	for _, c := range tcpConns {
		all = append(all, c)
	}
	tcpConns = map[tcpConnKey]*tcpConn{}
	tcpMu.Unlock()
	for _, c := range all {
		c.mu.Lock()
		c.killLocked()
		c.mu.Unlock()
		c.closeUpstream()
	}
}

// tcpFreezeAll：【v11】同网重建挂起：worker 退出但上游 socket 与连接表条目全保留，等热恢复。
// 只在「亮屏假死」这类同网重建时由隧道服务调用；换网重建走 engineStop（上游必死）。
func tcpFreezeAll() {
	tcpSweepFrozen()
	kept := 0
	var excess []*tcpConn
	tcpMu.Lock()
	for _, c := range tcpConns {
		c.mu.Lock()
		fz := false
		if !c.closed {
			c.frozen = true
			c.interruptReadLocked()
			c.wakeLocked()
			c.freezeAt = nowMs()
			fz = true
		}
		c.mu.Unlock()
		if fz {
			if kept < tcpFreezeMax {
				kept++
			} else {
				excess = append(excess, c) // 超限直接清，防 socket 与内存滞留
			}
		}
	}
	tcpMu.Unlock()
	for _, c := range excess {
		c.killAndRemove()
	}
	tcpFreezeN.Add(uint64(kept))
	logLine("TCP 连接冻结挂起：%d 条（新隧道就绪后热恢复，60 秒未恢复自动清理）", kept)
}

func tcpSweepFrozen() {
	now := nowMs()
	tcpMu.Lock()
	var stale []*tcpConn
	for _, c := range tcpConns {
		c.mu.Lock()
		if c.frozen && now-c.freezeAt > tcpFreezeIdleMs {
			stale = append(stale, c)
		}
		c.mu.Unlock()
	}
	tcpMu.Unlock()
	for _, c := range stale {
		c.ledgerEmit("冻结超时") // 【20261222 台账】冻结挂起未恢复，清理
		c.killAndRemove()
	}
}

func (c *tcpConn) isEstablished() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state == stEstablished && !c.closed
}

func (c *tcpConn) lastActivityAt() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastActivity
}

func (c *tcpConn) isFrozenFast() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.frozen
}

// 我方真实接收能力：64KB 上限内扣除尚未写往上游的字节数（须持锁）
func (c *tcpConn) advWinLocked() uint16 {
	w := tcpWinCap - int(c.queuedBytes.Load())
	if w < 0 {
		w = 0
	}
	if w > tcpWinCap {
		w = tcpWinCap
	}
	return uint16(w)
}

// onSynRetrans：既有连接收到 SYN 重传 → 补发 SYN-ACK（仅 SYN_RCVD 态）
func (c *tcpConn) onSynRetrans() {
	c.mu.Lock()
	var pkt []byte
	if c.state == stSynRcvd && !c.closed {
		pkt = c.buildPacketLocked(c.ourIsn, c.clientNext, tcpSyn|tcpAck, tcpWinCap, nil)
	}
	c.mu.Unlock()
	if pkt != nil {
		c.path.submit(pkt, false)
	}
}

// 使用事件唤醒窗口等待。先改锁内状态再通知，未消费的通知可合并。
func (c *tcpConn) wakeLocked() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}
func (c *tcpConn) interruptReadLocked() {
	if c.waitingRead && c.socket != nil {
		if c.socket.SetReadDeadline(time.Now()) == nil {
			// 同批后续包无需重复修改截止时间。下一次 Read 前会重新置位。
			c.waitingRead = false
		}
	}
}

// roomLocked 在持有 c.mu 时使用。零窗和恰好填满窗口都没有可用字节。
func (c *tcpConn) roomLocked() uint32 {
	limit := c.clientWin
	if limit > tcpMaxInFlight {
		limit = tcpMaxInFlight
	}
	inflight := seqDelta(c.ourNext, c.clientAcked)
	if inflight >= limit {
		return 0
	}
	return limit - inflight
}

// 返回时不持锁。ACK 推进、窗口变化、冻结或关闭会唤醒；只有停滞才使用一次性超时。
func (c *tcpConn) waitSendRoom() bool {
	var until time.Time // 无背压时无需为每个 MSS 读时钟
	var prevAck uint32
	waited := false
	for {
		c.mu.Lock()
		quit := c.closed || c.frozen
		room, ack := c.roomLocked(), c.clientAcked
		c.mu.Unlock()
		if quit {
			return false
		}
		if room > 0 {
			return true
		}
		if !waited {
			tcpInflightWt.Add(1)
		}
		if !waited || ack != prevAck {
			until = time.Now().Add(time.Duration(tcpSlowStallMs) * time.Millisecond)
		}
		waited, prevAck = true, ack
		left := time.Until(until)
		if left <= 0 {
			n := tcpStallRst.Add(1)
			diagLog("TCP假死RST#%d 本地窗口满且 ACK 停滞 30s", n)
			c.ledgerEmit("假死RST")
			c.sendRstAndKill()
			return false
		}
		timer := time.NewTimer(left)
		select {
		case <-c.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// 仅 TUN 读循环调用。入队、推进接收序号及 FIN 状态同锁提交。
func (c *tcpConn) onPacket(s *tcpSeg) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.lastActivity = nowMs()
	if s.flags&tcpRst != 0 {
		c.killLocked()
		c.mu.Unlock()
		c.ledgerEmit("客户端RST")
		c.closeUpstream()
		tcpRemove(c)
		return
	}
	if c.state == stConnecting ||
		(s.flags&tcpAck != 0 && seqAfter(s.ack, c.ourNext)) {
		c.mu.Unlock()
		return
	}
	if c.state == stSynRcvd {
		if s.flags&tcpAck == 0 || s.ack != c.ourNext {
			c.mu.Unlock()
			return
		}
		c.state = stEstablished
	}
	if s.flags&tcpAck != 0 && !seqBefore(s.ack, c.clientAcked) {
		oldWin, oldAck := c.clientWin, c.clientAcked
		c.clientWin = uint32(s.win) << c.clientScale
		if seqAfter(s.ack, c.clientAcked) {
			c.clientAcked = s.ack
			c.ackProgressAt = nowMs()
		}
		if c.clientWin == 0 {
			if c.zeroWinAt == 0 {
				c.zeroWinAt = nowMs()
			}
		} else {
			c.zeroWinAt = 0
		}
		if c.clientWin > oldWin || c.clientAcked != oldAck {
			c.wakeLocked()
		}
	}
	var pkt []byte
	if len(s.payload) > 0 && !c.clientFin && s.seq == c.clientNext {
		c.queuedBytes.Add(int32(len(s.payload)))
		select {
		case c.upQueue <- append([]byte(nil), s.payload...):
			c.clientNext += uint32(len(s.payload))
			c.interruptReadLocked()
		default:
			c.queuedBytes.Add(-int32(len(s.payload)))
			c.mu.Unlock()
			c.ledgerEmit("上行队列满")
			c.sendRstAndKill()
			return
		}
	}
	if s.flags&tcpFin != 0 && !c.clientFin && s.seq+uint32(len(s.payload)) == c.clientNext {
		c.clientNext++
		c.clientFin = true
		c.interruptReadLocked()
	}
	if len(s.payload) > 0 || s.flags&tcpFin != 0 {
		pkt = c.buildPacketLocked(c.ourNext, c.clientNext, tcpAck, c.advWinLocked(), nil)
	}
	frozen := c.frozen
	c.mu.Unlock()
	if pkt != nil {
		c.path.submit(pkt, false)
	}
	if frozen {
		c.resumeWorker()
	}
}

// run 独占此流的读写工作，网络切换后旧路径不可再提交数据。
func (c *tcpConn) run(fullSyn []byte) {
	defer func() { recover() }() // 铁律③
	frozenExit := false
	defer func() {
		if !frozenExit {
			c.mu.Lock()
			c.killLocked()
			c.mu.Unlock()
			c.closeUpstream()
			tcpRemove(c)
		}
	}()

	c.mu.Lock()
	conn, closed := c.socket, c.closed
	c.mu.Unlock()
	if closed || c.path == nil || c.path != activePath.Load() {
		return
	}
	if conn == nil {
		// 先答客户端一次。即使失败也不能把同一 SYN 再交另一套状态机。
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		c.state = stSynRcvd
		synAck := c.buildPacketLocked(c.ourIsn, c.clientNext, tcpSyn|tcpAck, tcpWinCap, nil)
		c.ourNext = c.ourIsn + 1
		if disguiseOn.Load() == 1 && disguiseTarget(c.dstIp, int(c.dport)) && disguiseHeld.Load() < disguiseHoldCap {
			c.disguised = true
			c.disguiseUntil = nowMs() + int64(60000+rand.Intn(60000))
			disguiseHeld.Add(1)
			disguiseTotal.Add(1)
			frozenExit = true // 只在后续流量驱动的维护时回收，空闲无定时器
		}
		c.mu.Unlock()
		c.path.submit(synAck, false)
		if frozenExit {
			return
		}
		ip := net.IP(c.dstIp).String()
		var err error
		var elapsed int64
		conn, elapsed, err = c.path.openTcp(ip, int(c.dport), tcpConnectTimeout)
		if c.path != activePath.Load() || c.isClosedFast() {
			if conn != nil {
				conn.Close()
			}
			return
		}
		if err != nil {
			tcpConnectFail.Add(1)
			if errors.Is(err, syscall.ECONNREFUSED) {
				pwCountRefused(string(c.dstIp))
			}
			if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, syscall.ETIMEDOUT) {
				c.sniffQueuedSni()
				c.mu.Lock()
				sni := c.sni
				c.mu.Unlock()
				poisonCheckAsync(c.path, ip, sni)
			}
			if errors.Is(err, errBridgeDenied) {
				tcpDenied.Add(1)
				c.ledgerEmit("桥拒绝")
			} else {
				c.ledgerEmit("上游连不上")
			}
			c.sendRstAndKill()
			return
		}
		c.mu.Lock()
		if c.closed || c.path != activePath.Load() {
			c.mu.Unlock()
			conn.Close()
			return
		}
		c.connMs, c.socket = elapsed, conn
		c.mu.Unlock()
		tcpConnectOK.Add(1)
		logOnce("TCP上游连接成功")
	}
	mss := int(tcpMSS()) // 【v12·S1】随生效 MTU 动态
	if !c.isV4 {
		mss = int(tcpMSS6Now()) // 【v3.6.8 P0-7】v6 MSS 随 MTU 收缩，下限 1220
	}
	rbuf := make([]byte, tcpReadBuf) // 【20261232 提速批】64KB：单次尽量排空上游，循环按 MSS 切包
	var wbuf []byte                  // 仅积压多包时分配合并缓冲，一般短连接不再常驻 32 KiB

	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		if c.frozen {
			frozenExit = true
			c.workerExited = true
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()

		// 上行：排空队列写上游
		// 【20261232 提速批】合并写：积压的多个包攒进 wbuf（≤32KB）一次 write，
		// 逐包 syscall 变批量 syscall；队列空时单包直写，路径与旧版等价
		upBefore := c.upBytes.Load() // 【1.8批·上行提速】记录本轮排空前的上行水位
		// 队列合并写，单次超时只包住当前 write，不给空闲流设置写定时器。
		writeUp := func(data []byte) bool {
			conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			_, err := conn.Write(data)
			conn.SetWriteDeadline(time.Time{})
			if err != nil {
				if c.isClosedFast() {
					return false
				}
				tcpWriteFail.Add(1)
				if errors.Is(err, syscall.ECONNRESET) {
					tcpUpReset.Add(1)
					pwLineAlarm(net.IP(c.dstIp).String(), "上游写中断（复位）")
				}
				diagLog("TCP上游写失败#%d %s", tcpWriteFail.Load(), errnoToken(err))
				c.ledgerEmit("上游写失败")
				c.sendRstAndKill()
				return false
			}
			tcpUpBytes.Add(uint64(len(data)))
			c.upBytes.Add(uint64(len(data)))
			return true
		}
		used := 0
		// 处理当前批，持续上传时也给下行留机会。
		for pending := len(c.upQueue); pending > 0; pending-- {
			item := <-c.upQueue
			c.queuedBytes.Add(-int32(len(item)))
			c.maybeSniffSni(item)
			if pending == 1 && used == 0 {
				if len(item) > upCoalesceCap {
					tcpUpOversize.Add(1)
				}
				if !writeUp(item) {
					return
				}
				continue
			}
			if wbuf == nil {
				wbuf = make([]byte, upCoalesceCap)
			}
			if used+len(item) > len(wbuf) && used > 0 {
				if !writeUp(wbuf[:used]) {
					return
				}
				used = 0
			}
			if len(item) > len(wbuf) {
				tcpUpOversize.Add(1)
				if !writeUp(item) {
					return
				}
				continue
			}
			used += copy(wbuf[used:], item)
		}
		if used > 0 && !writeUp(wbuf[:used]) {
			return
		}
		// 发送完数据后窗口腾出来了，立刻补发 ACK 给客户端扩窗
		c.mu.Lock()
		var winPkt []byte
		if !c.closed && c.upBytes.Load() != upBefore {
			winPkt = c.buildPacketLocked(c.ourNext, c.clientNext, tcpAck, c.advWinLocked(), nil)
		}
		c.mu.Unlock()
		if winPkt != nil {
			c.path.submit(winPkt, false)
		}
		// clientFin → 上游半关（shutdownOutput 等价）
		if tc, ok := conn.(*net.TCPConn); ok {
			c.mu.Lock()
			halfClose := c.clientFin && !c.upClosed && !c.closed && len(c.upQueue) == 0
			if halfClose {
				c.upClosed = true
			}
			c.mu.Unlock()
			if halfClose {
				tc.CloseWrite()
			}
		}

		// 队列与读截止时间都在同一把锁下设定，避免入队后丢唤醒。
		c.mu.Lock()
		if c.closed || c.frozen {
			c.mu.Unlock()
			continue
		}
		remaining := tcpIdleTimeoutMs - (nowMs() - c.lastActivity)
		if remaining <= 0 {
			c.mu.Unlock()
			c.ledgerEmit("空闲超时")
			c.sendRstAndKill()
			return
		}
		if len(c.upQueue) > 0 || c.clientFin && !c.upClosed {
			remaining = 1 // 还有待写数据时只留 1ms 读机会
		}
		c.waitingRead = true
		conn.SetReadDeadline(time.Now().Add(time.Duration(remaining) * time.Millisecond))
		c.mu.Unlock()
		n, err := conn.Read(rbuf)
		c.mu.Lock()
		c.waitingRead = false
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return
		}
		if err != nil && n == 0 {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			} else if err == io.EOF {
				// 上游关闭：发 FIN|ACK 一次，等客户端收尾
				c.mu.Lock()
				var finPkt []byte
				if !c.finSent && !c.closed {
					finPkt = c.buildPacketLocked(c.ourNext, c.clientNext, tcpFin|tcpAck, c.advWinLocked(), nil)
					c.ourNext++
					c.finSent = true
				}
				c.mu.Unlock()
				if finPkt != nil {
					c.path.submit(finPkt, false)
				}
				time.Sleep(500 * time.Millisecond)
				c.ledgerEmit("上游关闭") // 【20261222 台账】正常收尾也记账，对照异常流
				c.killAndRemove()
				return
			} else {
				if errors.Is(err, syscall.ECONNRESET) {
					tcpUpReset.Add(1)
					pwLineAlarm(net.IP(c.dstIp).String(), "上游读中断（复位）")
				}
				c.ledgerEmit("上游读中断")
				c.sendRstAndKill()
				return
			}
		}
		if n > 0 {
			tcpDownBytes.Add(uint64(n))
			c.downBytes.Add(uint64(n))
			// 【v9 埋点】上游首字节到达（GLM Q1：区分建连慢与数据面停滞）
			c.mu.Lock()
			if c.firstUpMs == 0 {
				c.firstUpMs = nowMs() - c.createdAt
			}
			c.mu.Unlock()
			off := 0
			for off < n {
				c.mu.Lock()
				if c.closed || c.frozen {
					c.mu.Unlock()
					return
				}
				room := c.roomLocked()
				if room == 0 {
					c.mu.Unlock()
					if !c.waitSendRoom() {
						return
					}
					continue
				}
				chunk := mss
				if n-off < chunk {
					chunk = n - off
				}
				if int(room) < chunk {
					chunk = int(room)
				}
				flags := uint8(tcpAck)
				if off+chunk >= n {
					flags |= tcpPsh
				}
				pkt := c.buildPacketLocked(c.ourNext, c.clientNext, flags, c.advWinLocked(), rbuf[off:off+chunk])
				if c.clientAcked == c.ourNext {
					c.ackProgressAt = nowMs()
				}
				c.ourNext += uint32(chunk)
				off += chunk
				if c.firstDownMs == 0 {
					c.firstDownMs = nowMs() - c.createdAt
				}
				c.mu.Unlock()
				if !c.path.submit(pkt, true) {
					// 没有 TCP 重传缓冲，不能继续越过已知丢失的数据。
					c.ledgerEmit("本地写队列满")
					c.sendRstAndKill()
					return
				}
			}
		}

		if nowMs()-c.lastActivityAt() > tcpIdleTimeoutMs {
			c.ledgerEmit("空闲超时")
			c.sendRstAndKill()
			return
		}
	}
}

func (c *tcpConn) isClosedFast() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *tcpConn) sendRstAndKill() {
	c.mu.Lock()
	var pkt []byte
	if !c.closed {
		pkt = c.buildPacketLocked(c.ourNext, c.clientNext, tcpRst|tcpAck, 0, nil)
		c.killLocked()
	}
	c.mu.Unlock()
	if pkt != nil {
		tcpRstSent.Add(1)
		c.path.submit(pkt, false)
	}
	c.ledgerEmit("RST关闭") // 【20261222 台账】兜底：具体原因由各调用点先行打，此处防漏记
	c.closeUpstream()
	tcpRemove(c)
}

func (c *tcpConn) killAndRemove() {
	c.mu.Lock()
	c.killLocked()
	c.mu.Unlock()
	c.closeUpstream()
	tcpRemove(c)
	c.ledgerEmit("关闭") // 【20261222 台账】兜底：具体原因由各调用点先行打
}

func (c *tcpConn) killLocked() {
	c.closed = true
	if c.disguised {
		c.disguised = false
		disguiseHeld.Add(-1)
	}
	c.wakeLocked()
}

// net.FileConn 已接管独立副本，原编号在 openTcp 返回前关闭。
func (c *tcpConn) closeUpstream() {
	c.mu.Lock()
	conn := c.socket
	c.socket = nil
	c.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
}

// resumeWorker：【v11】热恢复：worker 已退出则重拉；还在跑则只解冻。仅 TUN 读循环串行调用
func (c *tcpConn) resumeWorker() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if !c.workerExited {
		c.frozen = false
		c.mu.Unlock()
		return
	}
	c.workerExited = false
	c.frozen = false
	c.mu.Unlock()
	tcpResumeN.Add(1)
	logLine("冻结连接热恢复")
	select {
	case c.path.workers <- struct{}{}:
	default:
		c.sendRstAndKill()
		return
	}
	go func() {
		defer func() { recover() }() // 铁律③
		defer func() { <-c.path.workers }()
		c.run(nil)
	}()
}

// buildPacket：回包构造——源=原目的（服务器），目的=原源（客户端），端口对调（须持锁）
func (c *tcpConn) buildPacketLocked(seq, ack uint32, flags uint8, win uint16, payload []byte) []byte {
	payLen := len(payload)
	ipLen := 20
	if !c.isV4 {
		ipLen = 40
	}
	// 【20261214】SYN 且客户端协商过缩放：TCP 头带 wscale 选项（我方因子 0，通告窗口语义不变）
	tcpHdr := 20
	if flags&tcpSyn != 0 && c.synScale {
		tcpHdr = 24
	}
	total := ipLen + tcpHdr + payLen
	if total > int(tcpMTU()) { // 【v12·S1】随生效 MTU 动态
		tcpPktTooBig.Add(1) // 【20261233】原静默丢包分支补计数：超 MTU 回包被丢弃，统计行可见
		return nil
	}
	out := make([]byte, total)
	if c.isV4 {
		out[0] = 0x45
		binary.BigEndian.PutUint16(out[2:4], uint16(total))
		out[6] = 0x40 // 【v6】DF 位置 1：对齐黑洞路由，禁止路径分片
		out[8] = 64
		out[9] = 6
		copy(out[12:16], c.dstIp)
		copy(out[16:20], c.srcIp)
		ic := onesComplement(out[:20])
		out[10] = byte(ic >> 8)
		out[11] = byte(ic)
	} else {
		out[0] = 0x60
		binary.BigEndian.PutUint16(out[4:6], uint16(tcpHdr+payLen))
		out[6] = 6
		out[7] = 64
		copy(out[8:24], c.dstIp)
		copy(out[24:40], c.srcIp)
	}
	o := ipLen
	binary.BigEndian.PutUint16(out[o:o+2], c.dport)   // 源端口=原目的端口
	binary.BigEndian.PutUint16(out[o+2:o+4], c.sport) // 目的端口=原源端口
	binary.BigEndian.PutUint32(out[o+4:o+8], seq)
	binary.BigEndian.PutUint32(out[o+8:o+12], ack)
	if flags&tcpSyn != 0 && c.synScale {
		out[o+12] = 0x60 // 数据偏移 6：头长 24 字节
		out[o+13] = flags
		out[o+20] = 3 // kind=WScale
		out[o+21] = 3 // len=3
		out[o+22] = 0 // 我方因子 0
		out[o+23] = 1 // NOP 填充对齐
	} else {
		out[o+12] = 0x50
		out[o+13] = flags
	}
	binary.BigEndian.PutUint16(out[o+14:o+16], win)
	if payLen > 0 {
		copy(out[o+tcpHdr:], payload)
	}
	fillTcpChecksum(c.srcIp, c.dstIp, out, ipLen, tcpHdr+payLen, c.isV4)
	return out
}

func rawSum16(b []byte) uint32 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func fillTcpChecksum(src, dst, buf []byte, tcpOff, tcpLen int, isV4 bool) {
	buf[tcpOff+16] = 0
	buf[tcpOff+17] = 0
	sum := rawSum16(src) + rawSum16(dst)
	// IPv6 伪头的高 16 位长度为零，实际 TCP 头可能有 WS 选项。
	sum += uint32(tcpLen) + 6
	sum += rawSum16(buf[tcpOff : tcpOff+tcpLen])
	for sum>>16 != 0 {
		sum = sum>>16 + sum&0xffff
	}
	v := ^uint16(sum)
	buf[tcpOff+16] = byte(v >> 8)
	buf[tcpOff+17] = byte(v)
}

// logOnce：一次性标记日志（对齐 Kotlin v2 诊断）
var logOnceAt atomic.Int64

func logOnce(format string, args ...interface{}) {
	if logOnceAt.CompareAndSwap(0, 1) {
		logLine(format, args...)
	}
}

// logLine：不节流写 Kotlin SafeLogger（低频事件专用：冻结/恢复/切路动作）
// 【v3.6.8】改入队：台账/热恢复日志原在读循环同步走桥，桥慢即全隧道停顿
func logLine(format string, args ...interface{}) {
	asyncCmd("L " + fmt.Sprintf(format, args...))
}

// ---------- 动态切路检测（PathWatch，12-04 拍板） ----------
//
// 铁律：禁用静态固定阈值（用户 12-04 原话「使用流量实时峰值的历史阈值区分弱网和真实攻击
// 搞出来的延迟，不要用静态固定阈值」）。全部信号走滚动中位数基线，自更新不给固定靶子。
// 维度：目标（目的 IP / DoH 上游）×网络。网络维度＝隧道会话生命周期：切网自动重启引擎，
// 基线随会话重建，天然隔离不同网络的正常差异。
// 信号：①每 5s 窗每目标收包数（非 53 流量，Go 读循环天然可见）；
//       ②DoH 查询 RTT（Kotlin 仅喂复用连接样本，无握手噪声，不新增探测包）；
//       ③上游建连失败（connection refused 类，按目的 IP 计）。
// 所有趋势仅供观测，正常停顿、拒绝及弱网都不能据此认定攻击或复位其它流。
// 仅在处理业务包时采样，容量达到上限后跳过新目标，不影响转发。

const (
	pwWindow      = 5 * time.Second
	pwHistoryN    = 12
	pwStepFactor  = 8
	pwMinPktsBase = 50 // 基线中位数低于此的安静目标不判（防噪声）
	pwMinRttMs    = 5  // RTT 基线低于 5ms 不判（防噪声）
	pwStreakToAct = 2
	pwWindowCap   = 1024
	pwHistoryCap  = 2048
	v6PrefixCap   = 512
	alarmKeyCap   = 512
)

type pwTarget struct {
	pkts        []uint64  // 每窗收包数（旧→新，≤pwHistoryN）
	rttMs       []float64 // 每窗 RTT 均值（仅 DoH 目标）
	degraded    int       // 连续劣化窗数
	idleWindows int
}

var (
	pwMu      sync.Mutex
	pwTargets = map[string]*pwTarget{}
	pwPktWin  = map[string]*uint64{} // 地址只在本窗口首次计数时复制
	pwRefused = map[string]int{}     // 当前窗建连失败累计
	pwRttWin  = [3]struct {
		sum float64
		cnt int
	}{} // 当前窗 DoH RTT 累计（JNI 喂入；【v3.6.8】扩到 3 家上游全覆盖）

	// 【20261226 误报回写】豁免表：人工确认误报的目标不再触发切路动作（只记录不拦）。
	// key=目标 IPv4 字符串；value=豁免写入时刻（ms）。进程内生效，重启清零（形状若复发会再被看见）。
	// 写入口=enginePwExempt（Kotlin 日志页「豁免」按钮），回写闭环：误报→人工确认→永久免疫。
	pwExempt = map[string]int64{}
)

// pwExemptHitN：豁免命中计数（进攻击面统计行——豁免不是不记录，是不动手）
var pwExemptHitN atomic.Uint64

// pwIsExempt：豁免查询（pathWatch 动作前调用）
func pwIsExempt(dstKey string) bool {
	pwMu.Lock()
	_, ok := pwExempt[dstKey]
	pwMu.Unlock()
	return ok
}

func pwCountPkt(dstIp []byte) {
	pwMu.Lock()
	// 只查 map 时 []byte 转 string 不逃逸，不再为每个 ACK 分配新地址键。
	if count := pwPktWin[string(dstIp)]; count != nil {
		*count++
	} else if len(pwPktWin) < pwWindowCap {
		n := uint64(1)
		pwPktWin[string(dstIp)] = &n
	}
	pwMu.Unlock()
}

func pwCountRefused(dstKey string) {
	pwMu.Lock()
	if len(pwRefused) < pwWindowCap || pwRefused[dstKey] > 0 {
		pwRefused[dstKey]++
	}
	pwMu.Unlock()
}

func pwFeedRtt(idx int, rttMs float64) {
	pwMu.Lock()
	pwRttWin[idx].sum += rttMs
	pwRttWin[idx].cnt++
	pwMu.Unlock()
}

func pwReset() {
	pwMu.Lock()
	pwTargets = map[string]*pwTarget{}
	pwPktWin = map[string]*uint64{}
	pwRefused = map[string]int{}
	pwRttWin = [3]struct {
		sum float64
		cnt int
	}{}
	pwMu.Unlock()
}

func pwTargetOf(key string) *pwTarget {
	t := pwTargets[key]
	if t == nil {
		t = &pwTarget{}
		pwTargets[key] = t
	}
	return t
}

func medianU64(xs []uint64) uint64 {
	if len(xs) == 0 {
		return 0
	}
	s := append([]uint64(nil), xs...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2]
}

func medianF(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := append([]float64(nil), xs...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2]
}

// 【先锋版 v1】pathWatchLoop 常驻 ticker 已删除，pathWatchTick 改由 lazyMaintenance 节流触发

// pwPendingTargets：【20261217 判定护栏】塌方只判「有下行数据在途未被确认」的目标。
// 突发下载会把基线中位数抬高，下载一停顿（正常结束/应用安静）观测就塌到个位数，
// 与被掐姿势完全相同——纯停顿不判，防结构性误报。桥连失败（refused）路径不受影响。
func pwPendingTargets() map[string]bool {
	tcpMu.Lock()
	defer tcpMu.Unlock()
	m := map[string]bool{}
	for _, c := range tcpConns {
		c.mu.Lock()
		pending := c.state == stEstablished && !c.closed && seqDelta(c.ourNext, c.clientAcked) > 0
		c.mu.Unlock()
		if pending {
			m[string(c.dstIp)] = true
		}
	}
	return m
}

func pathWatchTick() {
	defer func() { recover() }()  // 铁律③
	pending := pwPendingTargets() // 【20261217】先取流级在途快照，再进 pwMu（锁序 pwMu→tcpMu 禁逆）
	type eval struct {
		key      string
		isDoh    bool
		obsPkts  uint64
		basePkts uint64
		obsRtt   float64
		baseRtt  float64
		refused  int
		degr     bool
		streak   int
	}

	pwMu.Lock()
	// 收割当前窗 → 各目标历史
	for k, v := range pwPktWin {
		if pwTargets[k] == nil && len(pwTargets) >= pwHistoryCap {
			continue
		}
		t := pwTargetOf(k)
		t.pkts = append(t.pkts, *v)
		if len(t.pkts) > pwHistoryN {
			t.pkts = t.pkts[len(t.pkts)-pwHistoryN:]
		}
	}
	for i := range pwRttWin {
		if pwRttWin[i].cnt > 0 {
			t := pwTargetOf(fmt.Sprintf("doh:%d", i))
			t.rttMs = append(t.rttMs, pwRttWin[i].sum/float64(pwRttWin[i].cnt))
			if len(t.rttMs) > pwHistoryN {
				t.rttMs = t.rttMs[len(t.rttMs)-pwHistoryN:]
			}
		}
	}
	// 【20261219 修复】pwRttWin 按窗复位：原实现累计不清零，RTT 观测退化为全程均值，
	// 旁证「阶跃」判定恒不触发。对齐 pkts 口径：每窗收割后清零。
	freshRtt := [3]bool{pwRttWin[0].cnt > 0, pwRttWin[1].cnt > 0, pwRttWin[2].cnt > 0}
	pwRttWin[0].sum, pwRttWin[0].cnt = 0, 0
	pwRttWin[1].sum, pwRttWin[1].cnt = 0, 0
	pwRttWin[2].sum, pwRttWin[2].cnt = 0, 0
	refusedSnap := pwRefused
	pwRefused = map[string]int{}
	freshPkt := pwPktWin
	pwPktWin = map[string]*uint64{}
	rttRefHealthy := true
	rttRefHave := false
	for i := range pwRttWin {
		if t, ok := pwTargets[fmt.Sprintf("doh:%d", i)]; ok && len(t.rttMs) >= 2 && freshRtt[i] {
			rttRefHave = true
			base := medianF(t.rttMs[:len(t.rttMs)-1])
			obs := t.rttMs[len(t.rttMs)-1]
			if base >= pwMinRttMs && obs > base*pwStepFactor {
				rttRefHealthy = false // 旁证（DoH RTT）也劣化 → 弱网特征
			}
		}
	}
	// 评估各目标
	var evals []eval
	activeN, degrN := 0, 0
	for k, t := range pwTargets {
		isDoh := len(k) == 5 && strings.HasPrefix(k, "doh:") && k[4] >= '0' && k[4] <= '2'
		if !isDoh && freshPkt[k] == nil && refusedSnap[k] == 0 {
			t.idleWindows++
			t.degraded = 0
			if t.idleWindows >= pwHistoryN {
				delete(pwTargets, k)
			}
			continue
		}
		t.idleWindows = 0
		e := eval{key: k, isDoh: isDoh}
		if isDoh {
			if len(t.rttMs) >= 2 && freshRtt[int(k[4]-'0')] {
				e.obsRtt = t.rttMs[len(t.rttMs)-1]
				e.baseRtt = medianF(t.rttMs[:len(t.rttMs)-1])
				activeN++
				if e.baseRtt >= pwMinRttMs && e.obsRtt > e.baseRtt*pwStepFactor {
					e.degr = true
				}
			}
		} else if len(t.pkts) >= 2 && (freshPkt[k] != nil || refusedSnap[k] > 0) {
			if count := freshPkt[k]; count != nil {
				e.obsPkts = *count
			}
			e.basePkts = medianU64(t.pkts[:len(t.pkts)-1])
			e.refused = refusedSnap[k]
			// 【20261217 护栏】无在途数据的目标不判塌方（纯停顿≠被掐）；桥连失败仍判
			if pending[k] || e.refused > 0 {
				if e.obsPkts > 0 || e.refused > 0 {
					activeN++
					if (e.basePkts >= pwMinPktsBase && e.obsPkts*pwStepFactor < e.basePkts) || e.refused >= 3 {
						e.degr = true
					}
				}
			}
		}
		if e.degr {
			t.degraded++
			degrN++
		} else {
			t.degraded = 0
		}
		e.streak = t.degraded

		evals = append(evals, e)
	}
	pwMu.Unlock()

	// 弱网判别：≥80% 活跃目标同步劣化 → 只记录不动手（渐变特征）
	if activeN >= 3 && degrN*5 >= activeN*4 {
		diagLog("切路检测：全目标同步劣化（%d/%d）＝弱网特征，不动手", degrN, activeN)
		return
	}

	// 单目标异常仅在有新样本时提示。
	for _, e := range evals {
		if !e.degr || e.streak < pwStreakToAct {
			continue
		}
		if e.isDoh {
			// L2：DoH 上游异常只提示——粘性对调由 Kotlin 承担
			diagLog("切路检测：DoH 上游 %s RTT 阶跃异常（%.0fms/基线 %.0fms，连续 %d 窗）——粘性对调由 Kotlin 承担",
				e.key, e.obsRtt, e.baseRtt, e.streak)
			continue
		}
		if !rttRefHealthy || !rttRefHave {
			continue // 旁证缺失或也差：按弱网处理，不动手
		}
		if weakNetMode.Load() == 1 || pwIsExempt(e.key) || gkBlocked.Load() {
			continue
		}
		// 低速和拒绝只是观测信号。禁止据此重置其他连接；实际无进展由单流超时处理。
		diagLog("路径观察：流量偏低或对端拒绝，连续 %d 窗，保留其余 TCP 流", e.streak)
	}
}

// ---------- 线级报警（12-04 拍板：只报警不动手） ----------
//
// 眼①网关MAC：arpWatchLoop 30s 巡检＋重建守门员 TOFU 比对（见下）。
// 眼②异常复位：上游 ECONNRESET（伪造RST/中途掐断的可见症状），按目标节流报警。
// 说明：入站包 TTL 在标准库约束下读不到（需 recvmsg 控制消息），「TTL突变」眼
// 待下批换观测点再商量；「注入包」的可见症状与眼②同源，并入眼②口径。

var (
	lineAlarmMu sync.Mutex
	lineAlarmAt = map[string]int64{} // 目标+症状 → 上次报警时刻
)

func pwLineAlarm(target, what string) {
	lineAlarmMu.Lock()
	now := nowMs()
	key := target + "|" + what
	if now-lineAlarmAt[key] < 60_000 {
		lineAlarmMu.Unlock()
		return
	}
	if _, found := lineAlarmAt[key]; !found && len(lineAlarmAt) >= alarmKeyCap {
		for old := range lineAlarmAt {
			delete(lineAlarmAt, old)
			break
		}
	}
	lineAlarmAt[key] = now
	lineAlarmMu.Unlock()
	logLine("线级报警：目标 %s %s（只报警不动手）", maskIp(target), what)
}

// ---------- 重建守门员（12-04 拍板） ----------
//
// 会话启动（＝切网重启引擎）先比对网关 MAC，TOFU：首次见到即记录。
//   同一网关 IP 的 MAC 变化 → 标记 ARP 冒充嫌疑，本会话切路动作只报警不执行；
//   网关 IP 变了（换了网络）→ 新记录，不算嫌疑。
// ARP 冒充（局域网侧）与入户线渗透可用守门员日志分辨。

var (
	gkMu      sync.Mutex
	gkTofu    = map[string]string{} // 网关IP → MAC（进程生命周期，跨会话保留）
	gkBlocked atomic.Bool           // 本会话：网关 MAC 与记录不符 → 动作只报警
)

func gatekeeperCheck() {
	defer func() { recover() }() // 铁律③
	gkBlocked.Store(false)       // 新会话先清嫌疑，本轮比对结果说了算
	gwIP, gwMac := defaultGateway()
	if gwIP == "" || gwMac == "" {
		return // 读不到不误报（ARP 表未就绪等）
	}
	gkMu.Lock()
	last, ok := gkTofu[gwIP]
	if !ok {
		gkTofu[gwIP] = gwMac
		gkMu.Unlock()
		logLine("已在内存中记录网关信息")
		return
	}
	gkMu.Unlock()
	if last != gwMac {
		gkBlocked.Store(true)
		logLine("网关对应的 MAC 有变化，请核对网络环境")
		return
	}
	logLine("网关 MAC 与上次记录一致")
}

// defaultGateway：/proc/net/route 找默认路由网关 IP（小端十六进制），/proc/net/arp 查其 MAC
func defaultGateway() (string, string) {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return "", ""
	}
	var gwHex string
	for i, line := range strings.Split(string(data), "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		if f[1] == "00000000" { // 默认路由
			gwHex = f[2]
			break
		}
	}
	if gwHex == "" || len(gwHex) < 8 {
		return "", ""
	}
	b := make([]byte, 4)
	for i := 0; i < 4; i++ {
		v, err := strconv.ParseUint(gwHex[2*i:2*i+2], 16, 8)
		if err != nil {
			return "", ""
		}
		b[3-i] = byte(v) // 【v3.6.8 P0-6】/proc/net/route 网关是小端序：原大端逐字节填反，网关 IP 全错、TOFU 失效
	}
	ip := net.IP(b).String()
	data2, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return ip, ""
	}
	for i, line := range strings.Split(string(data2), "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 6 || f[0] != ip {
			continue
		}
		if f[2] == "0x0" || f[3] == "00:00:00:00:00:00" {
			return ip, "" // ARP 未解析，不误报
		}
		return ip, f[3]
	}
	return ip, ""
}

func refusedSuffix(refused int) string {
	if refused > 0 {
		return fmt.Sprintf("＋拒绝 %d 次", refused)
	}
	return ""
}

// pwKeyStr：内部字节键 → 可读地址（日志脱敏约定：只报对端）
func pwKeyStr(key string) string {
	return maskIp(net.IP(key).String())
}

// ---------- ARP 排查（12-04 拍板：定位为局域网侧排查手段） ----------
//
// 攻击者渗透在入户线上（用户 12-04 更正），ARP 冒充是局域网侧可见的伴生向量。
// 每 30s 读内核 ARP 表：同一 IP 的 MAC 变化 → 节流日志提示核查（只报警不动手，符合红线）。

var (
	arpMu   sync.Mutex
	arpSeen = map[string]string{} // ip → 最近 MAC（有界）
)

// 【先锋版 v1】arpWatchLoop 常驻 ticker 已删除，arpCheck 改由 lazyMaintenance 节流触发

func arpCheck() {
	defer func() { recover() }() // 铁律③
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return
	}
	arpMu.Lock()
	defer arpMu.Unlock()
	if len(arpSeen) > 64 {
		arpSeen = map[string]string{} // 有界防滞留
	}
	for i, line := range strings.Split(string(data), "\n") {
		if i == 0 { // 表头
			continue
		}
		f := strings.Fields(line)
		if len(f) < 6 || f[2] == "0x0" { // incomplete 条目跳过
			continue
		}
		ip, mac := f[0], f[3]
		if mac == "00:00:00:00:00:00" {
			continue
		}
		if last, ok := arpSeen[ip]; ok && last != mac {
			diagLog("ARP 对应关系变化，请核对局域网环境")
		}
		arpSeen[ip] = mac
	}
}

// ---------- protect 桥控制通道客户端（方案 B：Kotlin 代建 socket，Go 只做 I/O） ----------
//
// 每条物理路径持有独立队列与令牌。取消仅关闭上下文，不 close 尚有发送者的队列。
const bridgeMaxConcurrent = 32

var asyncDropN atomic.Uint64
var activePath atomic.Pointer[bridgeClient]
var errBridgeDenied = errors.New("bridge denied")
var tcpDenied atomic.Uint64

type fdOffer struct {
	fd      int
	expires time.Time
}

// requestId 在进程生命周期中单调递增，切网或停机后迟到的结果不能被下一代认领。
var offerSequence atomic.Int64

const bridgeTimeout = 3 * time.Second

type bridgeClient struct {
	port           int
	hi, lo         uint32
	ctx            context.Context
	stop           context.CancelFunc
	workers, slots chan struct{}
	logs, results  chan string
	writer         *tunWriter
	offerMu        sync.Mutex
	pending        map[int64]fdOffer
}

func newBridge(port int, hi, lo uint32, w *tunWriter, _ *net.UDPConn) *bridgeClient {
	ctx, cancel := context.WithCancel(context.Background())
	b := &bridgeClient{port: port, hi: hi, lo: lo, ctx: ctx, stop: cancel, writer: w,
		workers: make(chan struct{}, tcpMaxConns+8), slots: make(chan struct{}, bridgeMaxConcurrent),
		logs: make(chan string, 512), results: make(chan string, 256), pending: make(map[int64]fdOffer)}
	go b.drain(b.logs)
	go b.drain(b.results)
	return b
}
func (b *bridgeClient) cancel() {
	b.stop()
	b.offerMu.Lock()
	for id, r := range b.pending {
		delete(b.pending, id)
		if r.fd >= 0 {
			syscall.Close(r.fd)
		}
	}
	b.offerMu.Unlock()
}
func (b *bridgeClient) reserve() int64 {
	b.offerMu.Lock()
	defer b.offerMu.Unlock()
	if b != activePath.Load() || b.ctx.Err() != nil || len(b.pending) >= tcpMaxConns+8 {
		return 0
	}
	id := offerSequence.Add(1)
	if id <= 0 {
		return 0
	}
	b.pending[id] = fdOffer{-1, time.Now().Add(bridgeTimeout)}
	return id
}

// finish 只能取走一次。异常、超时、切路或桥丢应答时释放暂存的 Go 副本。
func (b *bridgeClient) finish(id int64, claim bool) int {
	b.offerMu.Lock()
	defer b.offerMu.Unlock()
	r, ok := b.pending[id]
	if !ok {
		return -1
	}
	delete(b.pending, id)
	if r.fd < 0 {
		return -1
	}
	if claim && b == activePath.Load() && b.ctx.Err() == nil && time.Now().Before(r.expires) {
		return r.fd
	}
	syscall.Close(r.fd)
	return -1
}

//export Java_com_baidongdoh_pioneer_EngineBridge_engineOfferFd
func Java_com_baidongdoh_pioneer_EngineBridge_engineOfferFd(env *C.JNIEnv, clazz C.jobject, requestID C.jlong, fd C.jint) (rc C.jint) {
	defer func() { recover() }()
	b := activePath.Load()
	id := int64(requestID)
	if b == nil || id <= 0 || fd < 0 {
		return 0
	}
	b.offerMu.Lock()
	defer b.offerMu.Unlock()
	r, ok := b.pending[id]
	if !ok || r.fd >= 0 || b != activePath.Load() || b.ctx.Err() != nil || !time.Now().Before(r.expires) {
		return 0
	}
	kind, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil || kind != syscall.SOCK_STREAM {
		return 0
	}
	// JNI 返回前复制，原 fd 始终由 Kotlin 关闭；控制连接只传请求号。
	dup, err := syscall.Dup(int(fd))
	if err != nil {
		return 0
	}
	syscall.CloseOnExec(dup)
	r.fd = dup
	b.pending[id] = r
	return 1
}

func (b *bridgeClient) drain(q <-chan string) {
	defer func() { recover() }()
	for {
		select {
		case <-b.ctx.Done():
			return
		case cmd := <-q:
			if b.ctx.Err() != nil {
				return
			}
			resp, err := b.request(cmd)
			if err == nil && resp == "OK" && activePath.Load() == b &&
				(strings.HasPrefix(cmd, "L [台账] ") || strings.HasPrefix(cmd, "L [台账抽样] ")) {
				tcpLedgerBridgeOK.Add(1)
			}
		}
	}
}
func asyncCmd(cmd string) {
	if b := activePath.Load(); b != nil {
		select {
		case b.logs <- cmd:
		default:
			asyncDropN.Add(1)
		}
	}
}

// 退出信号不与普通日志争队列；换网保留同一 TUN 时，使用该会话的新桥重试一次。
func (b *bridgeClient) notifyDead() {
	if !b.writer.dead.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer func() { recover() }()
		for i := 0; i < 2; i++ {
			latest := activePath.Load()
			if latest == nil || latest.writer != b.writer {
				return
			}
			if resp, err := latest.request("D"); err == nil && resp == "OK" {
				return
			}
		}
		b.writer.dead.Store(false)
	}()
}

// 【v9 B1】IPv6 快速失败：12-15 抖音日志实锤——15 条 2409: 视频 CDN 连接建连成功但
// 0 字节、约 1s 被客户端 RST（Happy Eyeballs 竞速失败方）。GLM 评审：默认超时须低于
// app 竞速窗口（约 1s），v6 才会在 app 放弃前先失败——默认 1000ms、快速失败 500ms。
// 【GLM P2】失败计数按目标前缀（/64）而非全局：一个 v6 死段不再拖累所有 v6 目标。
// v4 超时与记账语义不变。
const (
	v6ConnectTimeoutMs  = 1000
	v6FastFailTimeoutMs = 500
	v6FailThreshold     = 3
	v6FailWindowMs      = 60_000
)

var v6FailMu sync.Mutex
var v6FailN = map[string]int{}       // 前缀 → 连续失败计数（成功清零）
var v6FastUntil = map[string]int64{} // 前缀 → 快速失败窗口截止（unix ms；0=未开启）

// v6PrefixOf：【GLM P2】IPv6 取前 4 组（/64 口径）做失败计数键；解析不了返回空串（退化为全局键 ""）
func v6PrefixOf(ip string) string {
	v6 := net.ParseIP(ip)
	if v6 == nil || v6.To4() != nil {
		return ""
	}
	return string(v6[:8])
}

// v6FailBump：【GLM P2】按前缀计数；达阈值开 60s 快速失败窗口（带 W 级日志，GLM 建议）
func v6FailBump(ip string) {
	prefix := v6PrefixOf(ip)
	v6FailMu.Lock()
	defer v6FailMu.Unlock()
	if prefix == "" {
		return
	}
	// 新前缀仅淘汰一个旧采样，保证单次操作无需扫描全表。失败加速只影响连接超时。
	if _, found := v6FailN[prefix]; !found && len(v6FailN) >= v6PrefixCap {
		for old := range v6FailN {
			delete(v6FailN, old)
			delete(v6FastUntil, old)
			break
		}
	}
	v6FailN[prefix]++
	if v6FailN[prefix] >= v6FailThreshold {
		v6FastUntil[prefix] = nowMs() + v6FailWindowMs
		v6FailN[prefix] = 0
		logLine("单个 IPv6 前缀进入快速失败期，建连上限 %dms", v6FastFailTimeoutMs)
	}
}

// v6FastFailActive：【GLM P2】窗口关闭时打一次关闭日志（W 级，带前缀）
func v6FastFailActive(ip string) bool {
	prefix := v6PrefixOf(ip)
	v6FailMu.Lock()
	defer v6FailMu.Unlock()
	until := v6FastUntil[prefix]
	now := nowMs()
	if until > now {
		return true
	}
	if until > 0 {
		delete(v6FastUntil, prefix)
	}
	return false
}

func v6FailReset(ip string) {
	prefix := v6PrefixOf(ip)
	v6FailMu.Lock()
	defer v6FailMu.Unlock()
	delete(v6FailN, prefix)
	if v6FastUntil[prefix] > 0 {
		delete(v6FastUntil, prefix)
	}
}

// errnoToken：仅传分类，不记录错误全文或目标地址。
func errnoToken(err error) string {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return "TIMEOUT"
	}
	var en syscall.Errno
	if errors.As(err, &en) {
		switch en {
		case syscall.ETIMEDOUT:
			return "ETIMEDOUT"
		case syscall.ENETUNREACH:
			return "ENETUNREACH"
		case syscall.EHOSTUNREACH:
			return "EHOSTUNREACH"
		case syscall.ECONNREFUSED:
			return "ECONNREFUSED"
		case syscall.ECONNABORTED:
			return "ECONNABORTED"
		case syscall.ENONET:
			return "ENONET"
		case syscall.ENETDOWN:
			return "ENETDOWN"
		}
		return "E" + strconv.Itoa(int(en))
	}
	return "OTHER"
}

func (b *bridgeClient) request(line string) (string, error) {
	if b == nil || b.port <= 0 {
		return "", errors.New("bridge disabled")
	}
	ctx, cancel := context.WithTimeout(b.ctx, bridgeTimeout)
	defer cancel()
	if line != "D" {
		select {
		case b.slots <- struct{}{}:
			defer func() { <-b.slots }()
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	deadline, _ := ctx.Deadline()
	d := net.Dialer{}
	c, err := d.DialContext(ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", b.port))
	if err != nil {
		return "", err
	}
	defer c.Close()
	if err := c.SetDeadline(deadline); err != nil {
		return "", err
	}
	if _, err := fmt.Fprintf(c, "HI %d %d\n%s\n", b.hi, b.lo, line); err != nil {
		return "", err
	}
	resp, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(resp), nil
}

// 非 DNS UDP 由 Kotlin 转发，旧版未启用的直发模块禁止再通过文本交接裸 fd。
func (b *bridgeClient) openUdp(ip string, port int) (*net.UDPConn, *os.File, int, error) {
	return nil, nil, 0, errBridgeDenied
}

// C 只传 requestId。Kotlin 和 Go 分别持有自己的编号；R 携带建连时的网络代号。
func (b *bridgeClient) openTcp(ip string, port, timeoutMs int) (net.Conn, int64, error) {
	id := b.reserve()
	if id == 0 {
		return nil, 0, errBridgeDenied
	}
	defer b.finish(id, false)
	resp, err := b.request(fmt.Sprintf("C %s %d %d %d", ip, port, timeoutMs, id))
	if err != nil {
		return nil, 0, err
	}
	fs := strings.Fields(resp)
	if len(fs) != 4 || fs[0] != "OK" || fs[1] != strconv.FormatInt(id, 10) {
		return nil, 0, errBridgeDenied
	}
	fd := b.finish(id, true)
	if fd < 0 {
		return nil, 0, errBridgeDenied
	}
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, 0, err
	}
	f := os.NewFile(uintptr(fd), "tcp-out")
	if f == nil {
		syscall.Close(fd)
		return nil, 0, errors.New("bad file")
	}
	defer f.Close()
	epoch, err := strconv.ParseInt(fs[3], 10, 64)
	if err != nil {
		return nil, 0, err
	}
	if b.ctx.Err() != nil {
		return nil, 0, b.ctx.Err()
	}
	t, err := strconv.Atoi(fs[2])
	if err != nil || t <= 0 || t > timeoutMs {
		t = timeoutMs
	}
	addr := net.ParseIP(ip)
	if addr == nil {
		return nil, 0, errors.New("bad ip")
	}
	v6 := addr.To4() == nil
	if v6 {
		if t > v6ConnectTimeoutMs {
			t = v6ConnectTimeoutMs
		}
		if v6FastFailActive(ip) && t > v6FastFailTimeoutMs {
			t = v6FastFailTimeoutMs
		}
	}
	started := time.Now()
	err = connectNonblock(b.ctx, f, addr, port, time.Duration(t)*time.Millisecond)
	if b.ctx.Err() != nil || activePath.Load() != b {
		return nil, 0, context.Canceled
	}
	elapsed := time.Since(started).Milliseconds()
	ok, reason := 1, "OK"
	if err != nil {
		ok, reason = 0, errnoToken(err)
	}
	cmd := fmt.Sprintf("R %s %d %d %s %d", ip, ok, port, reason, epoch)
	select {
	case b.results <- cmd:
	default:
		asyncDropN.Add(1)
	}
	if err != nil {
		if v6 && (reason == "TIMEOUT" || reason == "ETIMEDOUT") {
			v6FailBump(ip)
		}
		return nil, 0, err
	}
	if v6 {
		v6FailReset(ip)
	}
	conn, err := net.FileConn(f)
	return conn, elapsed, err
}

// RawConn.Write 等待真实 socket 可写事件，不使用固定大小的 fd_set。
func connectNonblock(ctx context.Context, f *os.File, ip net.IP, port int, timeout time.Duration) error {
	var sa syscall.Sockaddr
	if v4 := ip.To4(); v4 != nil {
		sa4 := &syscall.SockaddrInet4{Port: port}
		copy(sa4.Addr[:], v4)
		sa = sa4
	} else if v6 := ip.To16(); v6 != nil {
		sa6 := &syscall.SockaddrInet6{Port: port}
		copy(sa6.Addr[:], v6)
		sa = sa6
	} else {
		return errors.New("bad ip")
	}
	if err := f.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			f.SetWriteDeadline(time.Now())
		case <-finished:
		}
	}()
	var result error
	first := true
	err = raw.Write(func(ref uintptr) bool {
		if ctx.Err() != nil {
			result = ctx.Err()
			return true
		}
		fd := int(ref)
		if first {
			first = false
			result = syscall.Connect(fd, sa)
			switch result {
			case nil, syscall.EISCONN:
				result = nil
				return true
			case syscall.EINPROGRESS, syscall.EALREADY, syscall.EINTR:
				return false
			default:
				return true
			}
		}
		v, e := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ERROR)
		if e != nil {
			result = e
			return true
		}
		switch syscall.Errno(v) {
		case syscall.EINPROGRESS, syscall.EALREADY, syscall.EINTR:
			return false
		case 0, syscall.EISCONN:
			_, e = syscall.Getpeername(fd)
			if e == syscall.ENOTCONN {
				return false
			}
			result = e
		default:
			result = syscall.Errno(v)
		}
		return true
	})
	if err != nil {
		return err
	}
	return result
}

// c-shared 模式必须有空的 main
func main() {}
