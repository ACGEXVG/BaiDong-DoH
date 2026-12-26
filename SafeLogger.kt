package com.baidongdoh.pioneer

import android.content.Context
import android.content.ContentValues
import android.net.Uri
import android.provider.MediaStore
import android.util.Log
import java.io.File
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.*
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object SafeLogger {

    private const val MASTER_TAG = "baidongdoh"
    private const val MAX_PER_MINUTE = 60
    // 【第三批·日志限速】分级限速 + 全局软顶 + 同条折叠
    private const val MAX_I_PER_MINUTE = 20      // I 级每标签上限
    private const val MAX_D_PER_MINUTE = 10      // D 级每标签上限
    private const val GLOBAL_PER_MINUTE = 60     // D+I 全局每分钟软顶
    // 【修复批·关键标签放宽】故障期正是最需要看日志的时候：原来的 60 条/分钟上限
    // 会把「上游全挂」「DNS 池饱和」「默认桶已空」这几类关键行直接限掉——
    // 装机导出日志后根本看不到根因（本次故障无法自证的头号原因）。
    // 关键标签单独放宽到 240 条/分钟（仍有限速，不至于刷屏刷爆磁盘）。
    private const val MAX_CRITICAL_PER_MINUTE = 240
    private val CRITICAL_TAGS = setOf(
        "dns", "doh", "gate", "watch", "go", "svc", "bridge", "probe", "crash", "rebind", "lanblock"
    )
    private const val DUP_EVERY = 20             // 同条重复：每第 20 条落一条带计数的摘要
    private const val GLOBAL_KEY = "\u0000all"
    private const val BUFFER_CAP = 300
    private const val FILE_MAX_BYTES = 200_000
    private const val BATCH_CHARS = 4096
    private const val MAX_PENDING_CHARS = 100_000
    private const val PINNED_CAP = 5

    // 标签来自固定调用点。按等级使用不同的桶，避免每条热路径日志再拼接桶键。
    private class Bucket {
        var minute = -1L
        var accepted = 0
        var skipped = 0L
        var nextReport = 1L
        var lastReported = 0L
    }
    private val buckets = HashMap<String, Array<Bucket>>()
    private val buffer = ArrayDeque<String>(BUFFER_CAP)
    // 【v6 补移植】错误钉住区：只进不出（除非 clear），显示在日志页最上方。
    // 从瘦身版 SafeLogger 移植回来，配合 MainActivity v3 的 pinnedSnapshot() 调用
    private val pinned = ArrayDeque<String>(PINNED_CAP)
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    @Volatile private var logFile: File? = null
    @Volatile private var fileReady = false
    // 计时与写盘共用一个串行线程。取消的任务立即移出队列。
    private val io = ScheduledThreadPoolExecutor(1) { task ->
        Thread(task, "log-io").apply { isDaemon = true }
    }.apply { removeOnCancelPolicy = true }

    // 【日志导出】记住应用上下文，供清除时删除已导出的下载目录文件
    @Volatile private var appCtx: Context? = null
    private val exportedUris = ConcurrentLinkedQueue<String>()

    // HMAC 链式签名相关
    private var hmacKey: ByteArray = ByteArray(0)
    @Volatile private var prevMacHex: String = "0000000000000000000000000000000000000000000000000000000000000000"
    // 【第五批·日志瘦身】Mac 实例复用：record() 全程持同一把锁，单实例线程安全；
    // doFinal 自带复位，省掉每行 getInstance+init 的开销
    private var macInstance: Mac? = null

    // 单个积压缓冲、至多一个待执行批次。磁盘卡顿时按行回收旧数据。
    private val pending = StringBuilder()
    private var rotateOnWrite = false
    private var scheduledFlush: ScheduledFuture<*>? = null
    private var immediate = false
    private var flushId = 0L

    fun init(ctx: Context) {
        if (fileReady) return
        synchronized(this) {
            if (fileReady) return
            appCtx = ctx.applicationContext
            // 老文件可能含完整地址与应用标识。保留原件，新日志单独建链，避免导出时混入。
            val f = File(ctx.filesDir, "baidongdoh-private-v2.log")
            hmacKey = loadOrCreateKey(ctx)
            try {
                macInstance = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(hmacKey, "HmacSHA256")) }
            } catch (_: Throwable) { macInstance = null }
            try {
                if (f.exists()) {
                    for (l in f.readText().split('\n')) {
                        if (l.isNotBlank()) {
                            if (buffer.size >= BUFFER_CAP) buffer.removeFirst()
                            buffer.addLast(l)
                            // 提取最后一行末尾的 MAC 作为链的起点
                            val parts = l.split(" | MAC:")
                            if (parts.size == 2) {
                                prevMacHex = parts[1].trim()
                            }
                        }
                    }
                }
            } catch (_: Throwable) {}
            logFile = f
            fileReady = true
            // 【GLM评审#11】按需刷盘：有 pending 才安排一次性延迟任务，空闲零唤醒
            record('I', "── 进程启动 ──")
        }
    }

    // 【第五批·日志瘦身】调试级总开关：默认关。关掉时 d() 直接返回，
    // 不进折叠统计、不进限速、不算 HMAC、不落盘——热路径零成本
    @Volatile var debugEnabled = false

    fun d(tag: String, msg: String) {
        if (!debugEnabled) return
        log(Log.DEBUG, tag, msg)
    }
    fun i(tag: String, msg: String) = log(Log.INFO, tag, msg)
    fun w(tag: String, msg: String) = log(Log.WARN, tag, msg)
    fun e(tag: String, msg: String, tr: Throwable? = null) {
        val detail = if (tr != null) "$msg | ${tr.javaClass.simpleName}" else msg
        log(Log.ERROR, tag, detail)
    }

    // 【v15】定案通道：独立小令牌桶（容量 4、每 10 秒回填 1），专供断网定案等关键诊断行。
    // 故障期主桶会被错误风暴抢光，定案行走独立桶，尽量保留关键诊断
    private const val VERDICT_CAP = 4
    private val verdictLock = Any()
    private var verdictTokens = VERDICT_CAP.toDouble()
    private var verdictLastRefillNs = System.nanoTime()

    /** 定案日志：不经主令牌桶，独立限速（容量 4、每 10 秒回填 1） */
    fun verdict(tag: String, msg: String) {
        synchronized(verdictLock) {
            val now = System.nanoTime()
            verdictTokens += (now - verdictLastRefillNs) / 10_000_000_000.0
            verdictLastRefillNs = now
            if (verdictTokens > VERDICT_CAP) verdictTokens = VERDICT_CAP.toDouble()
            if (verdictTokens < 1.0) return
            verdictTokens -= 1.0
        }
        val line = "[$tag] ${sanitize(msg)}"
        Log.println(Log.ERROR, MASTER_TAG, line)
        record('E', line)
    }

    // 【第三批】同条折叠状态：连续相同 tag+msg 只落第 1 条和每第 20 条
    private var dupTag: String? = null
    private var dupPriority = -1
    private var dupMsg: String? = null
    private var dupCount = 0

    // 在进入 Logcat、内存快照和 HMAC 链之前做最后一层过滤。
    // 无敏感字段的聚合计数照常保留。调用方仍应只传预先脱敏的参数。
    private val address = Regex(
        """(?i)\[?(?:[0-9a-f]{0,4}:){2,8}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{0,4})(?:%[\w.-]+)?\]?(?::\d{1,5})?|(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?"""
    )
    private val identity = Regex("""(?i)\b(?:uid|pid|fd)\s*[=:]?\s*\d+""")
    private fun sanitize(msg: String): String {
        val safe = msg.replace('\n', ' ').replace('\r', ' ').replace('\u0000', ' ')
        return identity.replace(address.replace(safe, "[地址]"), "[标识]")
    }

    private fun log(priority: Int, tag: String, msg: String) {
        var output = msg
        // E 级不折叠（错误必须逐条可见），其余级别连续重复时折叠
        if (priority != Log.ERROR) {
            synchronized(this) {
                if (tag == dupTag && priority == dupPriority && msg == dupMsg) {
                    dupCount++
                    if (dupCount % DUP_EVERY != 0) return
                    output = "$msg（同条×$dupCount）"
                } else {
                    dupTag = tag
                    dupPriority = priority
                    dupMsg = msg
                    dupCount = 1
                }
            }
        } else {
            synchronized(this) { dupMsg = null; dupCount = 0 }
        }
        if (!allow(tag, priority)) return
        logThrough(priority, tag, output)
    }

    private fun logThrough(priority: Int, tag: String, msg: String) {
        val line = "[$tag] ${sanitize(msg)}"
        Log.println(priority, MASTER_TAG, line)
        record(levelChar(priority), line)
    }

    private fun levelChar(priority: Int): Char = when (priority) {
        Log.ERROR -> 'E'
        Log.WARN -> 'W'
        Log.INFO -> 'I'
        else -> 'D'
    }

    private fun record(level: Char, line: String) {
        // 换行符消毒：日志按行落盘 + HMAC 链按行校验，
        // msg 里夹带 \n 会把链拆成错位的行，解析全部错乱
        val clean = line.replace('\n', ' ').replace('\r', ' ')
        synchronized(this) {
            // 【修复】SimpleDateFormat 非线程安全，必须在同一把锁内 format，
            // 否则并发日志会抛异常或产生错乱时间戳
            val stamped = "${timeFmt.format(Date())} $level $clean"
            // 计算链式 HMAC（【第五批】复用 Mac 实例）
            val currentData = "$prevMacHex$stamped".toByteArray(Charsets.UTF_8)
            // 【v7 压温】查表 hex 编码替代 64 次 String.format（每次 format 都有解析与装箱开销）
            val mac = try {
                macInstance?.doFinal(currentData)?.let(::hexEncode)
            } catch (_: Exception) { null } ?: try {
                hmacHex(hmacKey, currentData)
            } catch (_: Exception) {
                // 密钥不可用时仅保留前面已脱敏的 Logcat，不能写空 MAC 或让日志中断业务。
                return
            }
            prevMacHex = mac // 更新链

            val chainedLine = "$stamped | MAC:$mac"

            // 【v6 补移植】错误钉住：与瘦身版行为一致，只存不带 MAC 的原始行
            if (level == 'E') {
                if (pinned.size >= PINNED_CAP) pinned.removeFirst()
                pinned.addLast(stamped)
            }

            if (buffer.size >= BUFFER_CAP) buffer.removeFirst()
            buffer.addLast(chainedLine)

            if (logFile == null) return
            pending.append(chainedLine).append('\n')
            if (pending.length > MAX_PENDING_CHARS) {
                val end = pending.indexOf("\n", pending.length / 2)
                if (end >= 0 && end < pending.lastIndex) {
                    pending.delete(0, end + 1)
                    // 像文件轮换一样只保留连续的末段，不能把缺行的中段拼回旧链。
                    rotateOnWrite = true
                }
            }
            requestFlushLocked(pending.length >= BATCH_CHARS)
        }
    }

    private fun cancelFlushLocked() {
        flushId++
        scheduledFlush?.cancel(false)
        scheduledFlush = null
        immediate = false
    }

    private fun requestFlushLocked(now: Boolean) {
        if (pending.isEmpty()) return
        if (scheduledFlush != null) {
            if (!now || immediate) return
            cancelFlushLocked()
        }
        val ticket = ++flushId
        immediate = now
        // 首条日志后最多等待 2 秒再提交。超过批量门槛或导出时提前提交。
        scheduledFlush = io.schedule({ writeBatch(ticket) }, if (now) 0L else 2L, TimeUnit.SECONDS)
    }

    private fun writeBatch(ticket: Long) {
        val f: File
        val text: String
        val rotate: Boolean
        synchronized(this) {
            if (ticket != flushId) return
            scheduledFlush = null
            immediate = false
            f = logFile ?: return
            text = pending.toString()
            pending.setLength(0)
            rotate = rotateOnWrite
            rotateOnWrite = false
        }
        try {
            if (rotate) f.writeText(text) else f.appendText(text)
            if (f.length() > FILE_MAX_BYTES) {
                val t = f.readText()
                val next = t.indexOf('\n', t.length / 2)
                if (next >= 0 && next < t.lastIndex) f.writeText(t.substring(next + 1))
            }
        } catch (_: Exception) {}
    }

    /** 立即排队，导出会在同一队列里等到前面的写入完成。 */
    @Synchronized
    fun flushNow() = requestFlushLocked(true)

    private fun loadOrCreateKey(ctx: Context): ByteArray {
        val kf = File(ctx.filesDir, ".log_hmac_key")
        if (kf.exists()) return kf.readBytes()
        val key = ByteArray(32)
        java.security.SecureRandom().nextBytes(key)
        kf.writeBytes(key)
        return key
    }

    private fun hmacHex(key: ByteArray, data: ByteArray): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return hexEncode(mac.doFinal(data))
    }

    // 【v7 压温】查表 hex：单字符表 + 两次索引，替代 String.format("%02x") 循环
    private val hexChars = "0123456789abcdef".toCharArray()
    private fun hexEncode(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        var o = 0
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            out[o++] = hexChars[v ushr 4]
            out[o++] = hexChars[v and 0x0F]
        }
        return String(out)
    }

    @Synchronized
    fun snapshot(): List<String> = buffer.toList()

    /** 【v6 补移植】钉住的错误行，供 MainActivity v3 日志页顶部显示 */
    @Synchronized
    fun pinnedSnapshot(): List<String> = pinned.toList()

    /**
     * 【日志导出】把当前日志导出为系统「下载」目录里的 txt 文件。
     * 优先导出磁盘上的完整日志（超过 200k 字节时轮换），磁盘不可用时退回内存快照。
     * 返回文件名；失败返回 null。
     * 说明：API 29+ 应用往 MediaStore.Downloads 写入不需要任何存储权限，
     * 文件管理器里直接可见、可分享。
     */
    fun exportToDownload(ctx: Context): String? {
        flushNow() // 【第五批·日志瘦身】导出前把攒批缓冲刷进磁盘
        val text = try {
            // 与 append 走同一队列，避免 flushNow 仅排队后立即读到旧文件。
            io.submit<String?> {
                val f = logFile
                if (f != null && f.exists() && f.length() > 0) f.readText() else null
            }.get(1, java.util.concurrent.TimeUnit.SECONDS) ?: snapshot().joinToString("\n")
        } catch (_: Throwable) {
            snapshot().joinToString("\n")
        }
        if (text.isBlank()) return null
        // 【2.0批修正】导出文件名随版本走，不再硬编码批次字样（1.9 批装机时认错过版本）
        val name = "白洞先锋版-log-v" + BuildConfig.VERSION_NAME + "-" +
            SimpleDateFormat("MMdd-HHmmss", Locale.US).format(Date()) + ".txt"
        return try {
            val cv = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, name)
                put(MediaStore.Downloads.MIME_TYPE, "text/plain")
            }
            val uri: Uri = ctx.contentResolver
                .insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv) ?: return null
            ctx.contentResolver.openOutputStream(uri)?.use { os ->
                os.write(text.toByteArray(Charsets.UTF_8))
            } ?: return null
            exportedUris.add(uri.toString())
            name
        } catch (t: Throwable) {
            Log.w(MASTER_TAG, "日志导出失败 ${t.javaClass.simpleName}")
            null
        }
    }

    @Synchronized
    fun clear() {
        buffer.clear()
        pinned.clear()
        // 【修复】重置链起点。否则清空后第一条日志的 MAC 仍基于已删除的旧链，
        // 链断点错位，无法自证完整性
        prevMacHex = "0000000000000000000000000000000000000000000000000000000000000000"
        cancelFlushLocked()
        pending.setLength(0)
        rotateOnWrite = false
        dupMsg = null
        dupCount = 0
        buckets.clear()
        // 【日志导出】连带清理：之前导出到系统「下载」目录的日志文件一并删除
        val ctx = appCtx
        if (ctx != null) {
            val resolver = ctx.contentResolver
            while (true) {
                val u = exportedUris.poll() ?: break
                try { resolver.delete(Uri.parse(u), null, null) } catch (_: Throwable) {}
            }
        }
        val f = logFile ?: return
        io.execute {
            try { f.writeText("") } catch (_: Throwable) {}
        }
    }

    @Synchronized
    private fun allow(tag: String, priority: Int): Boolean {
        val minute = android.os.SystemClock.elapsedRealtime() / 60_000L
        val critical = tag in CRITICAL_TAGS
        if (priority < Log.WARN && !critical &&
            !take(GLOBAL_KEY, 0, minute, GLOBAL_PER_MINUTE)) return false
        val cap = when {
            priority >= Log.WARN -> if (critical) MAX_CRITICAL_PER_MINUTE else MAX_PER_MINUTE
            priority == Log.INFO -> if (critical) MAX_CRITICAL_PER_MINUTE else MAX_I_PER_MINUTE
            else -> MAX_D_PER_MINUTE
        }
        return take(tag, priority, minute, cap)
    }

    // 丢弃摘要也需要有界。先报 1、60、120、240…，每分钟末不设闹钟。
    // 该桶下一次有日志时，若上个窗口还有未汇总的丢弃量，再补发精确总数。
    private fun take(tag: String, priority: Int, minute: Long, cap: Int): Boolean {
        val bucket = buckets.getOrPut(tag) { Array(Log.ERROR + 1) { Bucket() } }[priority]
        if (bucket.minute != minute) {
            if (bucket.skipped != bucket.lastReported) {
                reportDrops(tag, priority, bucket.skipped, true)
            }
            bucket.minute = minute
            bucket.accepted = 0
            bucket.skipped = 0L
            bucket.lastReported = 0L
            bucket.nextReport = 1L
        }
        if (bucket.accepted < cap) {
            bucket.accepted++
            return true
        }
        if (++bucket.skipped == bucket.nextReport) {
            reportDrops(tag, priority, bucket.skipped, false)
            bucket.lastReported = bucket.skipped
            bucket.nextReport = if (bucket.skipped == 1L) 60L else bucket.nextReport * 2
        }
        return false
    }

    private fun reportDrops(tag: String, priority: Int, count: Long, complete: Boolean) {
        val source = if (tag == GLOBAL_KEY) "全局 D/I" else "$tag ${levelChar(priority)}"
        val period = if (complete) "上个活跃分钟合计" else "本分钟累计"
        val line = "[$source] 日志限流，${period}跳过 $count 条"
        Log.w(MASTER_TAG, line)
        record('W', line)
    }

    fun maskDomain(domain: String): String {
        if (domain.isEmpty()) return domain
        return try {
            val digest = MessageDigest.getInstance("SHA-256").digest(domain.toByteArray(Charsets.UTF_8))
            val hex = digest.take(4).joinToString("") { String.format("%02x", it) }
            val tld = domain.substringAfterLast('.', "")
            if (tld.isEmpty()) "[d:$hex]" else "[d:$hex.$tld]"
        } catch (t: Throwable) {
            "[d:err]"
        }
    }
}
