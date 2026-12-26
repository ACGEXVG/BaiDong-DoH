package com.baidongdoh.pioneer

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.view.View

/**
 * 【vc118】延迟曲线（最近约1小时）：绿=正常，红=该段触发预警；空闲段自动连线。
 * 基线/预警线不再画在本图——预警线历史由 ThresholdView 单独成图（对齐监测页双图布局）。
 * 【vc124】空闲段真正连线（用户截图实锤断线）：空闲桶（ok==0）直接跳过、不再清空
 * prevY，下一个数据点与上一个数据点跨空闲直连；同时取消 60 秒间隔上限，
 * 长空闲同样桥接——与图例「空闲段自动连线」的承诺一致。
 */
class WaveformView : View {

    constructor(context: Context) : super(context)
    constructor(context: Context, attrs: android.util.AttributeSet?) : super(context, attrs)

    companion object {
        private const val X_LABELS = 7      // 横轴时间标签数（约每 10 分钟一个）
        private const val Y_STEPS = 4       // 纵轴分 4 格（0/250/500/750/1000）
    }

    private val lineOk = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF6FBF8F.toInt(); strokeWidth = 3f; style = Paint.Style.STROKE
    }
    private val lineAlert = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFFE85B5B.toInt(); strokeWidth = 3f; style = Paint.Style.STROKE
    }
    private val grid = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF2A3440.toInt(); strokeWidth = 1f
    }
    private val axis = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF3A4653.toInt(); strokeWidth = 1f
    }
    private val label = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF8A97A5.toInt(); textSize = 24f
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        val padL = 88f
        val padB = 44f
        val padT = 16f
        val plotL = padL
        val plotR = w
        val plotT = padT
        val plotB = h - padB
        val plotH = plotB - plotT
        val plotW = plotR - plotL

        // ---- 纵轴：量程至少 1000ms，基线的 4 倍往上显示高延迟样本 ----
        val baseMs = NetWatch.baselineMsValue()
        if (plotW <= 0f || plotH <= 0f) return
        val rows = NetWatch.chartRows()
        val top = maxOf(1000L, baseMs * 4, rows.maxOfOrNull { it.avgMs } ?: 0L).toFloat()
        for (i in 0..Y_STEPS) {
            val ms = top * i / Y_STEPS
            val y = plotB - (ms / top) * plotH
            canvas.drawLine(plotL, y, plotR, y, if (i == 0) axis else grid)
            canvas.drawText("${ms.toInt()}", 8f, y + 8f, label)
        }

        if (rows.isEmpty()) {
            canvas.drawText("暂无数据（绿通跑起来后这里会出现曲线）", plotL + 8f, plotT + 34f, label)
            return
        }

        // ---- 横轴：锚定「现在往前一小时」，右缘=当前时刻 ----
        // 新数据从右边长出来、旧数据往左滑，时间标签跟着当前时刻走，一眼看出图是活的。
        val now = System.currentTimeMillis()
        val spanMs = 3600_000L
        val t0 = now - spanMs
        val fmt = java.text.SimpleDateFormat("HH:mm", java.util.Locale.US)
        for (k in 0 until X_LABELS) {
            val f = k / (X_LABELS - 1).toFloat()
            val text = fmt.format(java.util.Date(t0 + (spanMs * f).toLong()))
            val x = plotL + plotW * f
            // 最后一个标签右对齐，避免画出右边界被裁掉
            val tx = if (k == X_LABELS - 1) x - label.measureText(text)
                     else (x - 30f).coerceAtLeast(plotL - 30f)
            canvas.drawText(text, tx, h - 10f, label)
        }

        // ---- 曲线：【vc124】空闲段自动连线——空闲桶（ok==0）跳过但保留 prevY，
        // 下一个数据点跨空闲直连上一个数据点；不再设 60 秒间隔上限，长空闲同样桥接。
        // 延迟是测量值不是判定线，桥接段为两点直连（非水平延续），不伪造中间读数。
        var prevY: Float? = null
        var prevX = plotL
        for (r in rows) {
            val x = (plotL + (r.ts - t0).toDouble() / spanMs * plotW)
                .toFloat().coerceIn(plotL, plotR)
            if (r.fail > 0) canvas.drawLine(x, plotB - 14f, x, plotB, lineAlert)
            if (r.ok == 0) continue
            val y = plotB - (r.avgMs / top) * plotH
            val warn = r.verdict == NetWatch.Verdict.WARN || r.verdict == NetWatch.Verdict.ALERT
            val paint = if (warn) lineAlert else lineOk
            val p = prevY
            if (p != null) canvas.drawLine(prevX, p, x, y, paint)
            else canvas.drawPoint(x, y, paint)
            prevY = y
            prevX = x
        }
    }
}
