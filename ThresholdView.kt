package com.baidongdoh.pioneer

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.view.View

/**
 * 【vc118】ms 阈值正常值曲线（预警线）：画出最近约一小时预警线本身的历史。
 * 线 = max(300ms, 基线×3)，基线只由成功样本喂养（最近约 600 批滚动均值）。
 * 延迟冲过这条线才算异常；线抬高 = 基本体在变差（弱网常态被如实记账，不误报）。
 * 数据来自 NetWatch.chartRows() 每批携带的 thMs，被动只读，无轮询。
 * 【vc121】空闲/无样本段沿用上一刻阈值水平延续，整线连续不再断成多截（用户截图实锤断线）。
 */
class ThresholdView : View {

    constructor(context: Context) : super(context)
    constructor(context: Context, attrs: android.util.AttributeSet?) : super(context, attrs)

    companion object {
        private const val X_LABELS = 7
        private const val Y_STEPS = 4
    }

    private val lineTh = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF6FBF8F.toInt(); strokeWidth = 3f; style = Paint.Style.STROKE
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
    private val thLabel = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF6FBF8F.toInt(); textSize = 24f
    }
    // 【vc119·标签遮挡】垫在数值标签下的图卡底色（activity_monitor.xml 图卡二背景），
    // 先盖掉穿字的线再写字，标签完整可读
    private val labelBg = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF161E28.toInt(); style = Paint.Style.FILL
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
        if (plotW <= 0f || plotH <= 0f) return

        val rows = NetWatch.chartRows()
        val ths = rows.filter { it.thMs > 0 }
        if (ths.isEmpty()) {
            for (i in 0..Y_STEPS) {
                val ms = 1000L * i / Y_STEPS
                val y = plotB - (ms.toFloat() / 1000f) * plotH
                canvas.drawLine(plotL, y, plotR, y, if (i == 0) axis else grid)
                canvas.drawText("${ms}", 8f, y + 8f, label)
            }
            val hint = if (rows.isEmpty()) "暂无数据（绿通跑起来后这里会出现曲线）"
                       else "正在积累基线样本"
            canvas.drawText(hint, plotL + 8f, plotT + 34f, label)
            return
        }

        // ---- 纵轴：量程至少 1000ms，线最高值的 1.5 倍封顶显示 ----
        val top = maxOf(1000L, (ths.maxOfOrNull { it.thMs } ?: 0L) * 3 / 2).toFloat()
        for (i in 0..Y_STEPS) {
            val ms = top * i / Y_STEPS
            val y = plotB - (ms / top) * plotH
            canvas.drawLine(plotL, y, plotR, y, if (i == 0) axis else grid)
            canvas.drawText("${ms.toInt()}", 8f, y + 8f, label)
        }

        // ---- 横轴：与延迟曲线同款时间锚定（现在往前一小时） ----
        val now = System.currentTimeMillis()
        val spanMs = 3600_000L
        val t0 = now - spanMs
        val fmt = java.text.SimpleDateFormat("HH:mm", java.util.Locale.US)
        for (k in 0 until X_LABELS) {
            val f = k / (X_LABELS - 1).toFloat()
            val text = fmt.format(java.util.Date(t0 + (spanMs * f).toLong()))
            val x = plotL + plotW * f
            val tx = if (k == X_LABELS - 1) x - label.measureText(text)
                     else (x - 30f).coerceAtLeast(plotL - 30f)
            canvas.drawText(text, tx, h - 10f, label)
        }

        // ---- 线历史：【vc121】空闲段水平延续（沿用上一刻阈值），整线连续不再断成多截 ----
        // 阈值是「判定线」不是「测量值」：没样本只说明没人过线，不代表线消失了，
        // 所以无样本段按上一刻值画水平线接到下一样本，阈值跳变处画竖直台阶。
        var prevY: Float? = null
        var prevX = plotL
        for (r in rows) {
            val x = (plotL + (r.ts - t0).toDouble() / spanMs * plotW)
                .toFloat().coerceIn(plotL, plotR)
            if (r.thMs <= 0) {
                // 【vc121】本批无阈值样本：水平延续上一刻值，不再清空 prevY 留断口
                val p = prevY
                if (p != null && x > prevX) {
                    canvas.drawLine(prevX, p, x, p, lineTh)
                    prevX = x
                }
                continue
            }
            val y = plotB - (r.thMs / top) * plotH
            val p = prevY
            if (p != null) {
                if (x > prevX) canvas.drawLine(prevX, p, x, p, lineTh) // 水平延续到本批
                if (y != p) canvas.drawLine(x, p, x, y, lineTh)        // 阈值变化竖直台阶
            } else {
                canvas.drawPoint(x, y, lineTh)
            }
            prevY = y
            prevX = x
        }
        // 【vc121】尾段延续到右缘（当前时刻），与「预警线 Nms」标签同高相接
        val tailY = prevY
        if (tailY != null && plotR > prevX) canvas.drawLine(prevX, tailY, plotR, tailY, lineTh)

        // 当前线值标注在右缘附近
        // 【vc119·标签遮挡】先在线上垫一块图卡底色再写字，线不再从「预警线300ms」
        // 中间穿过（此前被误读成 30ms）；垫片同时盖住标签附近的线段与网格。
        val cur = NetWatch.warnMsThreshold()
        if (cur > 0) {
            val y = plotB - (cur / top) * plotH
            val ty = (y - 12f).coerceAtLeast(plotT + 26f)
            val text = "预警线${cur}ms"
            val tw = thLabel.measureText(text)
            val tx = plotR - tw - 4f
            val rectTop = minOf(ty - 30f, y - 3f)
            val rectBot = maxOf(ty + 10f, y + 3f)
            canvas.drawRect(tx - 4f, rectTop, plotR, rectBot, labelBg)
            canvas.drawText(text, tx, ty, thLabel)
        }
    }
}
