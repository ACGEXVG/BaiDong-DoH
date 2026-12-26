package com.baidongdoh.pioneer

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.view.View

/**
 * 【vc122】建连 RTT 与 RST/失败 时间相关性（最近约1小时）：
 * 绿线=本分钟建连 RTT 均值（台账抽样），橙线=本分钟 DoH 平均耗时，
 * 底部红柱=该分钟 RST+建连失败次数（精确差分）。
 * 空闲无样本分钟水平延续上一刻值（与预警线同规则），整线连续。
 * 全局 p50/p95/p99 与被掐目标对照见图内摘要行（RttStats.summary()）。
 */
class RttView : View {

    constructor(context: Context) : super(context)
    constructor(context: Context, attrs: android.util.AttributeSet?) : super(context, attrs)

    companion object {
        private const val X_LABELS = 7
        private const val Y_STEPS = 4
    }

    private val lineRtt = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF6FBF8F.toInt(); strokeWidth = 3f; style = Paint.Style.STROKE
    }
    private val lineDoh = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFFE8B85B.toInt(); strokeWidth = 3f; style = Paint.Style.STROKE
    }
    private val barFail = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFFE85B5B.toInt(); style = Paint.Style.FILL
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
        if (plotW <= 0f || plotH <= 0f) return

        val series = RttStats.minuteSeries()
        val top = maxOf(500L, (series.maxOfOrNull { maxOf(it.meanMs, it.dohAvg) } ?: 0L) * 3 / 2).toFloat()
        for (i in 0..Y_STEPS) {
            val ms = top * i / Y_STEPS
            val y = plotB - (ms / top) * plotH
            canvas.drawLine(plotL, y, plotR, y, if (i == 0) axis else grid)
            canvas.drawText("${ms.toInt()}", 8f, y + 8f, label)
        }

        if (series.isEmpty()) {
            canvas.drawText("暂无数据（有连接活动后这里会出现曲线）", plotL + 8f, plotT + 34f, label)
            return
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

        fun xOf(min: Long): Float =
            (plotL + (min * 60_000L - t0).toDouble() / spanMs * plotW).toFloat().coerceIn(plotL, plotR)

        // ---- 底部红柱：RST+建连失败（精确差分），柱高按对数缩放封顶 ----
        val maxFail = maxOf(1L, series.maxOfOrNull { it.failN + it.rstN } ?: 1L)
        for (s in series) {
            val bad = s.failN + s.rstN
            if (bad <= 0L) continue
            val bh = (plotH * 0.25f * bad.toFloat() / maxFail).coerceAtLeast(3f)
            canvas.drawLine(xOf(s.min), plotB - bh, xOf(s.min), plotB, barFail)
        }

        // ---- 绿线：建连 RTT 均值；橙线：DoH 均值。空闲分钟水平延续，整线连续 ----
        var prevRttX = -1f; var prevRttY = -1f
        var prevDohX = -1f; var prevDohY = -1f
        for (s in series) {
            val x = xOf(s.min)
            if (s.meanMs > 0L) {
                val y = plotB - (s.meanMs / top) * plotH
                if (prevRttX >= 0f) canvas.drawLine(prevRttX, prevRttY, x, y, lineRtt)
                else canvas.drawPoint(x, y, lineRtt)
                prevRttX = x; prevRttY = y
            } else if (prevRttX >= 0f && x > prevRttX) {
                canvas.drawLine(prevRttX, prevRttY, x, prevRttY, lineRtt) // 空闲水平延续
                prevRttX = x
            }
            if (s.dohAvg > 0L) {
                val y = plotB - (s.dohAvg / top) * plotH
                if (prevDohX >= 0f) canvas.drawLine(prevDohX, prevDohY, x, y, lineDoh)
                else canvas.drawPoint(x, y, lineDoh)
                prevDohX = x; prevDohY = y
            } else if (prevDohX >= 0f && x > prevDohX) {
                canvas.drawLine(prevDohX, prevDohY, x, prevDohY, lineDoh)
                prevDohX = x
            }
        }
        // 尾段延续到右缘（当前时刻）
        if (prevRttX in 0f..plotR && plotR > prevRttX) canvas.drawLine(prevRttX, prevRttY, plotR, prevRttY, lineRtt)
        if (prevDohX in 0f..plotR && plotR > prevDohX) canvas.drawLine(prevDohX, prevDohY, plotR, prevDohY, lineDoh)

        // ---- 摘要行：全局 p50/p95/p99 + 被掐最多目标对照 + DoH 概览 ----
        val sum = RttStats.summary()
        val tw = label.measureText(sum)
        if (tw < plotW) canvas.drawText(sum, plotL + 4f, plotT + 34f, label)
    }
}
