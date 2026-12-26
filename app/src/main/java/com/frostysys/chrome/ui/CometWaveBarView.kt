package com.frostysys.chrome.ui

import android.animation.ArgbEvaluator
import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.util.AttributeSet
import android.view.View
import android.view.animation.LinearInterpolator
import kotlin.math.abs
import kotlin.math.sin

/**
 * Crisp 60fps dot-matrix equalizer matching the Comet live voice pill 1:1.
 * Smoothly blends between warm peach/amber (listening/thinking) and cyan-teal (speaking).
 */
class CometWaveBarView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    enum class Mode { IDLE, LISTENING, THINKING, SPEAKING }

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val cols = 14
    private val rows = 5
    private var phase = 0f
    private var currentLevel = 0.25f
    private var targetLevel = 0.25f
    private var colorMix = 1f // 0 = cyan/teal, 1 = warm peach/amber
    private var targetColorMix = 1f
    private val argb = ArgbEvaluator()
    private var animator: ValueAnimator? = null

    private val colorCyan = 0xFF6CCCE0.toInt()
    private val colorTeal = 0xFF4FB3C8.toInt()
    private val colorAmber = 0xFFE89D6C.toInt()
    private val colorGold = 0xFFF2BC8E.toInt()

    fun setMode(mode: Mode) {
        when (mode) {
            Mode.IDLE -> {
                targetLevel = 0.18f
                targetColorMix = 0.85f
            }
            Mode.LISTENING -> {
                targetLevel = 0.50f
                targetColorMix = 1.0f
            }
            Mode.THINKING -> {
                targetLevel = 0.62f
                targetColorMix = 0.90f
            }
            Mode.SPEAKING -> {
                targetLevel = 0.86f
                targetColorMix = 0.0f
            }
        }
        invalidate()
    }

    fun setAudioLevel(level: Float) {
        targetLevel = level.coerceIn(0.18f, 1.0f)
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        startAnim()
    }

    override fun onDetachedFromWindow() {
        animator?.cancel()
        animator = null
        super.onDetachedFromWindow()
    }

    private fun startAnim() {
        if (animator?.isRunning == true) return
        animator = ValueAnimator.ofFloat(0f, (Math.PI * 200).toFloat()).apply {
            duration = 60_000L
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
            addUpdateListener { anim ->
                phase = anim.animatedValue as Float
                currentLevel += (targetLevel - currentLevel) * 0.14f
                colorMix += (targetColorMix - colorMix) * 0.10f
                invalidate()
            }
            start()
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        val padX = w * 0.06f
        val padY = h * 0.18f
        val usableW = w - padX * 2f
        val usableH = h - padY * 2f
        val dx = usableW / (cols - 1).coerceAtLeast(1)
        val dy = usableH / (rows - 1).coerceAtLeast(1)
        val dotRadius = (minOf(dx, dy) * 0.28f).coerceIn(1.5f, 3.2f)
        val midRow = (rows - 1) / 2f
        val midCol = (cols - 1) / 2f

        for (c in 0 until cols) {
            val colNorm = 1f - (abs(c - midCol) / midCol.coerceAtLeast(1f))
            val env = 0.22f + 0.78f * (colNorm * colNorm)
            val w1 = (sin(phase * 1.55f + c * 0.62f) + 1f) * 0.5f
            val w2 = (sin(phase * 2.25f - c * 0.38f) + 1f) * 0.5f
            val amp = ((w1 * 0.60f + w2 * 0.40f) * currentLevel * env).coerceIn(0.06f, 1f)
            val activeRows = amp * midRow

            val warmCol = argb.evaluate(c / (cols - 1f), colorAmber, colorGold) as Int
            val coolCol = argb.evaluate(c / (cols - 1f), colorCyan, colorTeal) as Int
            val dotColor = argb.evaluate(colorMix, coolCol, warmCol) as Int

            for (r in 0 until rows) {
                val dist = abs(r - midRow)
                val lit = (1f - (dist / (activeRows + 0.55f))).coerceIn(0f, 1f)
                val alpha = (28 + lit * 227).toInt().coerceIn(24, 255)
                paint.color = (dotColor and 0x00FFFFFF) or (alpha shl 24)
                val cx = padX + c * dx
                val cy = padY + r * dy
                val rad = dotRadius * (0.72f + lit * 0.36f)
                canvas.drawCircle(cx, cy, rad, paint)
            }
        }
    }
}
