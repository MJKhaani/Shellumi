package org.shellumi.android

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.text.InputType
import android.view.GestureDetector
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.View
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import android.view.inputmethod.InputMethodManager
import kotlin.math.roundToInt

/** The screen itself is the editor. No local command line or local echo. */
internal class InteractiveTerminalView(context: Context) : View(context) {
    var onText: (String) -> Boolean = { false }
    var onKey: (String, Int) -> Boolean = { _, _ -> false }
    var onResize: (Int, Int) -> Unit = { _, _ -> }
    var onPaste: (String?) -> Unit = {}
    private var frame: TerminalFrame? = null
    private var connected = false
    private var generation = 0
    private var fontSp = 13f
    private val density = resources.displayMetrics.density
    private val inset = 4f * density
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private var cellWidth = 1f
    private var lineHeight = 1f
    private var baseline = 1f
    private var historyOffset = 0f
    private var lastSize: Pair<Int, Int>? = null
    private val resizeTask = Runnable { reportSize() }

    private val gestures = GestureDetector(context, object : GestureDetector.SimpleOnGestureListener() {
        override fun onDown(e: MotionEvent) = true
        override fun onSingleTapUp(e: MotionEvent): Boolean {
            performClick()
            return true
        }
        override fun onScroll(e1: MotionEvent?, e2: MotionEvent, distanceX: Float, distanceY: Float): Boolean {
            if (!scale.isInProgress) {
                historyOffset = (historyOffset - distanceY / lineHeight)
                    .coerceIn(0f, (frame?.history?.size ?: 0).toFloat())
                invalidate()
            }
            return true
        }
    })
    private val scale = ScaleGestureDetector(context, object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
        override fun onScale(detector: ScaleGestureDetector): Boolean {
            fontSp = (fontSp * detector.scaleFactor).coerceIn(8f, 28f)
            updateMetrics()
            scheduleResize()
            invalidate()
            return true
        }
    })

    init {
        isFocusable = true
        isFocusableInTouchMode = true
        isClickable = true
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_YES
        contentDescription = "Remote terminal. Tap to type; drag to scroll; pinch to change font size."
        updateMetrics()
    }

    private fun updateMetrics() {
        paint.typeface = Typeface.MONOSPACE
        paint.textSize = fontSp * resources.displayMetrics.scaledDensity
        cellWidth = paint.measureText("M").coerceAtLeast(1f)
        val fm = paint.fontMetrics
        lineHeight = (fm.descent - fm.ascent + 2f * density).coerceAtLeast(1f)
        baseline = -fm.ascent + density
    }

    fun update(next: TerminalFrame?, ready: Boolean) {
        if (frame != next) {
            frame = next
            historyOffset = historyOffset.coerceAtMost((next?.history?.size ?: 0).toFloat())
            invalidate()
        }
        if (connected != ready) {
            connected = ready
            generation++
            lastSize = null
            if (!ready) {
                removeCallbacks(resizeTask)
                inputManager().hideSoftInputFromWindow(windowToken, 0)
                clearFocus()
            } else scheduleResize()
        }
    }

    fun showKeyboard() {
        if (!connected) return
        requestFocus()
        inputManager().showSoftInput(this, InputMethodManager.SHOW_IMPLICIT)
    }

    fun live() {
        historyOffset = 0f
        invalidate()
    }

    override fun performClick(): Boolean {
        super.performClick()
        showKeyboard()
        return true
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        scale.onTouchEvent(event)
        gestures.onTouchEvent(event)
        return true
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        scheduleResize()
    }

    private fun scheduleResize() {
        removeCallbacks(resizeTask)
        if (connected) postDelayed(resizeTask, 100)
    }

    private fun reportSize() {
        if (!connected || width <= 0 || height <= 0) return
        val cols = ((width - 2 * inset) / cellWidth).toInt().coerceIn(20, 200)
        val rows = ((height - 2 * inset) / lineHeight).toInt().coerceIn(5, 100)
        val size = cols to rows
        if (size != lastSize) {
            lastSize = size
            onResize(cols, rows)
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        canvas.drawColor(0xff090f14.toInt())
        val current = frame ?: return
        val allRows = current.history + current.rows
        val visible = ((height - inset * 2) / lineHeight).toInt().coerceAtLeast(1)
        val end = (allRows.size - historyOffset.roundToInt()).coerceIn(0, allRows.size)
        val start = (end - visible).coerceAtLeast(0)
        // Keep the live screen anchored to the first active row when the viewport has extra room.
        val first = if (historyOffset < 0.5f) maxOf(start, current.history.size) else start
        canvas.save()
        canvas.clipRect(inset, inset, width - inset, height - inset)
        for (index in first until end) {
            val y = inset + (index - first) * lineHeight
            var x = inset
            for (span in allRows[index]) {
                paint.typeface = Typeface.MONOSPACE
                paint.isFakeBoldText = false
                paint.textSkewX = 0f
                paint.isUnderlineText = false
                paint.isStrikeThruText = false
                val runWidth = paint.measureText(span.text)
                paint.color = span.bg.toInt()
                canvas.drawRect(x, y, x + runWidth, y + lineHeight, paint)
                paint.color = span.fg.toInt()
                if (span.dim) paint.alpha = 153
                paint.isFakeBoldText = span.bold
                paint.textSkewX = if (span.italic) -0.25f else 0f
                paint.isUnderlineText = span.underline
                paint.isStrikeThruText = span.strike
                canvas.drawText(span.text, x, y + baseline, paint)
                x += runWidth
            }
        }
        val cursor = current.history.size + current.cursorRow
        if (historyOffset < 0.5f && current.cursorVisible && cursor in first until end && current.cursorCol in 0 until current.cols) {
            paint.color = 0x9979e3ba.toInt()
            val x = inset + current.cursorCol * cellWidth
            val y = inset + (cursor - first) * lineHeight
            canvas.drawRect(x, y, x + cellWidth, y + lineHeight, paint)
        }
        canvas.restore()
    }

    private fun inputManager() = context.getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager

    override fun onCheckIsTextEditor() = connected

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection? {
        if (!connected) return null
        outAttrs.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        outAttrs.imeOptions = EditorInfo.IME_ACTION_NONE or EditorInfo.IME_FLAG_NO_EXTRACT_UI or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        outAttrs.initialSelStart = 0
        outAttrs.initialSelEnd = 0
        val token = ++generation
        return object : BaseInputConnection(this, true) {
            private fun active() = connected && token == generation && isAttachedToWindow
            private fun clear() { editable?.clear(); editable?.clearSpans() }
            override fun setComposingText(text: CharSequence?, newCursorPosition: Int): Boolean {
                if (!active() || text == null || text.length > 2048) return false
                return super.setComposingText(text, newCursorPosition)
            }
            override fun commitText(text: CharSequence?, newCursorPosition: Int): Boolean {
                if (!active() || text == null) return false
                clear()
                return submitText(text.toString())
            }
            override fun finishComposingText(): Boolean {
                if (!active()) { clear(); return false }
                val pending = editable?.toString().orEmpty()
                clear()
                return pending.isEmpty() || submitText(pending)
            }
            override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean {
                if (!active() || beforeLength !in 0..64 || afterLength !in 0..64) return false
                if (!editable.isNullOrEmpty()) return super.deleteSurroundingText(beforeLength, afterLength)
                repeat(beforeLength) { if (!submitKey("backspace", 0)) return false }
                repeat(afterLength) { if (!submitKey("delete", 0)) return false }
                return true
            }
            override fun deleteSurroundingTextInCodePoints(beforeLength: Int, afterLength: Int): Boolean =
                if (!editable.isNullOrEmpty()) super.deleteSurroundingTextInCodePoints(beforeLength, afterLength)
                else deleteSurroundingText(beforeLength, afterLength)
            override fun sendKeyEvent(event: KeyEvent): Boolean =
                active() && (event.action != KeyEvent.ACTION_DOWN || handleKey(event))
            override fun performEditorAction(actionCode: Int): Boolean = active() && submitKey("enter", 0)
            override fun performContextMenuAction(id: Int): Boolean {
                if (!active()) return false
                if (id == android.R.id.paste || id == android.R.id.pasteAsPlainText) {
                    onPaste(null)
                    return true
                }
                return false
            }
            override fun closeConnection() { clear(); super.closeConnection() }
        }
    }

    private fun submitText(text: String): Boolean {
        if (!connected) return false
        live()
        if (text == "\n" || text == "\r") return onKey("enter", 0)
        if (text == "\t") return onKey("tab", 0)
        if (text.any { it.isISOControl() } || text.toByteArray().size > 8192) {
            onPaste(text)
            return true
        }
        return text.isEmpty() || onText(text)
    }

    private fun submitKey(name: String, mods: Int): Boolean {
        if (!connected) return false
        live()
        return onKey(name, mods)
    }

    private fun handleKey(event: KeyEvent): Boolean {
        if (!connected) return false
        val mods = (if (event.isCtrlPressed) 1 else 0) or (if (event.isAltPressed) 2 else 0)
        if (event.isCtrlPressed && event.isShiftPressed && event.keyCode == KeyEvent.KEYCODE_V) {
            onPaste(null)
            return true
        }
        val name = when (event.keyCode) {
            KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_NUMPAD_ENTER -> "enter"
            KeyEvent.KEYCODE_DEL -> "backspace"
            KeyEvent.KEYCODE_FORWARD_DEL -> "delete"
            KeyEvent.KEYCODE_TAB -> "tab"
            KeyEvent.KEYCODE_ESCAPE -> "esc"
            KeyEvent.KEYCODE_DPAD_UP -> "up"
            KeyEvent.KEYCODE_DPAD_DOWN -> "down"
            KeyEvent.KEYCODE_DPAD_LEFT -> "left"
            KeyEvent.KEYCODE_DPAD_RIGHT -> "right"
            KeyEvent.KEYCODE_MOVE_HOME -> "home"
            KeyEvent.KEYCODE_MOVE_END -> "end"
            KeyEvent.KEYCODE_PAGE_UP -> "pgup"
            KeyEvent.KEYCODE_PAGE_DOWN -> "pgdn"
            KeyEvent.KEYCODE_F1 -> "f1"
            KeyEvent.KEYCODE_F2 -> "f2"
            KeyEvent.KEYCODE_F3 -> "f3"
            KeyEvent.KEYCODE_F4 -> "f4"
            else -> null
        }
        if (name != null) { submitKey(name, mods); return true }
        val code = event.getUnicodeChar(event.metaState and (KeyEvent.META_CTRL_MASK or KeyEvent.META_ALT_MASK).inv())
        if (code <= 0 || !Character.isValidCodePoint(code)) return false
        val text = String(Character.toChars(code))
        if (mods != 0 && code <= 127) submitKey(text, mods) else submitText(text)
        return true
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean =
        handleKey(event) || super.onKeyDown(keyCode, event)

    override fun onDetachedFromWindow() {
        generation++
        removeCallbacks(resizeTask)
        inputManager().hideSoftInputFromWindow(windowToken, 0)
        super.onDetachedFromWindow()
    }
}
