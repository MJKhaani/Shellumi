package org.shellumi.android

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.json.JSONArray
import org.json.JSONObject

internal data class TerminalSpan(
    val text: String, val fg: Long, val bg: Long, val bold: Boolean,
    val italic: Boolean, val underline: Boolean, val strike: Boolean, val dim: Boolean
)
internal data class TerminalFrame(
    val rows: List<List<TerminalSpan>>, val history: List<List<TerminalSpan>>,
    val cursorRow: Int, val cursorCol: Int, val cursorVisible: Boolean, val cols: Int
) {
    companion object {
        fun parse(o: JSONObject): TerminalFrame {
            fun parseRows(array: JSONArray): List<List<TerminalSpan>> =
                List(array.length()) { i ->
                    val row = array.getJSONArray(i)
                    List(row.length()) { j ->
                        val s = row.getJSONObject(j)
                        TerminalSpan(s.getString("text"), s.getLong("fg"), s.getLong("bg"),
                            s.getBoolean("bold"), s.getBoolean("italic"), s.getBoolean("underline"),
                            s.getBoolean("strike"), s.getBoolean("dim"))
                    }
                }
            return TerminalFrame(parseRows(o.getJSONArray("rows")), parseRows(o.getJSONArray("history")),
                o.getInt("cursor_row"), o.getInt("cursor_col"), o.getBoolean("cursor_visible"), o.getInt("cols"))
        }
    }
}
internal data class TerminalMetrics(val cellWidthDp: Float, val lineHeightDp: Float)

@Composable
internal fun terminalMetrics(): TerminalMetrics {
    val density = LocalDensity.current
    val measurer = rememberTextMeasurer()
    val size = measurer.measure("M", style = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp)).size
    return with(density) { TerminalMetrics(size.width.toDp().value.coerceAtLeast(1f), 17.sp.toDp().value) }
}

@Composable
internal fun TerminalViewport(frame: TerminalFrame?, history: Boolean, metrics: TerminalMetrics, modifier: Modifier) {
    Box(modifier.background(Color(0xFF090F14)).padding(6.dp)) {
        if (frame == null) return@Box
        val rows = if (history) frame.history + frame.rows else frame.rows
        val h = rememberScrollState()
        val v = rememberScrollState()
        LaunchedEffect(history) { if (history) v.scrollTo(v.maxValue) else v.scrollTo(0) }
        Box(Modifier.fillMaxSize().horizontalScroll(h).verticalScroll(v)) {
            Column(Modifier.width((frame.cols * metrics.cellWidthDp + 2).dp)) {
                rows.forEach { row ->
                    val line = remember(row) {
                        buildAnnotatedString {
                            row.forEach { span ->
                                val decorations = buildList {
                                    if (span.underline) add(TextDecoration.Underline)
                                    if (span.strike) add(TextDecoration.LineThrough)
                                }
                                withStyle(SpanStyle(
                                    color = Color(span.fg.toInt()).copy(alpha = if (span.dim) 0.6f else 1f),
                                    background = Color(span.bg.toInt()),
                                    fontWeight = if (span.bold) FontWeight.Bold else FontWeight.Normal,
                                    fontStyle = if (span.italic) FontStyle.Italic else FontStyle.Normal,
                                    textDecoration = TextDecoration.combine(decorations)
                                )) { append(span.text) }
                            }
                        }
                    }
                    Text(line, fontFamily = FontFamily.Monospace, fontSize = 12.sp,
                        lineHeight = 17.sp, maxLines = 1, softWrap = false,
                        modifier = Modifier.fillMaxWidth().height(metrics.lineHeightDp.dp))
                }
            }
            if (frame.cursorVisible && !history && frame.cursorRow in frame.rows.indices && frame.cursorCol in 0 until frame.cols) {
                Canvas(Modifier.size((frame.cols * metrics.cellWidthDp + 2).dp,
                    (frame.rows.size * metrics.lineHeightDp).dp)) {
                    val x = frame.cursorCol * metrics.cellWidthDp.dp.toPx()
                    val y = frame.cursorRow * metrics.lineHeightDp.dp.toPx()
                    drawRect(Color(0xFF79E3BA).copy(alpha = 0.45f), Offset(x, y),
                        Size(metrics.cellWidthDp.dp.toPx(), metrics.lineHeightDp.dp.toPx()))
                }
            }
        }
    }
}
