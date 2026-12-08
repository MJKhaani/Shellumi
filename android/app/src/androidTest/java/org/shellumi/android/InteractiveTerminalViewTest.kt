package org.shellumi.android

import android.view.KeyEvent
import android.view.inputmethod.EditorInfo
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class InteractiveTerminalViewTest {
    @Test fun directInputCompositionBackspaceAndSessionFence() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val view = InteractiveTerminalView(activity)
                activity.setContentView(view)
                val text = mutableListOf<String>()
                val keys = mutableListOf<Pair<String, Int>>()
                val pastes = mutableListOf<String?>()
                view.onText = { text.add(it); true }
                view.onKey = { key, mods -> keys.add(key to mods); true }
                view.onPaste = { pastes.add(it) }
                view.update(null, true)
                view.requestFocus()
                val input = checkNotNull(view.onCreateInputConnection(EditorInfo()))
                assertTrue(input.commitText("l", 1))
                assertTrue(input.commitText("s", 1))
                assertTrue(input.commitText(" ", 1))
                assertTrue(input.setComposingText("e", 1))
                assertTrue(input.setComposingText("é", 1))
                assertEquals(listOf("l", "s", " "), text)
                assertTrue(input.commitText("é", 1))
                assertTrue(input.deleteSurroundingText(1, 0))
                assertTrue(input.commitText("\n", 1))
                assertTrue(input.sendKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_DPAD_UP)))
                assertTrue(input.commitText("echo a\necho b", 1))
                assertEquals(listOf("l", "s", " ", "é"), text)
                assertEquals(listOf("backspace" to 0, "enter" to 0, "up" to 0), keys)
                assertEquals(listOf("echo a\necho b"), pastes)
                view.update(null, false)
                assertFalse(input.commitText("stale", 1))
                assertEquals(4, text.size)
                input.closeConnection()
            }
        }
    }
}
