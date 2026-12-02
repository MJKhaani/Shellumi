package org.shellumi.android

internal object NativeBridge {
    init { System.loadLibrary("shellumi_android") }
    @JvmStatic external fun validate(target: String): String
    @JvmStatic external fun start(target: String, pin: String, password: ByteArray, privateKey: ByteArray, cols: Int, rows: Int): Boolean
    @JvmStatic external fun snapshot(): String
    @JvmStatic external fun send(data: ByteArray): Boolean
    @JvmStatic external fun key(name: String, modifiers: Int): Boolean
    @JvmStatic external fun paste(data: ByteArray): Boolean
    @JvmStatic external fun resize(cols: Int, rows: Int): Boolean
    @JvmStatic external fun stop()
}
