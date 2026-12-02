package org.shellumi.android

internal object NativeBridge {
    init { System.loadLibrary("shellumi_android") }
    @JvmStatic external fun validate(target: String): String
    @JvmStatic external fun start(target: String, pin: String, password: ByteArray, privateKey: ByteArray, sftp: Boolean, cols: Int, rows: Int): Long
    @JvmStatic external fun snapshot(id: Long, includeFrame: Boolean): String
    @JvmStatic external fun send(id: Long, data: ByteArray): Boolean
    @JvmStatic external fun key(id: Long, name: String, modifiers: Int): Boolean
    @JvmStatic external fun paste(id: Long, data: ByteArray): Boolean
    @JvmStatic external fun resize(id: Long, cols: Int, rows: Int): Boolean
    @JvmStatic external fun browse(id: Long, path: String, preview: Boolean): Boolean
    @JvmStatic external fun download(id: Long, path: String): Boolean
    @JvmStatic external fun takeDownload(id: Long, token: Long): ByteArray?
    @JvmStatic external fun upload(id: Long, directory: String, name: String, nonce: String, bytes: ByteArray): Boolean
    @JvmStatic external fun stop(id: Long)
    @JvmStatic external fun stopAll()
}
