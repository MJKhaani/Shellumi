package org.shellumi.android

internal object VaultNative {
    init { System.loadLibrary("shellumi_android") }
    @JvmStatic external fun state(root: String): String
    @JvmStatic external fun epoch(): Long
    @JvmStatic external fun open(root: String, name: String, password: ByteArray, create: Boolean, expectedEpoch: Long): String
    @JvmStatic external fun inventory(token: Long): String
    @JvmStatic external fun addSsh(token: Long, name: String, target: String): String
    @JvmStatic external fun mutate(token: Long, payload: String): String
    @JvmStatic external fun closeAll()
}
