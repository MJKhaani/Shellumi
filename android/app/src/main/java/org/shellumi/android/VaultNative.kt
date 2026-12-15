package org.shellumi.android

internal object VaultNative {
    init { System.loadLibrary("shellumi_android") }
    @JvmStatic external fun state(root: String): String
    @JvmStatic external fun epoch(): Long
    fun open(root: String, name: String, password: ByteArray, create: Boolean, expectedEpoch: Long,
        backend: AndroidCredentialBackend, selectedId: String, backup: ByteArray = ByteArray(0), publication: String = "",
        driveAccess: ByteArray = ByteArray(0), driveHistory: String = "", driveCode: String = ""): String =
        openNative(root, name, password, create, expectedEpoch, backend, selectedId, backup, publication, driveAccess, driveHistory, driveCode)
    @JvmStatic private external fun openNative(root: String, name: String, password: ByteArray, create: Boolean,
        expectedEpoch: Long, backend: AndroidCredentialBackend, selectedId: String, backup: ByteArray, publication: String,
        driveAccess: ByteArray, driveHistory: String, driveCode: String): String
    @JvmStatic external fun listDriveBackups(backend: AndroidCredentialBackend, access: ByteArray): String
    @JvmStatic external fun exportBackup(token: Long, password: ByteArray): String
    @JvmStatic external fun inventory(token: Long): String
    @JvmStatic external fun addSsh(token: Long, name: String, target: String): String
    @JvmStatic external fun mutate(token: Long, payload: String): String
    @JvmStatic external fun savePassword(token: Long, editingId: Long, name: String, username: String, password: ByteArray): String
    @JvmStatic external fun deleteIdentity(token: Long, id: Long): String
    @JvmStatic external fun connectSaved(token: Long, hostId: Long, pin: String, sftp: Boolean, passphrase: ByteArray): String
    @JvmStatic external fun inspectSshKey(armored: ByteArray): String
    @JvmStatic external fun importSshKey(token: Long, name: String, username: String, fingerprint: String, armored: ByteArray): String
    @JvmStatic external fun vaultDirectory(token: Long): String
    @JvmStatic external fun createVault(token: Long, name: String, password: ByteArray): String
    @JvmStatic external fun selectVault(token: Long, id: String): String
    @JvmStatic external fun recoveryCode(token: Long, password: ByteArray): String
    @JvmStatic external fun closeAll()
}
