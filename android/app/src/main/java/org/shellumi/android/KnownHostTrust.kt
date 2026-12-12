package org.shellumi.android

import org.json.JSONObject
import java.security.MessageDigest
import java.util.Locale

/** Device-local known hosts, scoped by vault and canonical address/port, not by login. */
internal class KnownHostTrust(private val backend: AndroidCredentialBackend, vaultId: String) {
    private val service = "shellumi-known-hosts-v1:" + vaultId.ifEmpty { "legacy-local" }

    fun endpoint(target: String): String {
        val parsed = JSONObject(NativeBridge.validate(target))
        require(parsed.optBoolean("ok"))
        val data = parsed.getJSONObject("data")
        return endpointKey(data.getString("host"), data.getInt("port"))
    }

    fun read(endpoint: String): String? {
        val bytes = backend.getSecret(service, endpoint) ?: return null
        try {
            val pin = bytes.toString(Charsets.UTF_8)
            check(validFingerprint(pin))
            return pin
        } finally { bytes.fill(0) }
    }

    /** First-use only: never replace a different trusted key implicitly. */
    fun accept(endpoint: String, fingerprint: String) = synchronized(lock) {
        require(validFingerprint(fingerprint))
        val old = read(endpoint)
        check(old == null || old == fingerprint)
        if (old == null) backend.setSecret(service, endpoint, fingerprint.toByteArray(Charsets.UTF_8))
    }

    fun forget(endpoint: String, expected: String) = synchronized(lock) {
        check(read(endpoint) == expected)
        check(backend.deleteSecret(service, endpoint))
    }

    companion object {
        private val lock = Any()
        fun endpointKey(host: String, port: Int): String {
            require(host.isNotBlank() && port in 1..65535)
            val normalized = host.removePrefix("[").removeSuffix("]").lowercase(Locale.ROOT)
            // Fixed-length account, even for IPv6 and maximum-length DNS names.
            return MessageDigest.getInstance("SHA-256")
                .digest("$normalized:$port".toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it.toInt() and 255) }
        }
        fun validFingerprint(value: String): Boolean =
            value.matches(Regex("SHA256:[A-Za-z0-9+/]{43}"))
    }
}
