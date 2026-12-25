package app.ferrylight.icloud

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import uniffi.projection_probe.Vault
import uniffi.projection_probe.directSession
import uniffi.projection_probe.isolatedSession

private class DeviceVault(
    context: Context,
    private val profile: String,
    private val realmId: String,
    private val media: (ByteArray) -> Boolean,
    private val prompt: (String) -> String?,
    private val cancelled: () -> Boolean,
    private val receive: (String) -> Boolean
) : Vault {
    override fun realm(): String = realmId
    private val directory = context.filesDir.canonicalPath
    override fun uploadRoot(): String = directory
    private val prefs = context.getSharedPreferences("app.ferrylight.icloud.sessions", Context.MODE_PRIVATE)
    private val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    override fun receiveMedia(bytes: ByteArray): Boolean = runCatching { media(bytes) }.getOrDefault(false)
    override fun answer(label: String): String? = runCatching { prompt(label) }.getOrNull()
    override fun interrupted(): Boolean = runCatching { cancelled() }.getOrDefault(true)

    override fun loadSession(): String = runCatching {
        val raw = prefs.getString(profile, null) ?: return ""
        val data = Base64.decode(raw, Base64.NO_WRAP)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, keys.getKey(profile, null), GCMParameterSpec(128, data, 0, 12))
        cipher.updateAAD(profile.toByteArray())
        String(cipher.doFinal(data, 12, data.size - 12), Charsets.UTF_8)
    }.getOrDefault("!")

    override fun saveSession(data: String): Boolean = runCatching {
        val key = keys.getKey(profile, null) as? SecretKey ?: KeyGenerator.getInstance("AES", "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(profile, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
            generateKey()
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(profile.toByteArray())
        val raw = Base64.encodeToString(cipher.iv + cipher.doFinal(data.toByteArray()), Base64.NO_WRAP)
        prefs.edit().putString(profile, raw).commit()
    }.getOrDefault(false)

    override fun clearSession(): Boolean = runCatching {
        keys.deleteEntry(profile)
        prefs.edit().remove(profile).commit() && !keys.containsAlias(profile)
    }.getOrDefault(false)

    override fun deliver(data: String): Boolean = runCatching { receive(data) }.getOrDefault(false)
}

/** Synchronous API for an Android worker thread. Use a single application process per profile. */
class CloudClient private constructor(
    context: Context, private val profile: String, private val local: Pair<Int, ByteArray>?
) {
    constructor(context: Context, profile: String) : this(context, profile, null)

    private val app = context.applicationContext

    init {
        require(Regex("[A-Za-z0-9_-]{1,48}").matches(profile))
    }

    /** Return 0 on success, 1 on error, 130 on cancellation. Acknowledge only durable results. */
    fun execute(
        command: List<String>,
        media: (ByteArray) -> Boolean = { false },
        prompt: (String) -> String? = { null },
        cancelled: () -> Boolean = { false },
        receive: (String) -> Boolean
    ): Int {
        synchronized(active) { check(active.add(profile)) { "Profile busy" } }
        return try {
            val namespace = if (local == null) "icloud" else "isolated"
            val scope = local?.let { (port, ca) ->
                require(app.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_TEST_ONLY != 0)
                val hash = java.security.MessageDigest.getInstance("SHA-256").digest(ca).joinToString("") { "%02x".format(it) }
                "$hash-$port"
            } ?: "icloud"
            val vault = DeviceVault(app, "app.ferrylight.$namespace.$profile", "$scope:$profile", media, prompt, cancelled, receive)
            if (local == null) directSession(profile, command.toList(), vault).toInt()
            else isolatedSession(profile, command.toList(), vault, local.first.toUShort(), local.second).toInt()
        } finally {
            synchronized(active) { active.remove(profile) }
        }
    }

    companion object {
        /** Only disposable profiles in a test-only consumer. No URL or user credentials accepted. */
        fun isolated(context: Context, ticket: String, port: Int, certificate: ByteArray): CloudClient {
            require(context.applicationContext.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_TEST_ONLY != 0)
            require(ticket.matches(Regex("[0-9a-f]{32}")) && port in 1024..65535 && certificate.size in 1..65536)
            return CloudClient(context, ticket, port to certificate.copyOf())
        }

        private val active = mutableSetOf<String>()
    }
}
