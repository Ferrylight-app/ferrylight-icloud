package probe

import android.app.Activity
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject
import uniffi.projection_probe.Vault
import uniffi.projection_probe.directSession

private class DeviceVault(activity: Activity, private val profile: String) : Vault {
    private val prefs = activity.getSharedPreferences("probe", Activity.MODE_PRIVATE)
    private val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    var reply: JSONObject? = null
    var accept = true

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

    override fun deliver(data: String): Boolean {
        reply = JSONObject(data)
        return accept
    }
}

class BridgeActivity : Activity() {
    private fun exercise() {
        val fixture = JSONObject(assets.open("local.json").bufferedReader().use { it.readText() })
        val profile = fixture.getString("profile")
        val store = DeviceVault(this, profile)
        val login = listOf("login")
        val delta = listOf("delta", "PrimarySync")
        val inputs = listOf("user", "password", "code").map { fixture.getString(it) }
        fun call(args: List<String>, status: Int, stage: String, answers: List<String> = emptyList()): JSONObject {
            store.reply = null
            val code = directSession(fixture.getInt("port").toUShort(), fixture.getString("ca"), profile, args, answers, store)
            val reply = checkNotNull(store.reply)
            check(code.toInt() == status && reply.getString("stage") == stage)
            check(inputs.none { reply.toString().contains(it) })
            return reply
        }
        if (!intent.getBooleanExtra("again", false)) {
            check(!call(login, 130, "code", inputs.take(2)).getBoolean("codeAccepted"))
            val denied = call(login, 1, "trust", inputs)
            check(denied.getBoolean("codeAccepted") && !denied.getBoolean("authenticated"))
            check(store.loadSession().isEmpty())
            check(call(login, 0, "login", inputs).getBoolean("authenticated"))
            store.accept = false
            call(delta, 1, "delta")
            store.accept = true
            val changes = call(delta, 0, "delta").getJSONObject("changes")
            check(changes.getJSONObject(fixture.getString("record")).getString("tag") == fixture.getString("tag"))
        } else {
            check(call(listOf("restore"), 0, "restore").getBoolean("authenticated"))
            check(call(listOf("account"), 0, "quota").getInt("used") == fixture.getInt("used"))
            val changes = call(delta, 0, "delta").getJSONObject("changes")
            check(changes.length() == 2 && changes.isNull(fixture.getString("removed")))
            check(call(listOf("local-logout"), 0, "local-logout").getString("remote") == "not-requested")
            check(!call(listOf("restore"), 1, "vault").getBoolean("authenticated"))
        }
    }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        Thread {
            val result = runCatching {
                val input = assets.open("pages.json").bufferedReader().use { it.readText() }
                verify(input, true)
                exercise()
            }
            Log.i("ProjectionProbe", result.fold({ "OK" }, { "FAILED " + it.javaClass.name }))
        }.start()
    }
}
