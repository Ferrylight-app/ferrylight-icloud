package probe

import android.app.Activity
import android.content.Intent
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import java.io.File
import java.security.MessageDigest
import android.os.Bundle
import android.util.Log
import app.ferrylight.icloud.CloudClient
import org.json.JSONObject

class BridgeActivity : Activity() {
    private fun exercise() {
        val fixture = JSONObject(assets.open("local.json").bufferedReader().use { it.readText() })
        val profile = fixture.getString("profile")
        val client = CloudClient(this, profile)
        var accept = true
        var received = 0
        val login = listOf("login")
        val delta = listOf("delta", "PrimarySync")
        val inputs = listOf("user", "password", "code").map { fixture.getString(it) }
        fun call(args: List<String>, status: Int, stage: String, answers: List<String> = emptyList()): JSONObject {
            val input = answers.iterator()
            var output: JSONObject? = null
            val code = client.execute(args, media = { bytes ->
                received++
                val digest = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
                digest.joinToString("") { "%02x".format(it) } == fixture.getString("digest")
            }, prompt = { if (input.hasNext()) input.next() else null }) {
                output = JSONObject(it)
                accept
            }
            val reply = checkNotNull(output)
            check(code == status && reply.getString("stage") == stage)
            check(inputs.none { reply.toString().contains(it) })
            return reply
        }
        if (!intent.getBooleanExtra("again", false)) {
            check(!call(login, 130, "code", inputs.take(2)).getBoolean("codeAccepted"))
            val denied = call(login, 1, "trust", inputs)
            check(denied.getBoolean("codeAccepted") && !denied.getBoolean("authenticated"))
            call(listOf("restore"), 1, "vault")
            check(call(login, 0, "login", inputs).getBoolean("authenticated"))
            accept = false
            call(delta, 1, "delta")
            accept = true
            val changes = call(delta, 0, "delta").getJSONObject("changes")
            check(changes.getJSONObject(fixture.getString("record")).getString("tag") == fixture.getString("tag"))
        } else {
            check(!call(listOf("restore"), 1, "validate").getBoolean("authenticated"))
            check(CloudClient(this, "different").execute(listOf("restore")) { true } == 1)
            check(call(listOf("restore"), 0, "restore").getBoolean("authenticated"))
            check(call(listOf("account"), 0, "quota").getInt("used") == fixture.getInt("used"))
            val changes = call(delta, 0, "delta").getJSONObject("changes")
            check(changes.length() == 2 && changes.isNull(fixture.getString("removed")))
            val original = listOf("original", "PrimarySync", fixture.getString("master"))
            call(original + "0".repeat(64), 1, "original")
            check(received == 0)
            call(original + fixture.getString("digest"), 0, "original")
            check(received == 1)
            val record = fixture.getString("record")
            val write = listOf("favorite", "PrimarySync", record, fixture.getString("tag"))
            check(call(write, 0, "delta").getJSONObject("changes").getJSONObject(record).getBoolean("favorite"))
            call(write, 1, "records/lookup")
            check(call(listOf("local-logout"), 0, "local-logout").getString("remote") == "not-requested")
            check(!call(listOf("restore"), 1, "vault").getBoolean("authenticated"))
        }
    }

    private var report: String? = null

    private fun digest(file: File): String =
        MessageDigest.getInstance("SHA-256").digest(file.readBytes()).joinToString("") { "%02x".format(it) }

    private fun offlineResult() {
        val abi = when (System.getProperty("os.arch")) {
            "aarch64", "arm64" -> "arm64-v8a"
            "x86_64", "amd64" -> "x86_64"
            else -> error("Unsupported ABI")
        }
        val metadata = JSONObject(assets.open("build.json").bufferedReader().use { it.readText() })
        val native = digest(File(applicationInfo.nativeLibraryDir, "libprojection_probe.so"))
        check(native == metadata.getString(abi))
        val revision = metadata.getString("revision")
        val run = JSONObject()
            .put("revision", revision)
            .put("abi", abi)
            .put("aar", metadata.getString("aar"))
            .put("native", native)
            .put("apk", digest(File(applicationInfo.sourceDir)))
            .put("checks", "projection,cancel,empty-vault,interrupt,profile")
            .put("version", "0.1.0-check")
            .put("result", "PASS")
        report = run.toString()
        Log.i("AarResult", run.toString())
        runOnUiThread {
            setContentView(LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                addView(TextView(context).apply {
                    text = "Ferrylight AAR Check 0.1.0-check\nPASS · $abi\n$revision"
                    textSize = 18f
                })
                addView(Button(context).apply {
                    text = "Save JSON"
                    setOnClickListener {
                        startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                            addCategory(Intent.CATEGORY_OPENABLE)
                            type = "application/json"
                            putExtra(Intent.EXTRA_TITLE, "aar-check.json")
                        }, 10)
                    }
                })
            })
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != 10 || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        val json = report ?: return
        if (uri.scheme != "content") return
        val saved = runCatching {
            checkNotNull(contentResolver.openOutputStream(uri)).use { it.write(json.toByteArray()) }
        }
        android.widget.Toast.makeText(this, if (saved.isSuccess) "Saved" else "Save failed", 1).show()
    }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        Thread {
            val result = runCatching {
                val input = assets.open("pages.json").bufferedReader().use { it.readText() }
                verify(input, true)
                if (assets.list("")!!.contains("local.json")) {
                    exercise()
                } else {
                    // This APK has no INTERNET permission and links the release AAR.
                    val client = CloudClient(this, "isolated")
                    var cancelled = false
                    check(client.execute(listOf("login")) {
                        cancelled = !JSONObject(it).getBoolean("authenticated")
                        true
                    } == 130 && cancelled)
                    check(client.execute(listOf("restore")) { true } == 1)
                    check(client.execute(listOf("account"), cancelled = { true }) { true } == 130)
                    check(runCatching { CloudClient(this, "../outside") }.isFailure)
                    offlineResult()
                }
            }
            if (result.isFailure) runOnUiThread {
                setContentView(TextView(this).apply { text = "AAR Check failed" })
            }
            Log.i("ProjectionProbe", result.fold({ "OK" }, { "FAILED " + it.javaClass.name }))
        }.start()
    }
}
