package probe

import android.app.Activity
import android.app.Service
import android.os.Binder
import android.os.ResultReceiver
import android.os.Process
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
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

// Registered only by the disposable test-only application. No paths or modes
// other than the fixed one-way channels are accepted from the shell.
class HarnessFiles : android.content.ContentProvider() {
    override fun onCreate() = true
    override fun getType(uri: android.net.Uri) = "application/octet-stream"
    override fun query(uri: android.net.Uri, projection: Array<out String>?, selection: String?,
                       selectionArgs: Array<out String>?, sortOrder: String?): android.database.Cursor? = null
    override fun insert(uri: android.net.Uri, values: android.content.ContentValues?): android.net.Uri? = null
    override fun delete(uri: android.net.Uri, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun update(uri: android.net.Uri, values: android.content.ContentValues?,
                        selection: String?, selectionArgs: Array<out String>?) = 0
    override fun openFile(uri: android.net.Uri, mode: String): android.os.ParcelFileDescriptor {
        check(Binder.getCallingUid() == 2000)
        val app = checkNotNull(context)
        // The shell can confirm a completed write without reading inputs or their hashes.
        val verify = when (uri.path) {
            "/verify-local.json" -> "local.json"
            "/verify-new.jpg" -> "new.jpg"
            "/verify-peer.pem" -> "peer.pem"
            else -> null
        }
        if (verify != null) {
            require(mode == "r")
            val bytes = File(app.filesDir, verify).readBytes()
            val hash = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
            check(app.assets.open("inputs.sha256").bufferedReader().use { it.readLines() }.contains("$hash  $verify"))
            val (reader, writer) = android.os.ParcelFileDescriptor.createPipe()
            android.os.ParcelFileDescriptor.AutoCloseOutputStream(writer).use { it.write("VERIFIED".toByteArray()) }
            return reader
        }
        val file = when (uri.path) {
            "/local.json" -> File(app.filesDir, "local.json")
            "/new.jpg" -> File(app.filesDir, "new.jpg")
            "/peer.pem" -> File(app.filesDir, "peer.pem")
            "/initial.json" -> File(app.filesDir, "initial.json")
            "/reopened.json" -> File(app.filesDir, "reopened.json")
            "/resumed.json" -> File(app.filesDir, "resumed.json")
            "/received.bin" -> File(app.filesDir, "received.bin")
            else -> throw java.io.FileNotFoundException()
        }
        val flags = if (file.name in setOf("local.json", "new.jpg", "peer.pem")) {
            require(mode == "w")
            check(file.createNewFile())
            android.os.ParcelFileDescriptor.MODE_WRITE_ONLY
        } else {
            require(mode == "r")
            android.os.ParcelFileDescriptor.MODE_READ_ONLY
        }
        return android.os.ParcelFileDescriptor.open(file, flags)
    }
}

class BridgeActivity : Activity() {
    private fun exercise() {
        val pins = assets.open("inputs.sha256").bufferedReader().use { it.readLines() }
        val names = listOf("local.json", "peer.pem", "new.jpg")
        check(pins == names.map { name -> "${digest(File(filesDir, name))}  $name" })
        val fixture = JSONObject(File(filesDir, "local.json").readText())
        val build = JSONObject(assets.open("build.json").bufferedReader().use { it.readText() })
        val trace = org.json.JSONArray()
        val loginStates = org.json.JSONArray()
        val keyStore = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val profile = fixture.getString("profile")
        fun isolated(id: String) = CloudClient.isolated(this, id, fixture.getInt("port"), File(filesDir, "peer.pem").readBytes())
        val client = isolated(profile)
        // Bypass the high-level factory. No callback other than realm may
        // run with the public vault, another profile or another trust root.
        val cert = File(filesDir, "peer.pem")
        val port = fixture.getInt("port")
        val realm = "${digest(cert)}-$port:$profile"
        var accessed = false
        fun wrongVault(scope: String) = object : uniffi.projection_probe.Vault {
            override fun realm() = scope
            override fun uploadRoot() = "".also { accessed = true }
            override fun interrupted() = true.also { accessed = true }
            override fun loadSession() = "!".also { accessed = true }
            override fun saveSession(data: String) = false.also { accessed = true }
            override fun clearSession() = false.also { accessed = true }
            override fun receiveMedia(bytes: ByteArray) = false.also { accessed = true }
            override fun deliver(data: String) = false.also { accessed = true }
            override fun answer(label: String): String? { accessed = true; return null }
        }
        for (command in listOf("login", "restore", "local-logout")) {
            for (scope in listOf("icloud:$profile", realm + "0", "0".repeat(64) + "-$port:$profile")) {
                check(uniffi.projection_probe.isolatedSession(
                    profile, listOf(command), wrongVault(scope), port.toUShort(), cert.readBytes()
                ).toInt() == 1 && !accessed)
            }
            check(uniffi.projection_probe.directSession(profile, listOf(command), wrongVault(realm)).toInt() == 1 && !accessed)
        }
        val alias = "app.ferrylight.isolated.$profile"
        val outputFile = File(filesDir, "received.bin")
        val phase = when {
            intent.getBooleanExtra("last", false) -> "resumed"
            intent.getBooleanExtra("again", false) -> "reopened"
            else -> "initial"
        }
        check(keyStore.containsAlias(alias) == (phase != "initial"))
        var interrupt = false
        var interrupted = false
        var accept = true
        var received = 0
        val login = listOf("login")
        val delta = listOf("delta", "PrimarySync")
        val inputs = listOf("$profile@example.invalid", "fixture-$profile", "123456")
        fun call(args: List<String>, status: Int, stage: String, answers: List<String> = emptyList()): JSONObject {
            val input = answers.iterator()
            var output: JSONObject? = null
            val code = client.execute(args, media = { bytes ->
                received++
                val digest = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
                check(digest.joinToString("") { "%02x".format(it) } == fixture.getString("digest"))
                if (interrupt) interrupted = true else {
                    check(outputFile.createNewFile())
                    outputFile.writeBytes(bytes)
                }
                true
            }, cancelled = { interrupted }, prompt = { if (input.hasNext()) input.next() else null }) {
                output = JSONObject(it)
                accept
            }
            val reply = checkNotNull(output)
            check(code == status && reply.getString("stage") == stage)
            check(inputs.none { reply.toString().contains(it) })
            if (args.first() in listOf("login", "restore", "local-logout")) {
                loginStates.put(org.json.JSONArray().put(reply.getBoolean("codeAccepted"))
                    .put(reply.getBoolean("authenticated")).put(keyStore.containsAlias(alias)))
            }
            trace.put("${args.first()}:$code:$stage")
            return reply
        }
        val original = listOf("original", "PrimarySync", fixture.getString("master"))
        if (phase == "initial") {
            call(login, 130, "vault", listOf("other@example.invalid"))
            check(!call(login, 130, "code", inputs.take(2)).getBoolean("codeAccepted"))
            val denied = call(login, 1, "trust", inputs)
            check(denied.getBoolean("codeAccepted") && !denied.getBoolean("authenticated"))
            call(listOf("restore"), 1, "vault")
            check(!keyStore.containsAlias(alias))
            check(call(login, 0, "login", inputs).getBoolean("authenticated"))
            accept = false
            call(delta, 1, "delta")
            accept = true
            val changes = call(delta, 0, "delta").getJSONObject("changes")
            check(changes.getJSONObject(fixture.getString("record")).getString("tag") == fixture.getString("tag"))
        } else if (phase == "reopened") {
            check(!call(listOf("restore"), 1, "validate").getBoolean("authenticated"))
            check(isolated("0".repeat(32)).execute(listOf("restore")) { JSONObject(it).getString("stage") == "vault" } == 1)
            check(!keyStore.containsAlias("app.ferrylight.icloud.$profile"))
            check(!call(listOf("restore"), 1, "validate").getBoolean("authenticated"))
            check(call(listOf("restore"), 0, "restore").getBoolean("authenticated"))
            check(call(listOf("account"), 0, "quota").getInt("used") == fixture.getInt("used"))
            val changes = call(delta, 0, "delta").getJSONObject("changes")
            check(changes.length() == 2 && changes.isNull(fixture.getString("removed")))
            call(original + "0".repeat(64), 1, "original")
            check(received == 0)
            interrupt = true
            call(original + fixture.getString("digest"), 130, "original")
            check(received == 1 && interrupted && !outputFile.exists())
        } else {
            check(!outputFile.exists())
            call(original + fixture.getString("digest") + "--ranges", 0, "original")
            check(received == 1)
            val record = fixture.getString("record")
            val write = listOf("favorite", "PrimarySync", record, fixture.getString("tag"))
            val upload = listOf("upload", "PrimarySync", fixture.getString("group"), "new.jpg", fixture.getString("uploaded"))
            repeat(2) {
                val result = call(upload, 0, "readback")
                check(result.getString("master") == fixture.getString("master") && result.getString("asset") == fixture.getString("asset"))
                check(result.getLong("bytes") == fixture.getLong("size"))
            }
            call(write, 1, "records/modify")
            check(call(write, 0, "delta").getJSONObject("changes").getJSONObject(record).getBoolean("favorite"))
            call(write, 1, "records/lookup")
            check(call(listOf("local-logout"), 0, "local-logout").getString("remote") == "not-requested")
            check(!call(listOf("restore"), 1, "vault").getBoolean("authenticated"))
        }
        val keys = keyStore.containsAlias(alias)
        check(keys == (phase != "resumed"))
        val maps = File("/proc/self/maps").readLines()
        fun library(name: String): String {
            val file = File(applicationInfo.nativeLibraryDir, name).canonicalFile
            val mappings = maps.filter { it.endsWith("/$name") && it.split(Regex("\\s+"))[1].contains("x") }
            check(mappings.isNotEmpty() && mappings.all { File(it.substringAfterLast(" ")).canonicalFile == file })
            return digest(file)
        }
        val observation = JSONObject().put("nonce", fixture.getString("nonce")).put("pid", Process.myPid())
            .put("loginStates", loginStates).put("phase", phase).put("trace", trace).put("keystore", keys)
            .put("native", library("libprojection_probe.so")).put("jna", library("libjnidispatch.so"))
            .put("apk", digest(File(applicationInfo.sourceDir))).put("aar", build.getString("aar"))
            .put("media", if (outputFile.exists()) digest(outputFile) else "")
            .put("source", digest(File(filesDir, "new.jpg"))).put("received", received)
        File(filesDir, "$phase.json").writeText(observation.toString())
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
        val ticket = java.util.UUID.randomUUID().toString()
        val phases = org.json.JSONArray()
        for (phase in listOf("initial", "reopened")) {
            val latch = CountDownLatch(1)
            var reply: Bundle? = null
            val receiver = object : ResultReceiver(null) {
                override fun onReceiveResult(code: Int, data: Bundle) {
                    if (code == 1) reply = data
                    latch.countDown()
                }
            }
            startService(Intent(this, ProbeProcess::class.java)
                .putExtra("receiver", receiver).putExtra("ticket", ticket).putExtra("phase", phase))
            check(latch.await(30, TimeUnit.SECONDS))
            val response = checkNotNull(reply)
            val lifetime = checkNotNull(response.getBinder("lifetime"))
            repeat(100) { if (lifetime.pingBinder()) Thread.sleep(25) }
            check(!lifetime.pingBinder() && response.getString("phase") == phase)
            phases.put(JSONObject().put("phase", phase).put("result", "PASS"))
            Thread.sleep(500)
        }
        val measurements = JSONObject(org.ferrylight.lab.offline.Check.benchmark(this, revision, abi))
        val run = JSONObject()
            .put("api", android.os.Build.VERSION.SDK_INT)
            .put("pageBytes", android.system.Os.sysconf(android.system.OsConstants._SC_PAGESIZE))
            .put("phases", phases)
            .put("timing", measurements)
            .put("revision", revision)
            .put("abi", abi)
            .put("aar", metadata.getString("aar"))
            .put("native", native)
            .put("apk", digest(File(applicationInfo.sourceDir)))
            .put("checks", "projection,cancel,empty-vault,interrupt,profile")
            .put("version", "0.1.0-check")
            .put("result", "PASS")
        report = run.toString()
        if (abi == "x86_64" && intent.getBooleanExtra("capture", false)) {
            val bytes = java.io.ByteArrayOutputStream()
            java.util.zip.GZIPOutputStream(bytes).use { it.write(run.toString().toByteArray()) }
            android.util.Base64.encodeToString(bytes.toByteArray(), android.util.Base64.NO_WRAP)
                .chunked(2400).forEachIndexed { index, chunk -> Log.i("AarResult", "part$index=$chunk") }
            Log.i("AarResult", "end")
        }
        runOnUiThread {
            setContentView(LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                addView(TextView(context).apply {
                    text = "Ferrylight AAR Check 0.1.0-check\nAAR PASS · $abi · initial + reopened\n$revision"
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
        setContentView(TextView(this).apply { text = "Checking AAR and measuring three series. Keep this screen open." })
        Thread {
            val result = runCatching {
                val input = assets.open("pages.json").bufferedReader().use { it.readText() }
                verify(input, true)
                if (packageName == "probe.bridge") {
                    exercise()
                } else {
                    offlineResult()
                }
            }
            if (result.isFailure) runOnUiThread {
                setContentView(TextView(this).apply { text = "AAR Check failed" })
            }
            Log.i("ProjectionProbe", result.fold({ "OK" }, { "FAILED " + it.javaClass.name + " at " + it.stackTrace.firstOrNull { f -> f.className.startsWith("probe.") }?.lineNumber }))
        }.start()
    }
}

// Only this unexported, dedicated service process exits. The UI, memory
// probes and Gallery never share its PID. No process ID enters the report.
class ProbeProcess : Service() {
    override fun onBind(intent: Intent?) = null
    override fun onStartCommand(intent: Intent, flags: Int, startId: Int): Int {
        val receiver = checkNotNull(intent.getParcelableExtra<ResultReceiver>("receiver"))
        val ticket = checkNotNull(intent.getStringExtra("ticket"))
        val phase = checkNotNull(intent.getStringExtra("phase"))
        Thread {
            val result = runCatching {
                val prefs = getSharedPreferences("phase", MODE_PRIVATE)
                if (phase == "reopened") check(prefs.getString("ticket", null) == ticket)
                verify(assets.open("pages.json").bufferedReader().use { it.readText() }, true)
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
                check(prefs.edit().putString("ticket", ticket).commit())
            }
            result.exceptionOrNull()?.let { e -> Log.i("ProjectionProbe", "Service error at " + e.stackTrace.firstOrNull { f -> f.className.startsWith("probe.") }?.lineNumber) }
            val lifetime = Binder()
            receiver.send(if (result.isSuccess) 1 else 0, Bundle().apply {
                putBinder("lifetime", lifetime)
                putString("phase", phase)
            })
            stopSelf(startId)
            Thread.sleep(250)
            Process.killProcess(Process.myPid())
        }.start()
        return START_NOT_STICKY
    }
}
