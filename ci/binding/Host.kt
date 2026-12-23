package probe

import java.io.File
import java.security.MessageDigest
import org.json.JSONArray
import org.json.JSONObject

fun main(args: Array<String>) {
    val mode = args.single()
    if (mode == "verify" || mode == "missing") {
        verify(File("fixtures/pages.json").readText(), mode == "verify")
        return
    }
    val template = File("target/big.json").readText()
    val digest = MessageDigest.getInstance("SHA-256")
    val samples = LongArray(1000)
    repeat(1100) { i ->
        val input = template.replace("z0000", "z" + i.toString().padStart(4, '0'))
        val start = System.nanoTime()
        val out = runMode(mode, input)
        val duration = System.nanoTime() - start
        digest.update(out.toByteArray())
        if (i >= 100) samples[i - 100] = duration
    }
    val peak = File("/proc/self/status").readLines().first { it.startsWith("VmHWM:") }.split(Regex("\\s+"))[1].toLong()
    println(JSONObject().put("samples", JSONArray(samples)).put("peak_KiB", peak)
        .put("digest", digest.digest().joinToString("") { "%02x".format(it) }))
}
