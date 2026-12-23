package probe

import java.io.File
import java.lang.management.ManagementFactory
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
    if (System.getProperty("probe.trace")=="true") {
        trace(mode, template, digest)
        return
    }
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

// Separate JVMs only. These observations include timer overhead and never
// substitute for the uninstrumented comparison.
private fun trace(mode: String, template: String, digest: MessageDigest) {
    val threads = ManagementFactory.getThreadMXBean()
    val compiler = ManagementFactory.getCompilationMXBean()
    val collectors = ManagementFactory.getGarbageCollectorMXBeans()
    check(threads.isThreadCpuTimeEnabled && compiler.isCompilationTimeMonitoringSupported)
    val raw = Array(1000) { LongArray(4) }
    repeat(1100) { i ->
        val input = template.replace("z0000", "z" + i.toString().padStart(4, '0'))
        val gc = collectors.sumOf { it.collectionCount }
        val compiled = compiler.totalCompilationTime
        val cpu = threads.currentThreadCpuTime
        val start = System.nanoTime()
        val out = runMode(mode, input)
        val wall = System.nanoTime() - start
        val used = threads.currentThreadCpuTime - cpu
        val jit = compiler.totalCompilationTime - compiled
        val collections = collectors.sumOf { it.collectionCount } - gc
        digest.update(out.toByteArray())
        if (i >= 100) raw[i - 100] = longArrayOf(wall, used, jit, collections)
    }
    println(JSONObject().put("trace", JSONArray(raw))
        .put("digest", digest.digest().joinToString("") { "%02x".format(it) }))
}
