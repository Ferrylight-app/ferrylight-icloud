package probe

import java.io.File
import java.lang.management.ManagementFactory
import java.security.MessageDigest
import org.json.JSONArray
import org.json.JSONObject

fun main(args: Array<String>) {
    val extended = args.size == 2 && args[1] == "--paired"
    val mode = if (extended) args[0] else args.single()
    if (mode == "verify" || mode == "missing") {
        verify(File("fixtures/pages.json").readText(), mode == "verify")
        return
    }
    val template = File("target/big.json").readText()
    val digest = MessageDigest.getInstance("SHA-256")
    if (System.getProperty("probe.scheduling", "") in setOf("true","control")) return scheduling(mode, template)
    if (System.getProperty("probe.trace")=="true") {
        trace(mode, template, digest)
        return
    }
    val factor = if (extended) 5 else 1
    val samples = LongArray(1000 * factor)
    repeat(1100 * factor) { i ->
        val input = template.replace("z0000", "z" + i.toString().padStart(4, '0'))
        val start = System.nanoTime()
        val out = runMode(mode, input)
        val duration = System.nanoTime() - start
        digest.update(out.toByteArray())
        if (i >= 100 * factor) samples[i - 100 * factor] = duration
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

// A separate diagnostic JVM repeats the entire input stream. Reading schedstat
// brackets the timer, so run-queue delay can also include probe overhead.
private fun scheduling(mode: String, template: String) {
    val stat = File("/proc/thread-self/schedstat")
    val observe = System.getProperty("probe.scheduling") == "true"
    fun waitNs() = if (!observe) 0L else stat.readText().trim().split(Regex("\\s+"))[1].toLong()
    val passes = JSONArray()
    repeat(2) { pass ->
        val raw = Array(1000) { LongArray(2) }
        val digest = MessageDigest.getInstance("SHA-256")
        repeat(1100) { i ->
            val input = template.replace("z0000", "z" + i.toString().padStart(4, '0'))
            val before = waitNs()
            val start = System.nanoTime()
            val out = runMode(mode, input)
            val wall = System.nanoTime() - start
            val wait = waitNs() - before
            digest.update(out.toByteArray())
            if (i >= 100) raw[i - 100] = longArrayOf(wall, wait)
        }
        passes.put(JSONObject().put("warmup", 100 + pass * 1100).put("samples", JSONArray(raw))
            .put("digest", digest.digest().joinToString("") { "%02x".format(it) }))
    }
    println(JSONObject().put("passes", passes).put("instrumented", observe))
}
