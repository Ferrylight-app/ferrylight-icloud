package org.ferrylight.icloud

import java.nio.file.Path
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

/** Linux/JVM adapter for an installed CLI. Sessions remain in the native client's vault. */
class Ferrylight(private val bin: Path, private val profile: String, private val testCa: Path? = null) {
    init {
        require(bin.isAbsolute && profile.matches(Regex("[a-z][a-z0-9_-]{0,63}")))
        require(testCa == null || testCa.isAbsolute)
    }

    fun libraries(): List<String> = invoke("--list-libraries").lines().filter(String::isNotEmpty)

    /** Returns the native JSON array of visible items. */
    fun snapshot(library: String, recent: Int): String {
        require(recent > 0)
        return invoke("--library", library, "--recent", recent.toString())
    }

    /** Download a single original to a dedicated private directory. Returns JSON filenames. */
    fun download(library: String, id: String, directory: Path): String {
        require(directory.isAbsolute)
        return invoke("--library", library, "--download", id, "--directory", directory.toString())
    }

    private fun invoke(vararg args: String): String {
        val command = mutableListOf(bin.resolve("ferrylight-cloud").toString(), "-u", profile)
        if (testCa != null) command.addAll(listOf("--test-ca", testCa.toString()))
        command.addAll(args)
        val process = ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        val limit = 8 * 1024 * 1024
        try {
            process.outputStream.close()
            val read = FutureTask { process.inputStream.use { it.readNBytes(limit + 1) } }
            Thread(read, "ferrylight-output").apply { isDaemon = true }.start()
            val bytes = read.get(310, TimeUnit.SECONDS)
            check(bytes.size <= limit) { "Output limit" }
            check(process.waitFor(5, TimeUnit.SECONDS) && process.exitValue() == 0) { "Cloud request failed" }
            return String(bytes, Charsets.UTF_8).trimEnd()
        } finally {
            if (process.isAlive) {
                process.descendants().forEach { it.destroyForcibly() }
                process.destroyForcibly()
            }
        }
    }
}
