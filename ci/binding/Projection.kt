package probe

import org.json.JSONArray
import org.json.JSONObject
import uniffi.projection_probe.project

private const val INVALID = """{"error":"invalid"}"""

// Independent implementation for the public page fixtures and bounded timing corpus.
private fun local(input: String): String = try {
    require(input.toByteArray().size <= 65536)
    val page = JSONObject(input)
    val status = page.getInt("status")
    if (status != 200) {
        val error = when (status) {
            401, 421 -> "expired"
            429, in 500..599 -> "retry"
            in 100..599 -> "denied"
            else -> "invalid"
        }
        """{"error":"$error"}"""
    } else {
        val zone = JSONObject.quote(page.getString("zone"))
        val records = page.getJSONArray("records")
        val masters = HashMap<String, Boolean>()
        val assets = ArrayList<JSONObject>()
        for (i in 0 until records.length()) {
            val row = records.getJSONObject(i)
            val id = row.getString("recordName")
            when (row.getString("recordType")) {
                "CPLMaster" -> {
                    val type = row.getJSONObject("fields").optJSONObject("resOriginalVidComplFileType")
                    require(masters.put(id, type != null && !type.isNull("value")) == null)
                }
                "CPLAsset" -> assets.add(row)
                else -> error("record")
            }
        }
        val rank = if (page.isNull("cursor")) 0 else page.getString("cursor").split(':')[1].toInt()
        val end = Math.addExact(rank, assets.size)
        val marker = if (page.isNull("continuationMarker")) "" else page.getString("continuationMarker")
        val cursor = when {
            marker.isNotBlank() -> JSONObject.quote("c:$end:$marker")
            assets.isEmpty() -> "null"
            else -> JSONObject.quote("r:$end")
        }
        val items = assets.filterNot { it.optBoolean("deleted") }.joinToString(",") {
            val ref = it.getJSONObject("fields").getJSONObject("masterRef").getJSONObject("value")
            val live = masters.getValue(ref.getString("recordName"))
            val id = JSONObject.quote(it.getString("recordName"))
            """{"id":$id,"live":$live,"zone":$zone}"""
        }
        """{"items":[$items],"next":$cursor}"""
    }
} catch (_: Exception) {
    INVALID
}

private fun dispatch(input: String, enabled: Boolean = false, native: (String) -> String = ::project): String {
    if (!enabled) return local(input)
    return try {
        native(input)
    } catch (_: LinkageError) {
        local(input)
    } catch (_: RuntimeException) {
        local(input)
    }
}

private fun canonical(value: Any): String = when (value) {
    is JSONArray -> (0 until value.length()).joinToString(",", "[", "]") { canonical(value.get(it)) }
    is JSONObject -> value.keys().asSequence().toList().sorted().joinToString(",", "{", "}") {
        JSONObject.quote(it) + ":" + canonical(value.get(it))
    }
    is String -> JSONObject.quote(value)
    else -> value.toString()
}

fun verify(data: String, available: Boolean) {
    val cases = JSONArray(data)
    check(cases.length() == 12)
    var calls = 0
    for (i in 0 until cases.length()) {
        val row = cases.getJSONObject(i)
        val input = row.getJSONObject("input").toString()
        val expected = canonical(row.getJSONObject("expected"))
        fun matches(value: String) = check(canonical(JSONObject(value)) == expected) { "case $i" }
        matches(dispatch(input, native = { throw AssertionError("disabled") }))
        matches(dispatch(input, true) { error("injected") })
        matches(dispatch(input, true) { throw UnsatisfiedLinkError() })
        matches(dispatch(input, true))
        if (available) {
            matches(project(input))
            calls++
        }
    }
    if (available) {
        check(calls == 12 && project("{") == INVALID && project("x".repeat(65537)) == INVALID)
    } else {
        check(runCatching { project("{}") }.exceptionOrNull() is LinkageError)
    }
}

fun runMode(mode: String, input: String): String = when (mode) {
    "kotlin" -> local(input)
    "binding" -> project(input)
    "echo" -> uniffi.projection_probe.echo(input)
    "ping" -> uniffi.projection_probe.ping().toString()
    else -> error("unknown mode")
}
