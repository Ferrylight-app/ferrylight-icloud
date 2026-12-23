package probe

import android.app.Activity
import android.os.Bundle
import android.util.Log

class BridgeActivity : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        Thread {
            val result = runCatching {
                val input = assets.open("pages.json").bufferedReader().use { it.readText() }
                verify(input, true)
            }
            Log.i("ProjectionProbe", result.fold({ "OK" }, { "FAILED " + it.javaClass.name }))
        }.start()
    }
}
