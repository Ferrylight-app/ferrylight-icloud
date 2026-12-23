package test.projection;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.webkit.*;
import java.io.*;
import java.util.Collections;

public final class Probe extends Activity {
    private static final String ORIGIN = "https://ui.invalid";

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        WebView view = new WebView(this);
        setContentView(view);
        view.getSettings().setJavaScriptEnabled(true);
        view.getSettings().setAllowFileAccess(false);
        view.getSettings().setAllowContentAccess(false);
        view.setWebViewClient(new WebViewClient() {
            @Override public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest request) {
                String url = request.getUrl().toString();
                boolean html = url.equals(ORIGIN + "/");
                boolean allow = url.equals("https://data.invalid/allow");
                try {
                    if (html || allow || url.equals("https://data.invalid/deny")) {
                        WebResourceResponse response = new WebResourceResponse(
                            html ? "text/html" : "application/json", "UTF-8",
                            getAssets().open(html ? "index.html" : "projection.json"));
                        if (allow) response.setResponseHeaders(Collections.singletonMap("Access-Control-Allow-Origin", ORIGIN));
                        return response;
                    }
                } catch (IOException ignored) {
                    Log.e("FixtureProbe", "ASSET_ERROR");
                }
                return new WebResourceResponse("text/plain", "UTF-8", 403, "Denied",
                    Collections.emptyMap(), new ByteArrayInputStream(new byte[0]));
            }
        });
        view.setWebChromeClient(new WebChromeClient() {
            @Override public boolean onConsoleMessage(ConsoleMessage message) {
                switch (message.message()) {
                    case "CACHE_READY":
                        view.getSettings().setBlockNetworkLoads(true);
                        view.setNetworkAvailable(false);
                        break;
                    case "OFFLINE_OK":
                    case "PROBE_FAILED":
                        Log.i("FixtureProbe", message.message());
                        break;
                }
                return true;
            }
        });
        view.loadUrl(ORIGIN + "/");
    }
}
