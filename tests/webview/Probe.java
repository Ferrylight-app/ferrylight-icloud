package test.projection;

import android.app.Activity;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.os.Bundle;
import android.util.Log;
import android.webkit.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import org.json.JSONObject;

// No script engine or bridge. A denied stylesheet would turn the page red if CORS failed.
public final class Probe extends Activity {
    private static final String ORIGIN = "https://ui.invalid";
    private volatile boolean allowed;
    private volatile boolean denied;
    private boolean offline;

    private void verify(WebView view) {
        Bitmap frame = Bitmap.createBitmap(view.getWidth(), view.getHeight(), Bitmap.Config.ARGB_8888);
        view.draw(new Canvas(frame));
        int color = frame.getPixel(frame.getWidth()/2, frame.getHeight()/2);
        frame.recycle();
        if (color != Color.GREEN || !allowed || !denied || view.getSettings().getJavaScriptEnabled()) {
            Log.e("FixtureProbe", "PROBE_FAILED " + color + " " + allowed + " " + denied);
            return;
        }
        if (!offline) {
            Log.i("FixtureProbe","CACHE_READY");
        } else if (deleteFile("page") && !getFileStreamPath("page").exists()) {
            Log.i("FixtureProbe","OFFLINE_OK");
        } else {
            Log.e("FixtureProbe","CLEAR_FAILED");
        }
    }

    private boolean projection() throws Exception {
        try (InputStream input = offline ? openFileInput("page") : getAssets().open("projection.json")) {
            byte[] data = new byte[8192];
            int len = 0;
            while (len < data.length) {
                int count = input.read(data, len, data.length - len);
                if (count < 0) break;
                len += count;
            }
            if (len == 0 || len == data.length) return false;
            JSONObject value = new JSONObject(new String(data, 0, len, StandardCharsets.UTF_8));
            if (!"Ridge".equals(value.getJSONArray("items").getJSONObject(0).getString("id"))
                    || !"r:5".equals(value.getString("next"))) return false;
            if (!offline) {
                try (FileOutputStream stream = openFileOutput("page", MODE_PRIVATE)) {
                    stream.write(data, 0, len);
                    stream.getFD().sync();
                }
            }
            return true;
        }
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        offline = getIntent().getBooleanExtra("offline", false);
        WebView view = new WebView(this);
        setContentView(view);
        view.getSettings().setAllowFileAccess(false);
        view.getSettings().setAllowContentAccess(false);
        view.getSettings().setCacheMode(WebSettings.LOAD_NO_CACHE);
        view.setNetworkAvailable(!offline);
        view.setWebViewClient(new WebViewClient() {
            @Override public void onPageFinished(WebView v, String url) {
                if (!url.equals(ORIGIN + "/")) return;
                v.postVisualStateCallback(1, new WebView.VisualStateCallback() {
                    @Override public void onComplete(long id) { verify(v); }
                });
            }

            @Override public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest request) {
                String url = request.getUrl().toString();
                try {
                    if (url.equals(ORIGIN + "/")) {
                        return new WebResourceResponse("text/html", "UTF-8", getAssets().open("index.html"));
                    }
                    boolean allow = url.equals("https://data.invalid/allow");
                    if (allow || url.equals("https://data.invalid/deny")) {
                        if (allow) allowed = projection();
                        else denied = true;
                        String css = "html { background:" + (allow ? "#0f0" : "#f00") + " !important }";
                        WebResourceResponse response = new WebResourceResponse("text/css", "UTF-8",
                            new ByteArrayInputStream(css.getBytes(StandardCharsets.US_ASCII)));
                        if (allow) response.setResponseHeaders(Collections.singletonMap("Access-Control-Allow-Origin", ORIGIN));
                        return response;
                    }
                } catch (Exception ignored) {
                    Log.e("FixtureProbe", "ASSET_ERROR");
                }
                return new WebResourceResponse("text/plain", "UTF-8", 403, "Denied",
                    Collections.emptyMap(), new ByteArrayInputStream(new byte[0]));
            }
        });
        view.loadUrl(ORIGIN + "/");
    }
}
