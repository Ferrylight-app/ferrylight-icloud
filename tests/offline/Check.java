package org.ferrylight.lab.offline;

import android.app.Activity;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.ScrollView;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

public final class Check extends Activity {
    private static native boolean runCore();

    private static native long baseNs();
    private static native long candidateNs();
    private static final java.util.concurrent.atomic.AtomicBoolean busy =
        new java.util.concurrent.atomic.AtomicBoolean();

    private static int peak() throws Exception {
        try (BufferedReader in = new BufferedReader(new java.io.FileReader("/proc/self/status"))) {
            String line;
            while ((line = in.readLine()) != null) {
                if (line.startsWith("VmHWM:")) return Integer.parseInt(line.trim().split("\\s+")[1]);
            }
        }
        throw new IllegalStateException();
    }

    private static String benchmark(String revision, String abi) throws Exception {
        System.loadLibrary("timer_base");
        System.loadLibrary("timer_current");
        org.json.JSONArray series = new org.json.JSONArray();
        for (int s = 0; s < 3; s++) {
            org.json.JSONArray runs = new org.json.JSONArray();
            for (int phase = 0; phase < 3; phase++) {
                for (int pair = 0; pair < 6; pair++) {
                    for (int side = 0; side < 2; side++) {
                        boolean candidate = phase > 0 && (pair + s + side) % 2 == 1;
                        org.json.JSONArray raw = new org.json.JSONArray();
                        for (int n = -50; n < 200; n++) {
                            long ns = candidate ? candidateNs() : baseNs();
                            if (ns <= 0) throw new IllegalStateException();
                            if (n >= 0) raw.put(ns);
                        }
                        runs.put(new org.json.JSONArray().put(candidate ? "B" : "A").put(raw));
                    }
                }
            }
            series.put(runs);
        }
        return new org.json.JSONObject()
            .put("version", 1).put("revision", revision).put("abi", abi)
            .put("base", "781d0d9e6de5c9c14fc67b740839247524f35e2a")
            .put("warmup", 50).put("samples", 200).put("series", series).put("peakKiB", peak()).toString();
    }

    private void measure(android.widget.Button button, String revision, String abi, boolean capture) {
        if (!busy.compareAndSet(false, true)) return;
        button.setEnabled(false);
        button.setText("Measuring three series…");
        new Thread(() -> {
            try {
                String raw = benchmark(revision, abi);
                if (capture) {
                    java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
                    try (java.util.zip.GZIPOutputStream gzip = new java.util.zip.GZIPOutputStream(bytes)) {
                        gzip.write(raw.getBytes(StandardCharsets.US_ASCII));
                    }
                    String encoded = android.util.Base64.encodeToString(bytes.toByteArray(), android.util.Base64.NO_WRAP);
                    for (int i = 0; i < encoded.length(); i += 2400) {
                        Log.i("OfflineTiming", "part" + (i / 2400) + "=" +
                            encoded.substring(i, Math.min(i + 2400, encoded.length())));
                    }
                    Log.i("OfflineTiming", "end");
                }
                runOnUiThread(() -> {
                    button.setText("Copy benchmark JSON for budget.py");
                    button.setEnabled(true);
                    button.setOnClickListener(v -> {
                        android.content.ClipboardManager cb = getSystemService(android.content.ClipboardManager.class);
                        cb.setPrimaryClip(android.content.ClipData.newPlainText("Offline timing", raw));
                        button.setText("Copied · evaluate with budget.py");
                    });
                });
            } catch (Throwable ignored) {
                runOnUiThread(() -> button.setText("Measurement failed"));
            } finally {
                busy.set(false);
            }
        }).start();
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        String revision = "unknown";
        String result = "FAIL";
        String phase = "initial";
        try (BufferedReader input = new BufferedReader(new InputStreamReader(
                getAssets().open("REVISION"),StandardCharsets.US_ASCII))) {
            String id = input.readLine();
            if (!id.matches("[0-9a-f]{40}")) throw new IllegalStateException();
            revision = id;
            System.loadLibrary("offline");
            if (!runCore()) throw new IllegalStateException();
            SharedPreferences prefs = getSharedPreferences("check",MODE_PRIVATE);
            if (revision.equals(prefs.getString("revision",""))) phase = "reopened";
            if (!prefs.edit().putString("revision",revision).commit()) throw new IllegalStateException();
            result = "PASS";
        } catch (Throwable ignored) {
            result = "FAIL";
        }
        String abi = Build.SUPPORTED_ABIS[0].equals("arm64-v8a") ? "arm64-v8a" : "x86_64";
        String report = "{\"version\":\"0.1.0-check\",\"revision\":\"" + revision
            + "\",\"abi\":\"" + abi + "\",\"phase\":\"" + phase + "\",\"result\":\"" + result + "\"}";
        Log.i("OfflineCheck",report);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int padding = (int) (24 * getResources().getDisplayMetrics().density);
        layout.setPadding(padding,padding,padding,padding);
        TextView heading = new TextView(this);
        heading.setText("Ferrylight Offline Check\n" + result);
        heading.setTextSize(26);
        layout.addView(heading);
        TextView text = new TextView(this);
        text.setText("\nSynthetic library, Live Photos, integrity and session checks.\n\n"
            + "Close the app and reopen to check persistence. Select only the result below to copy it.\n");
        text.setTextSize(17);
        layout.addView(text);
        TextView output = new TextView(this);
        output.setText(report);
        output.setTextIsSelectable(true);
        output.setTextSize(16);
        layout.addView(output);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(layout);
        setContentView(scroll);
        if (result.equals("PASS")) {
            android.widget.Button button = new android.widget.Button(this);
            button.setText("Run offline benchmark");
            final String sha = revision;
            button.setOnClickListener(v -> measure(button, sha, abi, false));
            layout.addView(button);
            if (getIntent().getBooleanExtra("timing", false)) measure(button, sha, abi, true);
        }
    }
}
