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

    public static final class BaseMemory extends Memory {}
    public static final class CurrentMemory extends Memory {}

    public abstract static class Memory extends android.app.Service {
        @Override public android.os.IBinder onBind(android.content.Intent intent) { return null; }

        @Override public int onStartCommand(android.content.Intent intent, int flags, int id) {
            android.os.ResultReceiver result = intent.getParcelableExtra("receiver");
            boolean current = this instanceof CurrentMemory;
            new Thread(() -> {
                Bundle reply = new Bundle();
                try {
                    reply.putInt("before", peak());
                    System.loadLibrary(current ? "timer_current" : "timer_base");
                    for (int i = 0; i < 250; i++) {
                        if ((current ? candidateNs() : baseNs()) <= 0) throw new IllegalStateException();
                    }
                    reply.putInt("after", peak());
                    result.send(android.os.Process.myPid(), reply);
                } catch (Throwable ignored) {
                    result.send(-1, reply);
                } finally {
                    stopSelf(id);
                }
            }).start();
            return START_NOT_STICKY;
        }
    }

    private static org.json.JSONObject memory(android.content.Context context, Class<?> service, java.util.Set<Integer> seen) throws Exception {
        java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(1);
        int[] values = new int[3];
        android.os.ResultReceiver receiver = new android.os.ResultReceiver(null) {
            @Override protected void onReceiveResult(int pid, Bundle data) {
                values[0] = pid;
                values[1] = data.getInt("before");
                values[2] = data.getInt("after");
                latch.countDown();
            }
        };
        context.startService(new android.content.Intent(context, service).putExtra("receiver", receiver));
        if (!latch.await(15, java.util.concurrent.TimeUnit.SECONDS) || values[0] <= 0 ||
            !seen.add(values[0]) || values[1] <= 0 || values[2] < values[1]) throw new IllegalStateException();
        return new org.json.JSONObject().put("beforeKiB", values[1]).put("peakKiB", values[2]).put("calls", 250);
    }

    private String export;
    private android.widget.Button save;

    @Override protected void onActivityResult(int request, int code, android.content.Intent data) {
        super.onActivityResult(request, code, data);
        if (request != 21 || code != RESULT_OK || data == null || save == null || export == null) return;
        android.net.Uri uri = data.getData();
        if (uri == null || !"content".equals(uri.getScheme())) return;
        save.setEnabled(false);
        new Thread(() -> {
            try (java.io.OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
                if (out == null) throw new java.io.IOException();
                out.write(export.getBytes(StandardCharsets.US_ASCII));
            } catch (Exception ignored) {
                runOnUiThread(() -> { save.setText("Save failed · retry"); save.setEnabled(true); });
                return;
            }
            runOnUiThread(() -> { save.setText("Saved · export again"); save.setEnabled(true); });
        }).start();
    }

    public static String benchmark(android.content.Context context, String revision, String abi) throws Exception {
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
        java.util.Set<Integer> seen = new java.util.HashSet<>();
        seen.add(android.os.Process.myPid());
        org.json.JSONObject memory = new org.json.JSONObject().put("A", memory(context, BaseMemory.class, seen))
            .put("B", memory(context, CurrentMemory.class, seen));
        return new org.json.JSONObject().put("memory", memory)
            .put("version", 2).put("revision", revision).put("abi", abi)
            .put("base", "781d0d9e6de5c9c14fc67b740839247524f35e2a")
            .put("warmup", 50).put("samples", 200).put("series", series).put("peakKiB", peak()).toString();
    }

    private void measure(android.widget.Button button, String revision, String abi, boolean capture) {
        if (!busy.compareAndSet(false, true)) return;
        button.setEnabled(false);
        button.setText("Measuring three series…");
        new Thread(() -> {
            try {
                String raw = benchmark(this, revision, abi);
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
                    export = raw;
                    save.setVisibility(android.view.View.VISIBLE);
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

    // Activity recreation must not act as a second cold process launch.
    private static String processReport;
    private static String processRevision;
    private static String processResult;
    private static boolean automaticTiming;
    private static boolean recreating;

    private static String abi() {
        return Build.SUPPORTED_ABIS[0].equals("arm64-v8a") ? "arm64-v8a" : "x86_64";
    }

    private void checkProcess() {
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
        String abi = abi();
        String report = "{\"version\":\"0.1.0-check\",\"revision\":\"" + revision
            + "\",\"abi\":\"" + abi + "\",\"phase\":\"" + phase + "\",\"result\":\"" + result + "\"}";
        processReport = report;
        processRevision = revision;
        processResult = result;
        String launch = getIntent().getStringExtra("launch");
        if (launch != null && launch.matches("[a-f0-9]{32}")) {
            Log.i("OfflineCheck",report.substring(0,report.length()-1)
                + ",\"launch\":\"" + launch + "\",\"pid\":" + android.os.Process.myPid() + "}");
        }
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        if (processReport == null) checkProcess();
        String report = processReport;
        String revision = processRevision;
        String result = processResult;
        String abi = abi();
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
        if (getIntent().getBooleanExtra("recreate", false)) {
            if (!recreating) {
                recreating = true;
                scroll.post(this::recreate);
            } else {
                Log.i("OfflineRecreated","ready");
            }
        }
        if (result.equals("PASS")) {
            android.widget.Button button = new android.widget.Button(this);
            button.setText("Run offline benchmark");
            final String sha = revision;
            button.setOnClickListener(v -> measure(button, sha, abi, false));
            layout.addView(button);
            save = new android.widget.Button(this);
            save.setText("Save all series as JSON");
            save.setVisibility(android.view.View.GONE);
            save.setOnClickListener(v -> {
                android.content.Intent intent = new android.content.Intent(android.content.Intent.ACTION_CREATE_DOCUMENT)
                    .addCategory(android.content.Intent.CATEGORY_OPENABLE).setType("application/json")
                    .putExtra(android.content.Intent.EXTRA_LOCAL_ONLY, true)
                    .putExtra(android.content.Intent.EXTRA_TITLE, "report.json");
                try {
                    startActivityForResult(intent, 21);
                } catch (android.content.ActivityNotFoundException ignored) {
                    save.setText("Use Copy benchmark JSON");
                }
            });
            layout.addView(save);
            if (getIntent().getBooleanExtra("timing", false) && !automaticTiming) {
                automaticTiming = true;
                measure(button, sha, abi, true);
            }
        }
    }
}
