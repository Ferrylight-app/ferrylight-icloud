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
    }
}
