package test.projection;

import android.app.Activity;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.net.ssl.*;

// Disposable fixture. No account data or endpoint can be supplied by an Intent.
public final class SessionProbe extends Activity {
    static { System.loadLibrary("session"); }
    private static native boolean mustClear(long expires, long now, int status);
    private SharedPreferences prefs;
    private KeyStore keys;
    private SSLContext tls;

    private static void require(boolean value) {
        if (!value) throw new IllegalStateException();
    }

    private HttpsURLConnection connect(String path) throws Exception {
        URL url = new URL("https://127.0.0.1:17988/" + path);
        HttpsURLConnection connection = (HttpsURLConnection) url.openConnection(Proxy.NO_PROXY);
        connection.setSSLSocketFactory(tls.getSocketFactory());
        connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(5000);
        connection.setReadTimeout(5000);
        return connection;
    }

    private void save(String owner, boolean expired) throws Exception {
        HttpsURLConnection connection = connect("issue/" + owner);
        String token;
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(connection.getInputStream(), StandardCharsets.US_ASCII))) {
            token = reader.readLine();
            require(token.matches("[a-f0-9]{48}"));
        } finally { connection.disconnect(); }
        KeyGenerator generator = KeyGenerator.getInstance("AES", "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(owner, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, generator.generateKey());
        cipher.updateAAD(owner.getBytes(StandardCharsets.US_ASCII));
        long until = expired ? 0 : System.currentTimeMillis()/1000 + 300;
        byte[] ciphertext = cipher.doFinal((until + " " + token).getBytes(StandardCharsets.US_ASCII));
        require(cipher.getIV().length == 12);
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        data.write(cipher.getIV());
        data.write(ciphertext);
        require(prefs.edit().putString(owner, Base64.encodeToString(data.toByteArray(), Base64.NO_WRAP)).commit());
    }

    private void clear(String owner) throws Exception {
        keys.deleteEntry(owner);
        require(prefs.edit().remove(owner).commit());
    }

    private int validate(String owner) throws Exception {
        if (!prefs.contains(owner)) {
            require(!keys.containsAlias(owner));
            return -1;
        }
        byte[] data = Base64.decode(prefs.getString(owner,""), Base64.NO_WRAP);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, keys.getKey(owner,null), new GCMParameterSpec(128, Arrays.copyOf(data,12)));
        cipher.updateAAD(owner.getBytes(StandardCharsets.US_ASCII));
        String[] parts = new String(cipher.doFinal(data,12,data.length-12), StandardCharsets.US_ASCII).split(" ");
        long expires = Long.parseLong(parts[0]);
        int status = 0;
        if (!mustClear(expires,System.currentTimeMillis()/1000,0)) {
            HttpsURLConnection connection = connect("check/" + owner);
            connection.setRequestProperty("Authorization","Bearer " + parts[1]);
            try { status = connection.getResponseCode(); } finally { connection.disconnect(); }
        }
        if (mustClear(expires,System.currentTimeMillis()/1000,status)) clear(owner);
        return status;
    }

    private void exercise(int step) throws Exception {
        prefs = getSharedPreferences("vault",MODE_PRIVATE);
        keys = KeyStore.getInstance("AndroidKeyStore");
        keys.load(null);
        KeyStore roots = KeyStore.getInstance(KeyStore.getDefaultType());
        roots.load(null,null);
        try (InputStream input = getAssets().open("loopback.pem")) {
            roots.setCertificateEntry("localhost", CertificateFactory.getInstance("X.509").generateCertificate(input));
        }
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(roots);
        tls = SSLContext.getInstance("TLS");
        tls.init(null,factory.getTrustManagers(),null);
        switch (step) {
            case 1:
                save("alpha",false);
                save("beta",false);
                require(validate("alpha")==200 && validate("beta")==200);
                break;
            case 2:
                require(validate("alpha")==503 && validate("beta")==200);
                break;
            case 3:
                require(validate("alpha")==200 && validate("alpha")==421 && validate("beta")==200);
                break;
            case 4:
                require(validate("alpha")==-1);
                save("alpha",true);
                require(validate("alpha")==0 && validate("alpha")==-1 && validate("beta")==200);
                break;
            case 5:
                save("alpha",false);
                require(validate("alpha")==200);
                clear("alpha");
                require(validate("beta")==200);
                break;
            case 6:
                require(validate("alpha")==-1 && validate("beta")==200);
                clear("beta");
                break;
            default: throw new IllegalStateException();
        }
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        int step = getIntent().getIntExtra("step",0);
        new Thread(() -> {
            try { exercise(step); Log.i("VaultProbe","SUCCESS " + step); }
            catch (Throwable problem) { Log.e("VaultProbe","ERROR " + problem.getClass().getSimpleName()); }
        }).start();
    }
}
