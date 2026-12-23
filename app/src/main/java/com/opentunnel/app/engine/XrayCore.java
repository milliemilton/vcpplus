package com.opentunnel.app.engine;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;

import go.Seq;
import libv2ray.Libv2ray;

/**
 * One-time initialisation of the Xray-core native environment (libv2ray / AndroidLibXrayLite).
 *
 * Xray-core v26.x validates the XUDP base key environment variable
 * ({@code xray.xudp.basekey}) with Go's {@code base64.RawURLEncoding.DecodeString()} and
 * requires the decoded value to be exactly 32 bytes. Earlier builds stored a 32-char
 * hex string (which base64-decodes to 24 bytes) and made every Xray start fail with
 * {@code xudp.basekey: invalid value (BaseKey must be 32 bytes) ... len 24}.
 *
 * This class now generates 32 random bytes and stores their unpadded URL-safe base64
 * (43 chars), and validates/replaces any legacy persisted key before calling the core.
 */
public final class XrayCore {

    private static final String TAG = "XrayCore";
    private static final String ASSET_DIR = "xray-assets";
    private static final String[] ASSET_FILES = {"geoip.dat", "geosite.dat", "geoip-only-cn-private.dat"};
    private static final String PREFS = "opentunnel";
    private static final String KEY_XUDP_BASE_KEY = "xudp_base_key";
    private static final int BASE_KEY_BYTES = 32;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static boolean initialized = false;

    private XrayCore() {
    }

    public static synchronized void initOnce(Context context) throws Exception {
        if (initialized) return;
        Context app = context.getApplicationContext();
        Seq.setContext(app);
        File assetDir = app.getDir(ASSET_DIR, Context.MODE_PRIVATE);
        copyAssets(app, assetDir);
        String xudpKey = deviceKey(app);
        Log.i(TAG, "Initialising Xray core (xudp key length " + xudpKey.length() + ")");
        Libv2ray.initCoreEnv(assetDir.getAbsolutePath(), xudpKey);
        initialized = true;
    }

    /** Test/reset hook: clears the in-process initialisation flag (never touches prefs). */
    static synchronized void resetForTest() {
        initialized = false;
    }

    public static String version() {
        try {
            return Libv2ray.checkVersionX();
        } catch (Throwable t) {
            return "unavailable";
        }
    }

    private static void copyAssets(Context app, File targetDir) throws Exception {
        for (String name : ASSET_FILES) {
            File out = new File(targetDir, name);
            long assetSize;
            try (InputStream in = app.getAssets().open(name)) {
                // Copy when missing or when the APK asset is larger than the cached copy.
                long available = in.available();
                if (out.exists() && out.length() > 0 && (available <= 0 || out.length() >= available)) {
                    continue;
                }
                File tmp = new File(targetDir, name + ".tmp");
                try (OutputStream os = new FileOutputStream(tmp)) {
                    byte[] buf = new byte[16384];
                    int n;
                    while ((n = in.read(buf)) > 0) os.write(buf, 0, n);
                    os.flush();
                }
                if (!tmp.renameTo(out)) {
                    try (OutputStream os = new FileOutputStream(out)) {
                        try (InputStream in2 = app.getAssets().open(name)) {
                            byte[] buf = new byte[16384];
                            int n2;
                            while ((n2 = in2.read(buf)) > 0) os.write(buf, 0, n2);
                        }
                    }
                    //noinspection ResultOfMethodCallIgnored
                    tmp.delete();
                }
                assetSize = out.length();
                Log.i(TAG, "Copied Xray asset " + name + " (" + assetSize + " bytes)");
            } catch (java.io.FileNotFoundException e) {
                Log.w(TAG, "Asset not found in APK: " + name);
            }
        }
    }

    // ------------------------------------------------------------------
    // XUDP base key (pure Java, unit-testable)
    // ------------------------------------------------------------------

    /**
     * Returns a valid XUDP base key: 32 cryptographically random bytes encoded as
     * unpadded URL-safe base64 (43 chars), which is exactly what Xray's
     * {@code base64.RawURLEncoding.DecodeString} accepts.
     */
    public static String generateXudpBaseKey() {
        byte[] raw = new byte[BASE_KEY_BYTES];
        RANDOM.nextBytes(raw);
        return encodeBase64UrlNoPad(raw);
    }

    /**
     * True when {@code key} is valid unpadded URL-safe base64 that decodes to exactly
     * 32 bytes. Legacy 32-char hex UUID keys decode to 24 bytes and return false.
     */
    public static boolean isValidXudpBaseKey(String key) {
        if (key == null) return false;
        String k = key.trim();
        if (k.isEmpty() || !k.equals(key)) return false;
        // Must be the canonical unpadded URL-safe form (43 chars for 32 bytes).
        if (k.length() != 43) return false;
        byte[] decoded = decodeBase64Url(k);
        return decoded != null && decoded.length == BASE_KEY_BYTES;
    }

    /**
     * Reads the persisted key, regenerates + overwrites it when missing or invalid
     * (e.g. the legacy 32-char hex UUID key from older builds), and returns a valid key.
     */
    static String deviceKey(Context app) {
        SharedPreferences prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String key = prefs.getString(KEY_XUDP_BASE_KEY, null);
        if (!isValidXudpBaseKey(key)) {
            key = generateXudpBaseKey();
            // commit() so the repaired key is on disk before the core starts.
            prefs.edit().putString(KEY_XUDP_BASE_KEY, key).commit();
            Log.i(TAG, "Replaced invalid/legacy xudp_base_key with a fresh 32-byte base64url key");
        }
        return key;
    }

    /** Unpadded URL-safe base64 encode (RFC 4648 §5, no '=' padding). */
    static String encodeBase64UrlNoPad(byte[] data) {
        final char[] alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toCharArray();
        StringBuilder sb = new StringBuilder((data.length * 4 + 2) / 3);
        int i = 0;
        while (i + 2 < data.length) {
            int n = ((data[i] & 0xFF) << 16) | ((data[i + 1] & 0xFF) << 8) | (data[i + 2] & 0xFF);
            sb.append(alphabet[(n >> 18) & 63]).append(alphabet[(n >> 12) & 63])
                    .append(alphabet[(n >> 6) & 63]).append(alphabet[n & 63]);
            i += 3;
        }
        int rem = data.length - i;
        if (rem == 1) {
            int n = (data[i] & 0xFF) << 16;
            sb.append(alphabet[(n >> 18) & 63]).append(alphabet[(n >> 12) & 63]);
        } else if (rem == 2) {
            int n = ((data[i] & 0xFF) << 16) | ((data[i + 1] & 0xFF) << 8);
            sb.append(alphabet[(n >> 18) & 63]).append(alphabet[(n >> 12) & 63])
                    .append(alphabet[(n >> 6) & 63]);
        }
        return sb.toString();
    }

    /** Strict URL-safe base64 decode (accepts unpadded or padded); null on invalid input. */
    static byte[] decodeBase64Url(String s) {
        if (s == null) return null;
        int pad = 0;
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '=') {
            pad++;
            end--;
        }
        if (pad > 2) return null;
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        int buffer = 0;
        int bits = 0;
        for (int i = 0; i < end; i++) {
            char c = s.charAt(i);
            int v;
            if (c >= 'A' && c <= 'Z') v = c - 'A';
            else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
            else if (c >= '0' && c <= '9') v = c - '0' + 52;
            else if (c == '-') v = 62;
            else if (c == '_') v = 63;
            else return null;
            buffer = (buffer << 6) | v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                bos.write((buffer >> bits) & 0xFF);
            }
        }
        // Reject non-zero trailing bits (non-canonical encodings).
        if (bits > 0 && (buffer & ((1 << bits) - 1)) != 0) return null;
        return bos.toByteArray();
    }
}
