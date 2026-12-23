package com.opentunnel.app.engine;

import com.opentunnel.app.model.Profile;

import org.infradead.libopenconnect.LibOpenConnect;

import java.util.Locale;

/**
 * Pure-Java URL / authentication-form helpers for the OpenConnect engine
 * ({@link OpenConnectEngine} extends the native LibOpenConnect class, so its static
 * initialization would touch JNI — keep the testable logic in this separate class).
 */
public final class OpenConnectConfig {

    private OpenConnectConfig() {
    }

    private static volatile boolean libsLoaded = false;

    /**
     * Loads libstoken.so + libopenconnect.so. MUST be called before the first reference to
     * OpenConnectEngine (which extends LibOpenConnect: initializing that class runs
     * LibOpenConnect.<clinit> -> native globalInit(), so the libraries must already be
     * loaded).
     */
    public static synchronized void loadNativeLibraries() {
        if (libsLoaded) return;
        System.loadLibrary("stoken");
        System.loadLibrary("openconnect");
        libsLoaded = true;
    }

    /** Performs the bundled curl helper extraction (needs an Android Context). */
    public interface CurlExtractor {
        boolean extract(String filesDir);
    }

    private static volatile CurlExtractor curlExtractor = null;

    public static void setCurlExtractor(CurlExtractor extractor) {
        curlExtractor = extractor;
    }

    public static boolean extractCurl(String filesDir) {
        CurlExtractor ex = curlExtractor;
        if (ex == null) return false;
        try {
            return ex.extract(filesDir);
        } catch (Throwable t) {
            return false;
        }
    }

    /** Server URL for LibOpenConnect.parseURL: keeps a full URL, else https://host[:port][/path]. */
    public static String buildServerUrl(Profile p) {
        if (p == null) return "";
        String server = p.server == null ? "" : p.server.trim();
        if (server.isEmpty()) return "";
        if (server.contains("://")) return server;
        int port = p.portOrZero();
        if (port > 0 && !hasExplicitPort(server)) {
            return "https://" + server + ":" + port;
        }
        return "https://" + server;
    }

    /**
     * Pure plan for the "Allow legacy TLS / older ciphers (TLS 1.0-1.1)" option. The bundled
     * openconnect-wrapper.jar exposes setAllowInsecureCrypto(boolean) and setPFS(boolean);
     * libopenconnect.so contains openconnect_set_allow_insecure_crypto and appends the legacy
     * TLS versions (+VERS-TLS1.0/+VERS-TLS1.1) to its GnuTLS priority when enabled. The wrapper
     * does NOT expose a raw GnuTLS priority-string setter.
     */
    public static final class LegacyTlsPlan {
        public final boolean allowInsecureCrypto;
        public final boolean disablePfs;
        public final String logLine;

        LegacyTlsPlan(boolean allowInsecureCrypto, boolean disablePfs, String logLine) {
            this.allowInsecureCrypto = allowInsecureCrypto;
            this.disablePfs = disablePfs;
            this.logLine = logLine;
        }
    }

    public static LegacyTlsPlan legacyTlsPlan(Profile p) {
        if (p != null && p.openConnectLegacyTls) {
            return new LegacyTlsPlan(true, true,
                    "Legacy TLS enabled: calling setAllowInsecureCrypto(true) + setPFS(false) — allows TLS 1.0-1.1 and older cipher suites for this connection");
        }
        return new LegacyTlsPlan(false, false, "");
    }

    /** Known OpenConnect protocol flavors accepted by LibOpenConnect.setProtocol(). */
    public static final String[] PROTOCOL_FLAVORS = {
            "anyconnect", "nc", "gp", "pulse", "f5", "fortinet", "array"
    };

    /** Normalises a protocol flavor (labels like "Cisco AnyConnect" accepted); default anyconnect. */
    public static String normalizeProtocolFlavor(String raw) {
        if (raw == null) return "anyconnect";
        String v = raw.trim().toLowerCase(Locale.ROOT);
        if (v.isEmpty()) return "anyconnect";
        if (v.contains("global") || v.equals("gp")) return "gp";
        if (v.contains("pulse")) return "pulse";
        if (v.contains("fortinet") || v.equals("fortigate")) return "fortinet";
        if (v.contains("array")) return "array";
        if (v.contains("f5") || v.contains("big-ip")) return "f5";
        if (v.equals("nc") || v.contains("network connect")) return "nc";
        if (v.contains("anyconnect") || v.contains("cisco")) return "anyconnect";
        for (String f : PROTOCOL_FLAVORS) {
            if (f.equals(v)) return f;
        }
        return "anyconnect";
    }

    /** Normalises a SHA-256 certificate pin: strips colons/spaces, lowercases hex. */
    public static String normalizeCertPin(String pin) {
        if (pin == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < pin.length(); i++) {
            char c = pin.charAt(i);
            if (c == ':' || Character.isWhitespace(c)) continue;
            sb.append(Character.toLowerCase(c));
        }
        return sb.toString();
    }

    /** True when the server certificate SHA-256 (colon or bare hex) matches the pin. */
    public static boolean certPinMatches(String pin, String sha256ColonHex) {
        String p = normalizeCertPin(pin);
        if (p.isEmpty()) return false;
        String h = normalizeCertPin(sha256ColonHex);
        return !h.isEmpty() && p.equals(h);
    }

    private static boolean hasExplicitPort(String server) {
        String hostPart = server;
        int slash = hostPart.indexOf('/');
        if (slash >= 0) hostPart = hostPart.substring(0, slash);
        if (hostPart.startsWith("[")) return hostPart.contains("]:");
        return hostPart.lastIndexOf(':') > 0;
    }

    /**
     * Fills a server AuthForm from the profile (stored username/password, optional
     * authgroup matching Profile.group). Returns OC_FORM_RESULT_OK, OC_FORM_RESULT_NEWGROUP
     * (when switching authgroup) or OC_FORM_RESULT_CANCELLED when a required credential is
     * missing from the profile (never invents values).
     */
    public static int fillAuthForm(LibOpenConnect.AuthForm form, Profile p) {
        if (form == null || p == null) return LibOpenConnect.OC_FORM_RESULT_CANCELLED;
        String user = p.username == null ? "" : p.username;
        String pass = p.password == null ? "" : p.password;

        // Auth group dropdown: switch only when the profile's auth group (or group fallback)
        // matches a choice name.
        if (form.authgroupOpt != null && form.authgroupOpt.choices != null && !form.authgroupOpt.choices.isEmpty()) {
            String wanted = p.ocAuthGroup == null ? "" : p.ocAuthGroup.trim();
            if (wanted.isEmpty()) wanted = p.group == null ? "" : p.group.trim();
            if (!wanted.isEmpty()) {
                String current = "";
                if (form.authgroupSelection >= 0 && form.authgroupSelection < form.authgroupOpt.choices.size()) {
                    String n = form.authgroupOpt.choices.get(form.authgroupSelection).name;
                    current = n == null ? "" : n;
                }
                if (!wanted.equals(current)) {
                    for (LibOpenConnect.FormChoice ch : form.authgroupOpt.choices) {
                        if (ch != null && wanted.equals(ch.name)) {
                            form.authgroupOpt.value = wanted;
                            return LibOpenConnect.OC_FORM_RESULT_NEWGROUP;
                        }
                    }
                }
            }
        }

        String missing = null;
        for (LibOpenConnect.FormOpt opt : form.opts) {
            if (opt == null) continue;
            if ((opt.flags & LibOpenConnect.OC_FORM_OPT_IGNORE) != 0) continue;
            switch (opt.type) {
                case LibOpenConnect.OC_FORM_OPT_TEXT: {
                    String hint = ((opt.name == null ? "" : opt.name) + " " + (opt.label == null ? "" : opt.label))
                            .toLowerCase(Locale.ROOT);
                    if (hint.contains("pass")) {
                        if (opt.value == null || opt.value.isEmpty()) opt.value = pass;
                    } else if (hint.contains("user") || hint.contains("login") || hint.contains("email")
                            || hint.contains("account")) {
                        if (opt.value == null || opt.value.isEmpty()) opt.value = user;
                    } else if (opt.value == null || opt.value.isEmpty()) {
                        opt.value = user;
                    }
                    if (opt.value == null || opt.value.isEmpty()) missing = opt.name == null ? opt.label : opt.name;
                    break;
                }
                case LibOpenConnect.OC_FORM_OPT_PASSWORD: {
                    if (opt.value == null || opt.value.isEmpty()) opt.value = pass;
                    if (opt.value == null || opt.value.isEmpty()) missing = opt.name == null ? opt.label : opt.name;
                    break;
                }
                case LibOpenConnect.OC_FORM_OPT_TOKEN: {
                    if ((opt.value == null || opt.value.isEmpty()) && !pass.isEmpty()) opt.value = pass;
                    break;
                }
                case LibOpenConnect.OC_FORM_OPT_SELECT: {
                    // Non-authgroup selects keep the server-provided default / selection.
                    break;
                }
                default:
                    break;
            }
        }
        if (missing != null) return LibOpenConnect.OC_FORM_RESULT_CANCELLED;
        return LibOpenConnect.OC_FORM_RESULT_OK;
    }
}
