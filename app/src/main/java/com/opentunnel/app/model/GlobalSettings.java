package com.opentunnel.app.model;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

/**
 * Global app settings: defaults for new profiles, optional global DNS override applied to
 * every live engine, and the connection mode (VPN TUN vs local SOCKS5/HTTP proxy).
 *
 * Pure Java (org.json only) so it can be backed by SharedPreferences on Android and unit
 * tested on the JVM, and included in full JSON backups.
 */
public final class GlobalSettings {

    public static final String MODE_VPN = "VPN";
    public static final String MODE_PROXY = "PROXY";

    public static final int DEFAULT_SOCKS_PORT = 10808;
    public static final int DEFAULT_HTTP_PORT = 10809;

    public static final String SPLIT_OFF = "OFF";
    public static final String SPLIT_ALLOW = "ALLOW";
    public static final String SPLIT_DISALLOW = "DISALLOW";

    // ---- Theme ----
    public static final String THEME_DEFAULT = "DEFAULT";
    public static final String THEME_LIGHT = "LIGHT";
    public static final String THEME_GRAY = "GRAY";
    public static final String THEME_DARK = "DARK";
    public static final String THEME_AMOLED = "AMOLED";
    public static final String[] THEME_MODES = {THEME_DEFAULT, THEME_LIGHT, THEME_GRAY, THEME_DARK, THEME_AMOLED};
    public static final String[] THEME_LABELS = {"System default", "Light", "Gray (classic)", "Dark", "AMOLED"};

    public String defaultMtu = "1500";
    public String defaultDns = "1.1.1.1";

    // ---- Global DNS override ----
    public String globalDnsPrimary = "";
    public String globalDnsSecondary = "";
    public boolean applyGlobalDns = false;

    // ---- Connection mode ----
    public String connectionMode = MODE_VPN; // VPN | PROXY
    public int proxySocksPort = DEFAULT_SOCKS_PORT;
    public int proxyHttpPort = DEFAULT_HTTP_PORT;
    public boolean proxyLocalhostOnly = true;

    // ---- Global split tunneling override ----
    public boolean applyGlobalSplitTunnel = false;
    public String globalSplitMode = SPLIT_OFF;   // OFF | ALLOW | DISALLOW
    public List<String> globalSplitApps = new ArrayList<>();

    // ---- Last-used profile (Quick Settings tile / home-screen widget) ----
    public String lastProfileId = "";

    // ---- Theme (DEFAULT | LIGHT | GRAY | DARK | AMOLED) ----
    public String themeMode = THEME_DEFAULT;

    public GlobalSettings() {
    }

    public GlobalSettings copy() {
        return fromJson(toJson());
    }

    public boolean isProxyMode() {
        return MODE_PROXY.equalsIgnoreCase(connectionMode);
    }

    /** Normalizes a theme mode string to one of DEFAULT / LIGHT / GRAY / DARK / AMOLED. */
    public static String normalizeThemeMode(String mode) {
        if (mode == null) return THEME_DEFAULT;
        String m = mode.trim().toUpperCase(java.util.Locale.ROOT);
        for (String v : THEME_MODES) {
            if (v.equals(m)) return v;
        }
        if (m.equals("SYSTEM") || m.equals("SYSTEM_DEFAULT") || m.equals("AUTO")) return THEME_DEFAULT;
        if (m.equals("NIGHT") || m.equals("SLATE")) return THEME_DARK;
        if (m.equals("CLASSIC") || m.equals("GREY")) return THEME_GRAY;
        if (m.equals("BLACK")) return THEME_AMOLED;
        return THEME_DEFAULT;
    }

    public static String normalizeSplitMode(String mode) {
        if (mode == null) return SPLIT_OFF;
        String m = mode.trim().toUpperCase(java.util.Locale.ROOT);
        if (m.equals(SPLIT_ALLOW) || m.equals("ALLOWLIST") || m.equals("ALLOW_ONLY")) return SPLIT_ALLOW;
        if (m.equals(SPLIT_DISALLOW) || m.equals("DENYLIST") || m.equals("EXCLUDE")) return SPLIT_DISALLOW;
        return SPLIT_OFF;
    }

    /** True when a global split-tunnel override is enabled and set to ALLOW or DISALLOW. */
    public boolean isGlobalSplitActive() {
        return applyGlobalSplitTunnel && !SPLIT_OFF.equals(normalizeSplitMode(globalSplitMode));
    }

    /**
     * Effective split-tunnel mode for a profile: the global override when enabled and set to
     * ALLOW/DISALLOW, otherwise the profile's own splitMode.
     */
    public static String effectiveSplitMode(Profile p, GlobalSettings settings) {
        if (settings != null && settings.isGlobalSplitActive()) {
            return normalizeSplitMode(settings.globalSplitMode);
        }
        return normalizeSplitMode(p == null ? null : p.splitMode);
    }

    /** Effective split-tunnel app list matching {@link #effectiveSplitMode}. */
    public static List<String> effectiveSplitApps(Profile p, GlobalSettings settings) {
        List<String> out = new ArrayList<>();
        List<String> src;
        if (settings != null && settings.isGlobalSplitActive()) {
            src = settings.globalSplitApps;
        } else {
            src = p == null ? null : p.splitApps;
        }
        if (src != null) {
            for (String a : src) {
                if (a == null) continue;
                String t = a.trim();
                if (!t.isEmpty()) out.add(t);
            }
        }
        return out;
    }

    public String effectiveSplitMode(Profile p) {
        return effectiveSplitMode(p, this);
    }

    public List<String> effectiveSplitApps(Profile p) {
        return effectiveSplitApps(p, this);
    }

    /** Global DNS servers split into individual entries (primary + secondary, comma/space separated). */
    public List<String> globalDnsServers() {
        List<String> out = new ArrayList<>();
        out.addAll(parseDnsList(globalDnsPrimary));
        out.addAll(parseDnsList(globalDnsSecondary));
        return out;
    }

    /**
     * The effective global DNS override string (comma separated) or null when the override is
     * disabled or the user left global DNS empty.
     */
    public String globalDnsOverride() {
        if (!applyGlobalDns) return null;
        List<String> list = globalDnsServers();
        if (list.isEmpty()) return null;
        return joinCsv(list);
    }

    /**
     * Resolves the DNS servers for a profile: global override when enabled and non-empty,
     * otherwise the profile's own dnsOverride, otherwise the fallback (may be null/empty).
     */
    public static List<String> resolveDnsServers(Profile p, GlobalSettings settings, String fallback) {
        List<String> global = settings == null ? new ArrayList<String>() : settings.globalDnsOverrideList();
        if (!global.isEmpty()) return global;
        String raw = p == null || p.dnsOverride == null ? "" : p.dnsOverride.trim();
        List<String> own = parseDnsList(raw);
        if (!own.isEmpty()) return own;
        List<String> fb = parseDnsList(fallback);
        return fb;
    }

    /** Effective DNS as comma separated text (used by WireGuard / IKEv2 / SSTP). */
    public static String resolveDnsCsv(Profile p, GlobalSettings settings, String fallback) {
        return joinCsv(resolveDnsServers(p, settings, fallback));
    }

    /**
     * Effective DNS as a list of pure IP literals (VpnService.Builder / SSTP / dhcp-option only
     * accept IP addresses, not DoH URLs). Entries with a scheme are skipped.
     */
    public static List<String> resolveDnsIps(Profile p, GlobalSettings settings, String fallback) {
        List<String> out = new ArrayList<>();
        for (String s : resolveDnsServers(p, settings, null)) {
            if (s == null) continue;
            String t = s.trim();
            if (t.isEmpty() || t.contains("://")) continue;
            if (isIpLiteral(t)) out.add(t);
        }
        if (!out.isEmpty()) return out;
        for (String s : parseDnsList(fallback)) {
            if (isIpLiteral(s)) out.add(s);
        }
        return out;
    }

    /** First pure-IP DNS server, or fallback when none is configured. */
    public static String resolveFirstIp(Profile p, GlobalSettings settings, String fallback) {
        List<String> ips = resolveDnsIps(p, settings, fallback);
        if (!ips.isEmpty()) return ips.get(0);
        return fallback;
    }

    private List<String> globalDnsOverrideList() {
        if (!applyGlobalDns) return new ArrayList<>();
        return globalDnsServers();
    }

    public static List<String> parseDnsList(String raw) {
        List<String> out = new ArrayList<>();
        if (raw == null) return out;
        for (String part : raw.trim().split("[,;\\s]+")) {
            String s = part.trim();
            if (!s.isEmpty()) out.add(s);
        }
        return out;
    }

    public static String joinCsv(List<String> list) {
        if (list == null || list.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (String s : list) {
            if (s == null || s.trim().isEmpty()) continue;
            if (sb.length() > 0) sb.append(',');
            sb.append(s.trim());
        }
        return sb.toString();
    }

    public static boolean isIpLiteral(String s) {
        if (s == null) return false;
        String t = s.trim();
        if (t.isEmpty()) return false;
        if (t.contains(":")) return t.matches("[0-9a-fA-F:.]+");
        String[] parts = t.split("\\.");
        if (parts.length != 4) return false;
        for (String part : parts) {
            try {
                int v = Integer.parseInt(part);
                if (v < 0 || v > 255) return false;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }

    // ------------------------------------------------------------------
    // JSON
    // ------------------------------------------------------------------

    public JSONObject toJson() {
        JSONObject o = new JSONObject();
        try {
            o.put("defaultMtu", defaultMtu == null ? "1500" : defaultMtu);
            o.put("defaultDns", defaultDns == null ? "1.1.1.1" : defaultDns);
            o.put("globalDnsPrimary", globalDnsPrimary == null ? "" : globalDnsPrimary);
            o.put("globalDnsSecondary", globalDnsSecondary == null ? "" : globalDnsSecondary);
            o.put("applyGlobalDns", applyGlobalDns);
            o.put("connectionMode", normalizeMode(connectionMode));
            o.put("proxySocksPort", sanitizePort(proxySocksPort, DEFAULT_SOCKS_PORT));
            o.put("proxyHttpPort", sanitizePort(proxyHttpPort, DEFAULT_HTTP_PORT));
            o.put("proxyLocalhostOnly", proxyLocalhostOnly);
            o.put("applyGlobalSplitTunnel", applyGlobalSplitTunnel);
            o.put("globalSplitMode", normalizeSplitMode(globalSplitMode));
            JSONArray arr = new JSONArray();
            if (globalSplitApps != null) for (String a : globalSplitApps) if (a != null && !a.trim().isEmpty()) arr.put(a.trim());
            o.put("globalSplitApps", arr);
            o.put("lastProfileId", lastProfileId == null ? "" : lastProfileId);
            o.put("themeMode", normalizeThemeMode(themeMode));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
        return o;
    }

    public static GlobalSettings fromJson(JSONObject o) {
        GlobalSettings s = new GlobalSettings();
        if (o == null) return s;
        s.defaultMtu = o.optString("defaultMtu", "1500");
        if (s.defaultMtu.trim().isEmpty()) s.defaultMtu = "1500";
        s.defaultDns = o.optString("defaultDns", "1.1.1.1");
        if (s.defaultDns.trim().isEmpty()) s.defaultDns = "1.1.1.1";
        s.globalDnsPrimary = o.optString("globalDnsPrimary", "");
        s.globalDnsSecondary = o.optString("globalDnsSecondary", "");
        s.applyGlobalDns = o.optBoolean("applyGlobalDns", false);
        s.connectionMode = normalizeMode(o.optString("connectionMode", MODE_VPN));
        s.proxySocksPort = sanitizePort(o.optInt("proxySocksPort", DEFAULT_SOCKS_PORT), DEFAULT_SOCKS_PORT);
        s.proxyHttpPort = sanitizePort(o.optInt("proxyHttpPort", DEFAULT_HTTP_PORT), DEFAULT_HTTP_PORT);
        s.proxyLocalhostOnly = o.optBoolean("proxyLocalhostOnly", true);
        s.applyGlobalSplitTunnel = o.optBoolean("applyGlobalSplitTunnel", false);
        s.globalSplitMode = normalizeSplitMode(o.optString("globalSplitMode", SPLIT_OFF));
        s.globalSplitApps = stringList(o.optJSONArray("globalSplitApps"));
        s.lastProfileId = o.optString("lastProfileId", "");
        s.themeMode = normalizeThemeMode(o.optString("themeMode", THEME_DEFAULT));
        return s;
    }

    public static String normalizeMode(String mode) {
        if (mode != null && ("PROXY".equalsIgnoreCase(mode.trim()) || "LOCAL_PROXY".equalsIgnoreCase(mode.trim()))) {
            return MODE_PROXY;
        }
        return MODE_VPN;
    }

    public static int sanitizePort(int port, int fallback) {
        return port > 0 && port <= 65535 ? port : fallback;
    }

    private static List<String> stringList(JSONArray arr) {
        List<String> out = new ArrayList<>();
        if (arr == null) return out;
        for (int i = 0; i < arr.length(); i++) {
            String s = arr.optString(i, "");
            if (s != null && !s.trim().isEmpty() && !out.contains(s.trim())) out.add(s.trim());
        }
        return out;
    }
}
