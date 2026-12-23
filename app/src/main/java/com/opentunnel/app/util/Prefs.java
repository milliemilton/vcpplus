package com.opentunnel.app.util;

import android.content.Context;
import android.content.SharedPreferences;

import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;

import java.util.ArrayList;
import java.util.List;

/**
 * Global app preferences backed by SharedPreferences. The typed model is GlobalSettings
 * (pure Java, included in full JSON backups).
 */
public final class Prefs {

    public static final String NAME = "opentunnel";
    public static final String KEY_DEFAULT_MTU = "default_mtu";
    public static final String KEY_DEFAULT_DNS = "default_dns";
    public static final String KEY_GLOBAL_DNS_PRIMARY = "global_dns_primary";
    public static final String KEY_GLOBAL_DNS_SECONDARY = "global_dns_secondary";
    public static final String KEY_APPLY_GLOBAL_DNS = "apply_global_dns";
    public static final String KEY_CONNECTION_MODE = "connection_mode";
    public static final String KEY_PROXY_SOCKS_PORT = "proxy_socks_port";
    public static final String KEY_PROXY_HTTP_PORT = "proxy_http_port";
    public static final String KEY_PROXY_LOCALHOST_ONLY = "proxy_localhost_only";
    public static final String KEY_APPLY_GLOBAL_SPLIT = "apply_global_split";
    public static final String KEY_GLOBAL_SPLIT_MODE = "global_split_mode";
    public static final String KEY_GLOBAL_SPLIT_APPS = "global_split_apps";
    public static final String KEY_LAST_PROFILE_ID = "last_profile_id";
    public static final String KEY_THEME_MODE = "theme_mode";

    private Prefs() {
    }

    private static SharedPreferences sp(Context c) {
        return c.getApplicationContext().getSharedPreferences(NAME, Context.MODE_PRIVATE);
    }

    public static GlobalSettings getSettings(Context c) {
        SharedPreferences p = sp(c);
        GlobalSettings s = new GlobalSettings();
        s.defaultMtu = p.getString(KEY_DEFAULT_MTU, "1500");
        s.defaultDns = p.getString(KEY_DEFAULT_DNS, "1.1.1.1");
        s.globalDnsPrimary = p.getString(KEY_GLOBAL_DNS_PRIMARY, "");
        s.globalDnsSecondary = p.getString(KEY_GLOBAL_DNS_SECONDARY, "");
        s.applyGlobalDns = p.getBoolean(KEY_APPLY_GLOBAL_DNS, false);
        s.connectionMode = GlobalSettings.normalizeMode(p.getString(KEY_CONNECTION_MODE, GlobalSettings.MODE_VPN));
        s.proxySocksPort = GlobalSettings.sanitizePort(p.getInt(KEY_PROXY_SOCKS_PORT, GlobalSettings.DEFAULT_SOCKS_PORT),
                GlobalSettings.DEFAULT_SOCKS_PORT);
        s.proxyHttpPort = GlobalSettings.sanitizePort(p.getInt(KEY_PROXY_HTTP_PORT, GlobalSettings.DEFAULT_HTTP_PORT),
                GlobalSettings.DEFAULT_HTTP_PORT);
        s.proxyLocalhostOnly = p.getBoolean(KEY_PROXY_LOCALHOST_ONLY, true);
        s.applyGlobalSplitTunnel = p.getBoolean(KEY_APPLY_GLOBAL_SPLIT, false);
        s.globalSplitMode = GlobalSettings.normalizeSplitMode(p.getString(KEY_GLOBAL_SPLIT_MODE, GlobalSettings.SPLIT_OFF));
        s.globalSplitApps = parseApps(p.getString(KEY_GLOBAL_SPLIT_APPS, ""));
        s.lastProfileId = p.getString(KEY_LAST_PROFILE_ID, "");
        s.themeMode = GlobalSettings.normalizeThemeMode(p.getString(KEY_THEME_MODE, GlobalSettings.THEME_DEFAULT));
        return s;
    }

    public static void saveSettings(Context c, GlobalSettings s) {
        if (s == null) return;
        SharedPreferences.Editor e = sp(c).edit();
        e.putString(KEY_DEFAULT_MTU, s.defaultMtu == null ? "1500" : s.defaultMtu);
        e.putString(KEY_DEFAULT_DNS, s.defaultDns == null ? "1.1.1.1" : s.defaultDns);
        e.putString(KEY_GLOBAL_DNS_PRIMARY, s.globalDnsPrimary == null ? "" : s.globalDnsPrimary.trim());
        e.putString(KEY_GLOBAL_DNS_SECONDARY, s.globalDnsSecondary == null ? "" : s.globalDnsSecondary.trim());
        e.putBoolean(KEY_APPLY_GLOBAL_DNS, s.applyGlobalDns);
        e.putString(KEY_CONNECTION_MODE, GlobalSettings.normalizeMode(s.connectionMode));
        e.putInt(KEY_PROXY_SOCKS_PORT, GlobalSettings.sanitizePort(s.proxySocksPort, GlobalSettings.DEFAULT_SOCKS_PORT));
        e.putInt(KEY_PROXY_HTTP_PORT, GlobalSettings.sanitizePort(s.proxyHttpPort, GlobalSettings.DEFAULT_HTTP_PORT));
        e.putBoolean(KEY_PROXY_LOCALHOST_ONLY, s.proxyLocalhostOnly);
        e.putBoolean(KEY_APPLY_GLOBAL_SPLIT, s.applyGlobalSplitTunnel);
        e.putString(KEY_GLOBAL_SPLIT_MODE, GlobalSettings.normalizeSplitMode(s.globalSplitMode));
        e.putString(KEY_GLOBAL_SPLIT_APPS, joinApps(s.globalSplitApps));
        e.putString(KEY_LAST_PROFILE_ID, s.lastProfileId == null ? "" : s.lastProfileId);
        e.putString(KEY_THEME_MODE, GlobalSettings.normalizeThemeMode(s.themeMode));
        e.apply();
    }

    public static String defaultMtu(Context c) {
        return getSettings(c).defaultMtu;
    }

    public static String defaultDns(Context c) {
        return getSettings(c).defaultDns;
    }

    public static void setDefaults(Context c, String mtu, String dns) {
        GlobalSettings s = getSettings(c);
        s.defaultMtu = mtu;
        s.defaultDns = dns;
        saveSettings(c, s);
    }

    /** Global DNS override in effect (comma separated), or null when disabled/empty. */
    public static String effectiveDnsOverride(Context c) {
        return getSettings(c).globalDnsOverride();
    }

    public static boolean isProxyMode(Context c) {
        return getSettings(c).isProxyMode();
    }

    /** Effective split-tunnel mode for a profile (global override or profile's own). */
    public static String effectiveSplitMode(Context c, Profile p) {
        return GlobalSettings.effectiveSplitMode(p, getSettings(c));
    }

    /** Effective split-tunnel app list for a profile (global override or profile's own). */
    public static List<String> effectiveSplitApps(Context c, Profile p) {
        return GlobalSettings.effectiveSplitApps(p, getSettings(c));
    }

    public static String getLastProfileId(Context c) {
        return sp(c).getString(KEY_LAST_PROFILE_ID, "");
    }

    public static void setLastProfileId(Context c, String id) {
        sp(c).edit().putString(KEY_LAST_PROFILE_ID, id == null ? "" : id).apply();
    }

    private static List<String> parseApps(String raw) {
        List<String> out = new ArrayList<>();
        if (raw == null || raw.trim().isEmpty()) return out;
        for (String part : raw.split("\n")) {
            String s = part.trim();
            if (!s.isEmpty() && !out.contains(s)) out.add(s);
        }
        return out;
    }

    private static String joinApps(List<String> apps) {
        if (apps == null) return "";
        StringBuilder sb = new StringBuilder();
        for (String a : apps) {
            if (a == null || a.trim().isEmpty()) continue;
            if (sb.length() > 0) sb.append('\n');
            sb.append(a.trim());
        }
        return sb.toString();
    }
}
