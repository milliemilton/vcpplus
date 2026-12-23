package com.opentunnel.app.parsing;

import com.opentunnel.app.model.Profile;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Auto-detection and dispatch for pasted URI / config text.
 */
public final class Parsers {

    private static final Pattern OPENVPN_REMOTE = Pattern.compile("(?im)^\\s*(?:<connection[^>]*>\\s*)?remote\\s+(\\S+)(?:\\s+(\\d+))?");

    private Parsers() {
    }

    /**
     * Detects the profile type from text and returns a populated Profile.
     *
     * @param text      pasted URI or config
     * @param hintName  optional name (e.g. file name) used when the text carries no name
     */
    public static Profile autoDetect(String text, String hintName) {
        if (text == null || text.trim().isEmpty()) throw new IllegalArgumentException("Nothing to parse");
        String t = text.trim();

        if (XrayUriParser.looksLikeUri(t)) {
            Profile p = XrayUriParser.parse(firstUriLine(t));
            if (hintName != null && !hintName.isEmpty() && (p.name == null || p.name.isEmpty() || p.name.equals(p.server))) {
                p.name = stripExtension(hintName);
            }
            return p;
        }
        if (WgConfParser.looksLikeWgConf(t)) {
            Profile p = WgConfParser.parse(t);
            if (hintName != null && !hintName.isEmpty()) p.name = stripExtension(hintName);
            return p;
        }
        String lower = t.toLowerCase(Locale.ROOT);
        if (lower.contains("remote ") && (lower.contains("client") || lower.contains("dev tun") || lower.contains("proto ") || lower.contains("remote-cert-tls"))) {
            Profile p = new Profile();
            p.protocol = Profile.Protocol.OPENVPN;
            p.rawConfig = t;
            Matcher m = OPENVPN_REMOTE.matcher(t);
            if (m.find()) {
                p.server = m.group(1);
                if (m.group(2) != null) {
                    try {
                        p.port = Integer.parseInt(m.group(2));
                    } catch (NumberFormatException ignored) {
                    }
                }
            }
            com.opentunnel.app.engine.OpenVpnConfigRewriter.syncRemoteFields(p);
            p.name = hintName != null && !hintName.isEmpty() ? stripExtension(hintName) : (p.server.isEmpty() ? "OpenVPN" : p.server);
            com.opentunnel.app.engine.OpenVpnObfs.applyFromConfigText(t, p);
            return p;
        }
        if (t.startsWith("vpn://")) {
            throw new IllegalArgumentException("vpn:// (OpenVPN Connect) links are not supported yet; paste the .ovpn config instead");
        }
        if (t.startsWith("{")) {
            // Likely a raw Xray JSON config
            Profile p = new Profile();
            p.protocol = Profile.Protocol.XRAY;
            p.xrayJson = t;
            try {
                org.json.JSONObject o = new org.json.JSONObject(t);
                org.json.JSONArray outs = o.optJSONArray("outbounds");
                if (outs != null && outs.length() > 0) {
                    org.json.JSONObject first = outs.optJSONObject(0);
                    if (first != null) {
                        org.json.JSONObject settings = first.optJSONObject("settings");
                        if (settings != null) {
                            // Flat form (Xray-core v26.12.22): address/port under settings.
                            if (settings.has("address")) {
                                p.server = settings.optString("address", "");
                                p.port = settings.optInt("port", 0);
                            }
                            org.json.JSONArray vnext = settings.optJSONArray("vnext");
                            if (vnext != null && vnext.length() > 0) {
                                org.json.JSONObject v = vnext.optJSONObject(0);
                                p.server = v.optString("address", "");
                                p.port = v.optInt("port", 0);
                            }
                            org.json.JSONArray servers = settings.optJSONArray("servers");
                            if (servers != null && servers.length() > 0) {
                                org.json.JSONObject s = servers.optJSONObject(0);
                                p.server = s.optString("address", p.server);
                                p.port = s.optInt("port", p.port);
                            }
                        }
                        String proto = first.optString("protocol", "vless");
                        p.xrayType = proto.isEmpty() ? "vless" : proto;
                    }
                }
            } catch (Exception e) {
                throw new IllegalArgumentException("Text starts with '{' but is not valid JSON: " + e.getMessage());
            }
            p.name = hintName != null && !hintName.isEmpty() ? stripExtension(hintName) : (p.server.isEmpty() ? "Xray profile" : p.server);
            return p;
        }
        throw new IllegalArgumentException("Unrecognized format. Supported: vless://, vmess://, trojan://, ss://, WireGuard/AmneziaWG .conf, OpenVPN .ovpn, Xray JSON");
    }

    private static String firstUriLine(String text) {
        for (String line : text.split("\\r?\\n")) {
            String l = line.trim();
            if (!l.isEmpty()) return l;
        }
        return text.trim();
    }

    public static String stripExtension(String name) {
        if (name == null) return "";
        String n = name.trim();
        int dot = n.lastIndexOf('.');
        if (dot > 0) n = n.substring(0, dot);
        return n;
    }
}
