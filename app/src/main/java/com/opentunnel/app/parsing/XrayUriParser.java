package com.opentunnel.app.parsing;

import com.opentunnel.app.model.Profile;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/**
 * Parsers for share-link URIs: vless://, vmess://, trojan://, ss://
 * Pure Java (no Android or platform Base64 dependencies) so it is unit-testable on the JVM.
 */
public final class XrayUriParser {

    private XrayUriParser() {
    }

    public static Profile parse(String rawUri) {
        if (rawUri == null) throw new IllegalArgumentException("Empty URI");
        String uri = rawUri.trim();
        int schemeEnd = uri.indexOf("://");
        if (schemeEnd <= 0) throw new IllegalArgumentException("Missing URI scheme (expected vless://, vmess://, trojan:// or ss://)");
        String scheme = uri.substring(0, schemeEnd).toLowerCase();
        String body = uri.substring(schemeEnd + 3);

        switch (scheme) {
            case "vless":
                return parseVless(uri, body);
            case "trojan":
                return parseTrojan(uri, body);
            case "vmess":
                return parseVmess(uri, body);
            case "ss":
                return parseShadowsocks(uri, body);
            default:
                throw new IllegalArgumentException("Unsupported URI scheme: " + scheme);
        }
    }

    /**
     * Parses an ss:// link into a dedicated Shadowsocks profile (Profile.Protocol.SHADOWSOCKS)
     * that reuses the live Xray core engine. Supports SIP002 and legacy base64 links plus the
     * optional SIP003 plugin parameter (stored on the profile for reference).
     */
    public static Profile parseShadowsocksProfile(String rawUri) {
        if (rawUri == null) throw new IllegalArgumentException("Empty URI");
        String uri = rawUri.trim();
        int schemeEnd = uri.indexOf("://");
        if (schemeEnd <= 0 || !uri.substring(0, schemeEnd).equalsIgnoreCase("ss"))
            throw new IllegalArgumentException("Not a Shadowsocks ss:// link");
        Profile p = parseShadowsocks(uri, uri.substring(schemeEnd + 3));
        p.protocol = Profile.Protocol.SHADOWSOCKS;
        p.xrayType = "ss";
        return p;
    }

    /** Returns true when the text starts with one of the supported share-link schemes. */
    public static boolean looksLikeUri(String text) {
        if (text == null) return false;
        String t = text.trim().toLowerCase();
        return t.startsWith("vless://") || t.startsWith("vmess://")
                || t.startsWith("trojan://") || t.startsWith("ss://");
    }

    // ------------------------------------------------------------------
    // vless://uuid@host:port?type=...&security=...#name
    // ------------------------------------------------------------------

    private static Profile parseVless(String uri, String body) {
        Split s = splitBody(body);
        Profile p = baseProfile("vless", uri, s);
        if (s.userInfo == null) throw new IllegalArgumentException("VLESS URI is missing the UUID (vless://uuid@host:port)");
        p.uuid = pctDecode(s.userInfo);
        if (p.uuid.isEmpty()) throw new IllegalArgumentException("VLESS UUID is empty");

        Map<String, String> q = parseQuery(s.query);
        p.network = valueOr(get(q, "type", "network"), "tcp").toLowerCase();
        p.security = valueOr(q.get("security"), "none").toLowerCase();
        p.sni = valueOr(q.get("sni"), valueOr(q.get("peer"), ""));
        p.wsHost = valueOr(q.get("host"), "");
        p.wsPath = valueOr(q.get("path"), "");
        p.flow = valueOr(q.get("flow"), "");
        p.fingerprint = valueOr(q.get("fp"), "");
        p.realityPublicKey = valueOr(q.get("pbk"), "");
        p.realityShortId = valueOr(q.get("sid"), "");
        p.spiderX = valueOr(q.get("spx"), "");
        p.grpcServiceName = valueOr(q.get("servicename"), "");
        p.xhttpMode = valueOr(q.get("mode"), "auto");
        p.alpn = valueOr(q.get("alpn"), "");
        p.headerType = valueOr(q.get("headertype"), "none");
        if (p.sni.isEmpty() && !p.wsHost.isEmpty()) p.sni = "";
        if (p.xrayType == null || p.xrayType.isEmpty()) p.xrayType = "vless";
        return p;
    }

    // ------------------------------------------------------------------
    // trojan://password@host:port?type=...&sni=...#name
    // ------------------------------------------------------------------

    private static Profile parseTrojan(String uri, String body) {
        Split s = splitBody(body);
        Profile p = baseProfile("trojan", uri, s);
        if (s.userInfo == null) throw new IllegalArgumentException("Trojan URI is missing the password (trojan://password@host:port)");
        p.password = pctDecode(s.userInfo);
        if (p.password.isEmpty()) throw new IllegalArgumentException("Trojan password is empty");

        Map<String, String> q = parseQuery(s.query);
        p.network = valueOr(get(q, "type", "network"), "tcp").toLowerCase();
        p.security = valueOr(q.get("security"), "tls").toLowerCase();
        p.sni = valueOr(q.get("sni"), valueOr(q.get("peer"), ""));
        p.wsHost = valueOr(q.get("host"), "");
        p.wsPath = valueOr(q.get("path"), "");
        p.fingerprint = valueOr(q.get("fp"), "");
        p.realityPublicKey = valueOr(q.get("pbk"), "");
        p.realityShortId = valueOr(q.get("sid"), "");
        p.spiderX = valueOr(q.get("spx"), "");
        p.grpcServiceName = valueOr(q.get("servicename"), "");
        p.xhttpMode = valueOr(q.get("mode"), "auto");
        p.alpn = valueOr(q.get("alpn"), "");
        p.headerType = valueOr(q.get("headertype"), "none");
        p.flow = valueOr(q.get("flow"), "");
        return p;
    }

    // ------------------------------------------------------------------
    // vmess://base64(JSON)
    // ------------------------------------------------------------------

    private static Profile parseVmess(String uri, String body) {
        String payload = body;
        int hash = payload.indexOf('#');
        if (hash >= 0) payload = payload.substring(0, hash);
        int question = payload.indexOf('?');
        if (question >= 0) payload = payload.substring(0, question);
        String decoded = base64Decode(pctDecode(payload));
        if (decoded == null) throw new IllegalArgumentException("VMess URI payload is not valid Base64");
        JSONObject o;
        try {
            o = new JSONObject(decoded.trim());
        } catch (Exception e) {
            throw new IllegalArgumentException("VMess URI payload is not valid JSON: " + e.getMessage());
        }
        Profile p = new Profile();
        p.protocol = Profile.Protocol.XRAY;
        p.xrayType = "vmess";
        p.xrayUri = uri;
        p.server = o.optString("add", "");
        p.port = parseIntSafe(o.optString("port", "0"), 0);
        p.uuid = o.optString("id", "");
        p.alterId = o.optString("aid", "0");
        p.network = valueOr(o.optString("net", "tcp"), "tcp").toLowerCase();
        p.wsHost = o.optString("host", "");
        p.wsPath = o.optString("path", "");
        String tls = o.optString("tls", "");
        p.security = "tls".equalsIgnoreCase(tls) ? "tls" : "none";
        p.sni = o.optString("sni", "");
        p.alpn = o.optString("alpn", "");
        p.fingerprint = o.optString("fp", "");
        p.headerType = o.optString("type", "none");
        String ps = o.optString("ps", "");
        p.name = ps != null && !ps.trim().isEmpty() ? ps.trim() : p.server;
        if ("tcp".equals(p.network) && "http".equalsIgnoreCase(p.headerType)) {
            // Keep headerType as-is; the config builder emits tcpSettings.
        }
        if (p.server.isEmpty()) throw new IllegalArgumentException("VMess URI has no server address");
        if (p.port <= 0) throw new IllegalArgumentException("VMess URI has no valid port");
        if (p.uuid.isEmpty()) throw new IllegalArgumentException("VMess URI has no user id");
        return p;
    }

    // ------------------------------------------------------------------
    // ss:// (SIP002 and legacy)
    // ------------------------------------------------------------------

    private static Profile parseShadowsocks(String uri, String body) {
        String main = body;
        String name = "";
        int hash = main.indexOf('#');
        if (hash >= 0) {
            name = pctDecode(main.substring(hash + 1));
            main = main.substring(0, hash);
        }
        String query = "";
        int question = main.indexOf('?');
        if (question >= 0) {
            query = main.substring(question + 1);
            main = main.substring(0, question);
        }
        main = main.trim();
        if (main.endsWith("/")) main = main.substring(0, main.length() - 1);

        String userPart;
        String hostPort;
        int at = main.lastIndexOf('@');
        if (at >= 0) {
            userPart = main.substring(0, at);
            hostPort = main.substring(at + 1);
        } else {
            // Legacy: ss://base64(method:password@host:port)
            String decoded = base64Decode(pctDecode(main));
            if (decoded == null || !decoded.contains("@"))
                throw new IllegalArgumentException("Shadowsocks URI is malformed (expected ss://base64(method:password)@host:port)");
            int a = decoded.lastIndexOf('@');
            userPart = decoded.substring(0, a);
            hostPort = decoded.substring(a + 1);
        }
        String credentials = base64Decode(pctDecode(userPart));
        if (credentials == null || !credentials.contains(":")) credentials = pctDecode(userPart);
        int colon = credentials.indexOf(':');
        if (colon <= 0) throw new IllegalArgumentException("Shadowsocks URI is missing method:password");
        String method = credentials.substring(0, colon).trim();
        String password = credentials.substring(colon + 1);

        HostPort hp = splitHostPort(hostPort);
        if (hp == null) throw new IllegalArgumentException("Shadowsocks URI has an invalid host:port");

        Profile p = new Profile();
        p.protocol = Profile.Protocol.XRAY;
        p.xrayType = "ss";
        p.xrayUri = uri;
        p.method = method;
        p.password = password;
        p.server = hp.host;
        p.port = hp.port;
        p.network = "tcp";
        p.security = "none";
        p.name = name.isEmpty() ? hp.host : name;
        // SIP003 plugin param (e.g. plugin=v2ray-plugin;tls;host=example.com): stored for reference;
        // the Xray core shadowsocks outbound does not implement SIP003 plugins.
        String plugin = get(parseQuery(query), "plugin", "");
        if (plugin != null && !plugin.trim().isEmpty()) {
            String pl = pctDecode(plugin.trim());
            int semi = pl.indexOf(';');
            if (semi >= 0) {
                p.ssPlugin = pl.substring(0, semi);
                p.ssPluginOpts = pl.substring(semi + 1);
            } else {
                p.ssPlugin = pl;
            }
        }
        return p;
    }

    // ------------------------------------------------------------------
    // Shared helpers
    // ------------------------------------------------------------------

    private static Profile baseProfile(String type, String uri, Split s) {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.XRAY;
        p.xrayType = type;
        p.xrayUri = uri;
        if (s.userInfo != null) {
            // handled by caller
        }
        if (s.hostPort == null) throw new IllegalArgumentException(type + " URI is missing host:port");
        HostPort hp = splitHostPort(s.hostPort);
        if (hp == null) throw new IllegalArgumentException(type + " URI has an invalid host:port");
        p.server = hp.host;
        p.port = hp.port;
        p.name = s.fragment != null && !s.fragment.isEmpty() ? s.fragment : hp.host;
        return p;
    }

    private static class Split {
        String userInfo;
        String hostPort;
        String query;
        String fragment;
    }

    private static Split splitBody(String body) {
        Split s = new Split();
        String rest = body;
        int hash = rest.indexOf('#');
        if (hash >= 0) {
            s.fragment = pctDecode(rest.substring(hash + 1)).trim();
            rest = rest.substring(0, hash);
        }
        // strip query parameters (no '#' left)
        int question = rest.indexOf('?');
        if (question >= 0) {
            s.query = rest.substring(question + 1);
            rest = rest.substring(0, question);
        }
        rest = rest.trim();
        // Drop trailing slash some generators append to the authority
        while (rest.endsWith("/")) rest = rest.substring(0, rest.length() - 1);
        int at = rest.indexOf('@');
        if (at >= 0) {
            s.userInfo = rest.substring(0, at);
            s.hostPort = rest.substring(at + 1);
        } else {
            s.hostPort = rest;
        }
        return s;
    }

    private static class HostPort {
        String host;
        int port;
    }

    static HostPort splitHostPort(String hostPort) {
        if (hostPort == null) return null;
        String h = hostPort.trim();
        // strip path remnants like "/"
        int slash = h.indexOf('/');
        if (slash >= 0) h = h.substring(0, slash);
        String host;
        String portStr;
        if (h.startsWith("[")) {
            int close = h.indexOf(']');
            if (close < 0) return null;
            host = h.substring(1, close);
            int c = h.indexOf(':', close);
            portStr = c >= 0 ? h.substring(c + 1) : "";
        } else {
            int c = h.lastIndexOf(':');
            if (c < 0) return null;
            host = h.substring(0, c);
            portStr = h.substring(c + 1);
        }
        int port = parseIntSafe(portStr, -1);
        if (host.isEmpty() || port <= 0 || port > 65535) return null;
        HostPort hp = new HostPort();
        hp.host = host;
        hp.port = port;
        return hp;
    }

    private static Map<String, String> parseQuery(String query) {
        Map<String, String> map = new HashMap<>();
        if (query == null || query.isEmpty()) return map;
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            if (eq < 0) {
                map.put(pctDecode(pair).toLowerCase(), "");
            } else {
                String k = pctDecode(pair.substring(0, eq)).toLowerCase();
                String v = pctDecode(pair.substring(eq + 1));
                map.put(k, v);
            }
        }
        return map;
    }

    private static String get(Map<String, String> q, String a, String b) {
        if (q.containsKey(a)) return q.get(a);
        if (q.containsKey(b)) return q.get(b);
        return null;
    }

    private static String valueOr(String v, String def) {
        return v == null || v.isEmpty() ? def : v;
    }

    private static int parseIntSafe(String s, int def) {
        try {
            return Integer.parseInt(s.trim());
        } catch (Exception e) {
            return def;
        }
    }

    /** Percent-decodes a URI component ('+' is kept literal). */
    public static String pctDecode(String s) {
        if (s == null) return "";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] raw = s.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < raw.length; i++) {
            byte b = raw[i];
            if (b == '%' && i + 2 < raw.length) {
                int hi = hex(raw[i + 1]);
                int lo = hex(raw[i + 2]);
                if (hi >= 0 && lo >= 0) {
                    out.write((hi << 4) | lo);
                    i += 2;
                    continue;
                }
            }
            out.write(b);
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private static int hex(byte c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    /**
     * Decodes standard or URL-safe Base64, tolerating missing padding and whitespace.
     * Returns null when the input is not valid Base64. Implemented locally so it runs on
     * Android API 24 (java.util.Base64 needs API 26) and on the plain JVM.
     */
    public static String base64Decode(String s) {
        if (s == null) return null;
        String in = s.trim().replace("-", "+").replace("_", "/");
        if (in.isEmpty()) return "";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int buffer = 0;
        int bits = 0;
        for (int i = 0; i < in.length(); i++) {
            char c = in.charAt(i);
            if (c == '=' || c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
            int v;
            if (c >= 'A' && c <= 'Z') v = c - 'A';
            else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
            else if (c >= '0' && c <= '9') v = c - '0' + 52;
            else if (c == '+') v = 62;
            else if (c == '/') v = 63;
            else return null;
            buffer = (buffer << 6) | v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.write((buffer >> bits) & 0xFF);
            }
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
}
