package com.opentunnel.app.parsing;

import com.opentunnel.app.model.Profile;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Universal clipboard importer: auto-detects every supported VPN config format from raw
 * clipboard text. Pure Java (no Android dependencies) so it can be unit tested on the JVM.
 *
 * Supported inputs:
 *  - multi-line URI batches (mixed protocols allowed):
 *      vless:// vmess:// trojan://     -> Profile.Protocol.XRAY
 *      ss://                           -> Profile.Protocol.SHADOWSOCKS
 *      ssh://[user[:pass]@]host[:port][#name]            -> SSH
 *      openconnect://[user[:pass]@]host[:port][#name]    -> OPENCONNECT
 *      sstp://[user[:pass]@]host[:port][#name]           -> SSTP
 *      ikev2://host[:port][#name]                        -> IKEV2
 *      wireguard:// / wg:// [privatekey@]host:port?...   -> WIREGUARD
 *  - AmneziaWG config text ([Interface]/[Peer] with Jc/Jmin/Jmax/S1/S2/H1..H4) -> AMNEZIAWG
 *  - WireGuard config text ([Interface]/[Peer])                                   -> WIREGUARD
 *  - OpenVPN .ovpn config text                                                    -> OPENVPN
 *  - Raw Xray JSON config ({ "outbounds": [...] })                                -> XRAY
 */
public final class ClipboardImporter {

    private ClipboardImporter() {
    }

    /** Import result: parsed profiles plus how many candidate lines could not be parsed. */
    public static final class Result {
        public final List<Profile> profiles = new ArrayList<>();
        public int skipped = 0;

        public boolean isEmpty() {
            return profiles.isEmpty();
        }
    }

    /** Auto-detects and parses every supported config found in the clipboard text. */
    public static Result importText(String rawText) {
        Result result = new Result();
        String text = normalize(rawText);
        if (text.isEmpty()) return result;

        // Whole-document formats first (they span multiple lines).
        if (text.startsWith("{")) {
            try {
                Profile p = Parsers.autoDetect(text, null);
                if (p != null) result.profiles.add(p);
                return result;
            } catch (Exception ignored) {
                // fall through to line-by-line (e.g. JSON lines mixed with URIs)
            }
        }
        if (WgConfParser.looksLikeWgConf(text)) {
            try {
                result.profiles.add(WgConfParser.parse(text));
            } catch (Exception e) {
                result.skipped++;
            }
            return result;
        }
        if (looksLikeOpenVpn(text)) {
            try {
                result.profiles.add(OpenVpnBulkImporter.parseOpenVpn(text, ""));
            } catch (Exception e) {
                result.skipped++;
            }
            return result;
        }

        // URI batch: one share link per line, protocols may be mixed.
        for (String rawLine : text.split("\n")) {
            String line = rawLine.trim();
            if (line.isEmpty()) continue;
            if (line.startsWith("#") || line.startsWith("//")) continue;
            try {
                result.profiles.add(parseUriLine(line));
            } catch (Exception e) {
                result.skipped++;
            }
        }
        return result;
    }

    /** Returns true when the text looks like an OpenVPN client config. */
    public static boolean looksLikeOpenVpn(String text) {
        if (text == null) return false;
        String lower = text.toLowerCase(Locale.ROOT);
        if (lower.contains("[interface]") && lower.contains("privatekey")) return false;
        boolean hasRemote = false;
        for (String l : lower.split("\n")) {
            if (l.trim().startsWith("remote ")) {
                hasRemote = true;
                break;
            }
        }
        if (!hasRemote) return false;
        return lower.contains("client") || lower.contains("dev tun") || lower.contains("<ca>")
                || lower.contains("<cert>") || lower.contains("proto ") || lower.contains("cipher ")
                || lower.contains("auth-user-pass") || lower.contains("remote-cert-tls");
    }

    /** Strips UTF-8 BOM, normalizes CRLF/CR to LF and trims. */
    public static String normalize(String raw) {
        if (raw == null) return "";
        String t = raw;
        if (t.startsWith("\uFEFF")) t = t.substring(1);
        t = t.replace("\r\n", "\n").replace('\r', '\n');
        return t.trim();
    }

    // ------------------------------------------------------------------
    // URI line parsing
    // ------------------------------------------------------------------

    public static Profile parseUriLine(String line) {
        if (line == null) throw new IllegalArgumentException("Empty line");
        String l = line.trim();
        String lower = l.toLowerCase(Locale.ROOT);
        if (lower.startsWith("vless://") || lower.startsWith("vmess://") || lower.startsWith("trojan://")) {
            return XrayUriParser.parse(l);
        }
        if (lower.startsWith("ss://")) {
            return XrayUriParser.parseShadowsocksProfile(l);
        }
        if (lower.startsWith("ssh://")) {
            return parseSsh(l);
        }
        if (lower.startsWith("openconnect://")) {
            return parseOpenConnect(l);
        }
        if (lower.startsWith("sstp://")) {
            return parseSstp(l);
        }
        if (lower.startsWith("ikev2://")) {
            return parseIkev2(l);
        }
        if (lower.startsWith("wireguard://") || lower.startsWith("wg://")) {
            return parseWireguard(l);
        }
        throw new IllegalArgumentException("Unsupported URI scheme");
    }

    private static Profile parseSsh(String raw) {
        Parts p = splitUri(raw);
        Profile prof = new Profile();
        prof.protocol = Profile.Protocol.SSH;
        prof.server = p.host;
        prof.port = p.port(22);
        prof.sshKeepalive = "30";
        prof.sshSocksPort = "0";
        if (p.userinfo != null) {
            int c = p.userinfo.indexOf(':');
            if (c >= 0) {
                prof.username = pctDecode(p.userinfo.substring(0, c));
                prof.password = pctDecode(p.userinfo.substring(c + 1));
            } else {
                prof.username = pctDecode(p.userinfo);
            }
        }
        if (p.params.containsKey("keepalive")) prof.sshKeepalive = p.params.get("keepalive");
        prof.name = nameOr(p, prof.server);
        return prof;
    }

    private static Profile parseOpenConnect(String raw) {
        Parts p = splitUri(raw);
        Profile prof = new Profile();
        prof.protocol = Profile.Protocol.OPENCONNECT;
        prof.server = p.host;
        prof.port = p.port(443);
        applyUserInfo(prof, p);
        prof.name = nameOr(p, prof.server);
        return prof;
    }

    private static Profile parseSstp(String raw) {
        Parts p = splitUri(raw);
        Profile prof = new Profile();
        prof.protocol = Profile.Protocol.SSTP;
        prof.server = p.host;
        prof.port = p.port(443);
        applyUserInfo(prof, p);
        prof.sstpIgnoreCert = true;
        prof.sstpPpp = "mschapv2";
        prof.sstpTls = "tls1_2";
        prof.name = nameOr(p, prof.server);
        return prof;
    }

    private static Profile parseIkev2(String raw) {
        Parts p = splitUri(raw);
        Profile prof = new Profile();
        prof.protocol = Profile.Protocol.IKEV2;
        prof.server = p.host;
        prof.port = p.port(500);
        applyUserInfo(prof, p);
        prof.name = nameOr(p, prof.server);
        return prof;
    }

    private static Profile parseWireguard(String raw) {
        Parts p = splitUri(raw);
        Profile prof = new Profile();
        prof.protocol = Profile.Protocol.WIREGUARD;
        prof.server = p.host;
        prof.port = p.port(51820);
        if (p.userinfo != null && !p.userinfo.trim().isEmpty()) {
            prof.privateKey = pctDecode(p.userinfo.trim());
        }
        if (p.params.containsKey("privatekey")) prof.privateKey = p.params.get("privatekey");
        if (p.params.containsKey("publickey")) prof.publicKey = p.params.get("publickey");
        if (p.params.containsKey("presharedkey")) prof.presharedKey = p.params.get("presharedkey");
        if (p.params.containsKey("address")) prof.address = p.params.get("address");
        if (p.params.containsKey("allowedips")) prof.allowedIps = p.params.get("allowedips");
        if (p.params.containsKey("keepalive")) prof.keepalive = p.params.get("keepalive");
        if (p.params.containsKey("mtu")) prof.wgMtu = p.params.get("mtu");
        if (p.params.containsKey("dns")) prof.dnsOverride = p.params.get("dns");
        prof.endpoint = prof.server + ":" + prof.port;
        prof.name = nameOr(p, prof.server);
        return prof;
    }

    private static void applyUserInfo(Profile prof, Parts p) {
        if (p.userinfo == null) return;
        int c = p.userinfo.indexOf(':');
        if (c >= 0) {
            prof.username = pctDecode(p.userinfo.substring(0, c));
            prof.password = pctDecode(p.userinfo.substring(c + 1));
        } else {
            prof.username = pctDecode(p.userinfo);
        }
    }

    private static String nameOr(Parts p, String fallback) {
        if (p.fragment != null && !p.fragment.isEmpty()) return p.fragment;
        return fallback;
    }

    // ------------------------------------------------------------------
    // URI splitting helpers
    // ------------------------------------------------------------------

    private static final class Parts {
        String userinfo;
        String host = "";
        String portText = "";
        String fragment;
        final Map<String, String> params = new LinkedHashMap<>();

        int port(int def) {
            if (portText == null || portText.trim().isEmpty()) return def;
            try {
                int v = Integer.parseInt(portText.trim());
                return v > 0 && v <= 65535 ? v : def;
            } catch (NumberFormatException e) {
                return def;
            }
        }
    }

    private static Parts splitUri(String raw) {
        String s = raw.trim();
        int schemeEnd = s.indexOf("://");
        String rest = schemeEnd >= 0 ? s.substring(schemeEnd + 3) : s;
        Parts p = new Parts();

        int hash = rest.indexOf('#');
        if (hash >= 0) {
            p.fragment = pctDecode(rest.substring(hash + 1)).trim();
            rest = rest.substring(0, hash);
        }
        int q = rest.indexOf('?');
        if (q >= 0) {
            parseQueryInto(rest.substring(q + 1), p.params);
            rest = rest.substring(0, q);
        }
        int slash = rest.indexOf('/');
        if (slash >= 0) rest = rest.substring(0, slash);

        int at = rest.lastIndexOf('@');
        if (at >= 0) {
            p.userinfo = rest.substring(0, at);
            rest = rest.substring(at + 1);
        }

        if (rest.startsWith("[")) {
            int close = rest.indexOf(']');
            if (close < 0) throw new IllegalArgumentException("Invalid host");
            p.host = rest.substring(1, close);
            if (close + 1 < rest.length() && rest.charAt(close + 1) == ':') {
                p.portText = rest.substring(close + 2);
            }
        } else {
            int colon = rest.lastIndexOf(':');
            if (colon >= 0) {
                p.host = rest.substring(0, colon);
                p.portText = rest.substring(colon + 1);
            } else {
                p.host = rest;
            }
        }
        p.host = pctDecode(p.host).trim();
        if (p.host.isEmpty()) throw new IllegalArgumentException("Missing host");
        return p;
    }

    private static void parseQueryInto(String query, Map<String, String> out) {
        if (query == null || query.isEmpty()) return;
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            if (eq >= 0) {
                String k = pctDecode(pair.substring(0, eq)).toLowerCase(Locale.ROOT);
                String v = pctDecode(pair.substring(eq + 1));
                out.put(k, v);
            } else {
                out.put(pctDecode(pair).toLowerCase(Locale.ROOT), "");
            }
        }
    }

    /** Percent-decodes a URI component as UTF-8; '+' is kept literally. */
    public static String pctDecode(String s) {
        if (s == null) return "";
        if (s.indexOf('%') < 0) return s;
        ByteArrayOutputStream bos = new ByteArrayOutputStream(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length()) {
                int hi = Character.digit(s.charAt(i + 1), 16);
                int lo = Character.digit(s.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    bos.write((hi << 4) | lo);
                    i += 2;
                    continue;
                }
            }
            byte[] enc = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
            bos.write(enc, 0, enc.length);
        }
        return new String(bos.toByteArray(), StandardCharsets.UTF_8);
    }
}
