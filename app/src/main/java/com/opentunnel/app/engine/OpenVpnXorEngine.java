package com.opentunnel.app.engine;

import com.opentunnel.app.model.Profile;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java helpers for the OpenVPN 2 engine (libopenvpn-xor.so: OpenVPN 2.7 with the
 * Tunnelblick XOR scramble patch + real auth-user-pass over the Android management
 * interface).
 *
 * The runtime part lives in {@code com.opentunnel.app.service.OpenVpnXorVpnService}, which
 * launches the binary, hosts the unix management socket and builds the VpnService TUN;
 * this class only holds the deterministic config/management text handling so it can be
 * unit tested on the JVM.
 */
public final class OpenVpnXorEngine {

    private OpenVpnXorEngine() {
    }

    public static boolean usesObfs(Profile p) {
        String m = OpenVpnObfs.mode(p);
        return OpenVpnObfs.MODE_OBFS3.equals(m) || OpenVpnObfs.MODE_OBFS4.equals(m);
    }

    /**
     * Builds the complete OpenVPN 2 config text for the bundled binary.
     *
     * @param p                profile (raw .ovpn text or generated minimal client config)
     * @param selfPackage      app package (kept for API symmetry / future directives)
     * @param globalDnsOverride global DNS override (comma separated) or null
     * @param mgmtSocketPath   filesystem path of the unix management socket we listen on
     * @param obfsRelayPort    >0 when obfs3/obfs4 is active: remote is rewritten to
     *                         127.0.0.1:obfsRelayPort with proto tcp-client
     */
    public static String buildConfigText(Profile p, String selfPackage, String globalDnsOverride,
                                         String mgmtSocketPath, int obfsRelayPort) {
        if (p == null) throw new IllegalArgumentException("Profile is required");
        if (mgmtSocketPath == null || mgmtSocketPath.trim().isEmpty()) {
            throw new IllegalArgumentException("Management socket path is required");
        }

        // Base config: raw .ovpn when present, otherwise the minimal generated client config
        // (OpenVpnConfigBuilder also appends dhcp-option DNS lines for the global DNS override).
        String base = OpenVpnConfigBuilder.buildConfigText(p, globalDnsOverride);

        // Transport (UDP / TCP): rewrite every global + <connection>-block proto line so the
        // profile's explicit transport choice actually takes effect at connect time (both for
        // imported .ovpn configs and generated configs).
        if (p.rawConfig != null && !p.rawConfig.trim().isEmpty()) {
            base = OpenVpnConfigRewriter.rewriteProto(base, OpenVpnConfigRewriter.effectiveProto(p));
        }

        // Advanced OpenVPN directives (cipher / auth / TLS min / compression / mssfix /
        // keepalive ping / remote-cert-tls / redirect-gateway / block-ipv6 / custom).
        base = OpenVpnConfigRewriter.applyAdvancedDirectives(base, p);

        // OpenVPN 2.7 ignores connection-profile options that appear after <connection> blocks:
        // hoist trailing key-direction / tls-auth / tls-crypt (incl. inline XML blocks) before
        // the first <connection> block.
        base = OpenVpnConfigRewriter.hoistTrailingConnectionOptions(base);

        // Strip any user-supplied management directives – we own the management channel.
        base = removeLinesStartingWith(base, "management ", "management-client", "management-hold",
                "management-query-passwords", "management-signal", "management-forget-disconnect",
                "management-up-down", "management-log-cache");

        // XOR scramble: canonical directive from the profile replaces any raw scramble line.
        // Placed BEFORE the first <connection> block and also inside EVERY <connection> block
        // so each connection profile actually gets xormethod != 0.
        if (OpenVpnObfs.MODE_XOR.equals(OpenVpnObfs.mode(p))) {
            String scramble = OpenVpnObfs.scrambleDirective(p);
            if (scramble != null && !scramble.isEmpty()) {
                base = OpenVpnConfigRewriter.injectScramble(base, scramble);
            } else {
                base = OpenVpnConfigRewriter.removeScrambleDirectives(base);
            }
        }

        // obfs3/obfs4: OpenVPN connects to our local relay on 127.0.0.1 which speaks the
        // obfs4proxy SOCKS5 PT protocol; original remote/proto/socks-proxy directives go away.
        if (obfsRelayPort > 0) {
            // The local obfs4proxy relay is a single bridge endpoint: drop any <connection>
            // blocks (options after them would be ignored) and point the global config at 127.0.0.1.
            base = OpenVpnConfigRewriter.removeConnectionBlocks(base);
            base = removeLinesStartingWith(base, "remote ", "remote-random", "proto ",
                    "socks-proxy", "http-proxy");
            base = OpenVpnConfigRewriter.insertAtGlobalPoint(base,
                    "proto tcp-client", "remote 127.0.0.1 " + obfsRelayPort);
        }

        // Real auth-user-pass: make sure the config asks for credentials interactively so
        // OpenVPN queries them over the management channel (>PASSWORD:Need 'Auth' ...).
        boolean wantsAuth = OpenVpnConfigBuilder.hasUserPasswordAuth(p) || hasLine(base, "auth-user-pass");
        if (wantsAuth) {
            base = removeLinesStartingWith(base, "auth-user-pass");
            base = OpenVpnConfigRewriter.insertAtGlobalPoint(base, "auth-user-pass");
        }

        // Android TUN / routes / DNS are driven over the unix management socket.
        // These directives MUST land at the global point, before the first <connection>
        // block: appended at EOF they sit after connection blocks, where OpenVPN 2.7
        // ignores connection-profile options (tun-mtu/verb/dev silently dropped).
        List<String> tail = new ArrayList<>();
        tail.add("machine-readable-output");
        tail.add("allow-recursive-routing");
        tail.add("ifconfig-nowarn");
        tail.add("management " + mgmtSocketPath + " unix");
        tail.add("management-client");
        tail.add("management-query-passwords");
        tail.add("management-hold");
        tail.add("setenv IV_GUI_VER \"VPN Client Pro+ 0.5.7\"");
        tail.add("setenv IV_PLAT android");

        // Optional explicit MTU override from the profile (global point, see above).
        // The TUN builder then uses the negotiated IFCONFIG mtu, which reflects this.
        if (p.mtuOverride != null && !p.mtuOverride.trim().isEmpty()) {
            base = removeLinesStartingWith(base, "tun-mtu");
            tail.add("tun-mtu " + p.effectiveMtu());
        } else if (p.setMtu && p.tunnelMtu != null && !p.tunnelMtu.trim().isEmpty()) {
            base = removeLinesStartingWith(base, "tun-mtu");
            tail.add("tun-mtu " + p.effectiveMtu());
        }
        // Safe TCP MSS clamp so full-size segments survive tunnel overhead on
        // restrictive paths; only when the config/profile does not set mssfix itself.
        if (!hasLine(base, "mssfix")) {
            tail.add("mssfix 1360");
        }
        // Keep verb >= 4 while connecting so PUSH_REPLY / route / DNS import lines
        // are in the log when a tunnel comes up but passes no data.
        int verb = configuredVerb(base);
        if (verb < 4) {
            base = removeLinesStartingWith(base, "verb ");
            tail.add("verb 4");
        }
        if (!hasLine(base, "dev ")) {
            tail.add("dev tun");
        }
        return OpenVpnConfigRewriter.insertAtGlobalPoint(base, tail.toArray(new String[0]));
    }

    // ------------------------------------------------------------------
    // Text helpers
    // ------------------------------------------------------------------

    /** Number of connection profiles that carry the injected scramble directive. */
    public static int scrambleApplicationCount(String configText) {
        return OpenVpnConfigRewriter.scrambleApplicationCount(configText);
    }

    /** Removes every line whose trimmed lowercase form starts with one of the prefixes. */
    public static String removeLinesStartingWith(String text, String... prefixes) {
        if (text == null) return "";
        StringBuilder sb = new StringBuilder();
        for (String raw : text.split("\r?\n")) {
            String t = raw.trim().toLowerCase(Locale.ROOT);
            boolean drop = false;
            for (String pre : prefixes) {
                if (t.startsWith(pre.toLowerCase(Locale.ROOT))) {
                    drop = true;
                    break;
                }
            }
            if (!drop) {
                if (sb.length() > 0) sb.append('\n');
                sb.append(raw);
            }
        }
        return sb.toString().trim();
    }

    private static boolean hasLine(String text, String prefix) {
        for (String raw : text.split("\r?\n")) {
            if (raw.trim().toLowerCase(Locale.ROOT).startsWith(prefix)) return true;
        }
        return false;
    }

    private static String appendLine(String base, String line) {
        if (base == null || base.trim().isEmpty()) return line;
        return base.trim() + "\n" + line;
    }

    /**
     * OpenVPN management quoting, identical to ics-openvpn's VpnProfile.openVpnEscape():
     * returns the value wrapped in double quotes when it contains whitespace, quotes,
     * backslashes, '#' or ';' (or is empty).
     */
    public static String openVpnEscape(String unescaped) {
        if (unescaped == null) return "\"\"";
        String escaped = unescaped.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n");
        if (escaped.equals(unescaped) && !escaped.contains(" ") && !escaped.contains("#")
                && !escaped.contains(";") && !escaped.isEmpty() && !escaped.contains("'")) {
            return unescaped;
        }
        return "\"" + escaped + "\"";
    }

    // ------------------------------------------------------------------
    // Management-line parsing
    // ------------------------------------------------------------------

    /** Extracts the single-quoted token from "Need 'OPENTUN' confirmation MSG:tun". */
    public static String parseNeededQuote(String argument) {
        if (argument == null) return "";
        int p1 = argument.indexOf('\'');
        if (p1 < 0) return "";
        int p2 = argument.indexOf('\'', p1 + 1);
        if (p2 < 0) return "";
        return argument.substring(p1 + 1, p2);
    }

    /**
     * Extracts the payload of a >NEED-OK line: everything after " MSG:" (the ics-openvpn /
     * Android-patched OpenVPN prompt format "Need 'IFCONFIG' confirmation MSG:<payload>").
     * Falls back to the text after the first ':' when " MSG:" is absent.
     */
    public static String parseNeedOkPayload(String argument) {
        if (argument == null) return "";
        int idx = argument.indexOf(" MSG:");
        if (idx >= 0) return argument.substring(idx + 5);
        int colon = argument.indexOf(':');
        if (colon >= 0) return argument.substring(colon + 1);
        return "";
    }

    /** ">STATE:1699999.0,CONNECTED,SUCCESS,10.8.0.2" -> "CONNECTED". */
    public static String parseStateName(String argument) {
        if (argument == null) return "";
        String[] parts = argument.split(",", 4);
        return parts.length >= 2 ? parts[1].trim() : "";
    }

    /** ">BYTECOUNT:1234,5678" -> {1234, 5678}; null when malformed. */
    public static long[] parseByteCount(String argument) {
        if (argument == null) return null;
        int comma = argument.indexOf(',');
        if (comma <= 0) return null;
        try {
            long in = Long.parseLong(argument.substring(0, comma).trim());
            long out = Long.parseLong(argument.substring(comma + 1).trim());
            return new long[]{in, out};
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /**
     * Splits the payload of a >NEED-OK ROUTE message ("<network> <netmask> <gateway> [dev
     * <iface>]") into {network, netmask, gateway, device}. device is "" when absent.
     */
    public static String[] parseRoute(String extra) {
        if (extra == null) return null;
        String[] parts = extra.trim().split("\\s+");
        if (parts.length < 3) return null;
        String dev = "";
        if (parts.length >= 5 && "dev".equalsIgnoreCase(parts[3])) dev = parts[4];
        return new String[]{parts[0], parts[1], parts[2], dev};
    }

    /** True when an OpenVPN route's device points at the Android TUN (i.e. route belongs to the VPN). */
    public static boolean isTunDevice(String dev) {
        if (dev == null) return true;
        String d = dev.trim();
        return d.isEmpty() || "(null)".equals(d) || d.startsWith("tun") || "vpnservice-tun".equals(d);
    }

    /**
     * Short secret-free description of a generated config for the profile log
     * (never includes passwords, keys or inline certificates).
     */
    public static String summarize(String configText) {
        if (configText == null) return "(empty)";
        String[] lines = configText.split("\r?\n");
        String remote = "";
        String[] fr = OpenVpnConfigRewriter.firstRemote(configText);
        if (fr != null) remote = fr[0] + ":" + (fr[1].isEmpty() ? "1194" : fr[1]);
        String proto = "";
        boolean scramble = false;
        boolean authPass = false;
        for (String raw : lines) {
            String t = raw.trim().toLowerCase(Locale.ROOT);
            if (t.startsWith("proto ")) {
                proto = t.substring(6).trim();
            } else if (t.startsWith("scramble")) {
                scramble = true;
            } else if (t.startsWith("auth-user-pass")) {
                authPass = true;
            }
        }
        return lines.length + " lines, remote=" + (remote.isEmpty() ? "?" : remote)
                + ", proto=" + (proto.isEmpty() ? "?" : proto)
                + ", scramble=" + (scramble ? "on" : "off")
                + ", auth-user-pass=" + (authPass ? "on" : "off");
    }

    /**
     * Secret-free diagnostic describing WHERE the connection-profile options ended up in the
     * exact text sent to OpenVPN's stdin (1-based line numbers). Used in the connect log so
     * any future log immediately proves whether scramble / key-direction / tls-auth / proto
     * are placed before the first &lt;connection&gt; block and inside every block.
     *
     * Example: "blocks=2 firstConnection=line 12; scramble global=line 11 insideBlocks=2/2;
     * key-direction=line 9; tls-auth=line 10,line 26; proto=udp x2, tcp-client x1; orphaned=0"
     */
    public static String describePlacement(String configText) {
        if (configText == null || configText.isEmpty()) return "(empty)";
        String[] lines = configText.split("\r?\n", -1);
        List<int[]> blocks = OpenVpnConfigRewriter.connectionBlocks(lines);
        int firstConn = OpenVpnConfigRewriter.firstConnectionLine(lines);
        int globalScramble = -1;
        int scrambleInBlocks = 0;
        int orphaned = 0;
        StringBuilder kd = new StringBuilder();
        StringBuilder ta = new StringBuilder();
        StringBuilder proto = new StringBuilder();
        for (int i = 0; i < lines.length; i++) {
            String t = lines[i].trim().toLowerCase(Locale.ROOT);
            if (t.isEmpty() || t.startsWith("#") || t.startsWith(";")) continue;
            boolean inBlock = false;
            for (int[] b : blocks) {
                if (i >= b[0] && i < b[1]) {
                    inBlock = true;
                    break;
                }
            }
            // A connection-profile option outside any block that appears after the first
            // <connection> block would be ignored by OpenVPN 2.7.
            boolean afterFirstConn = firstConn >= 0 && i > firstConn && !inBlock;
            if (t.startsWith("scramble")) {
                if (inBlock) scrambleInBlocks++;
                else if (globalScramble < 0 && (firstConn < 0 || i < firstConn)) globalScramble = i + 1;
                else if (afterFirstConn) orphaned++;
            } else if (t.startsWith("key-direction")) {
                if (afterFirstConn) orphaned++;
                else appendIfMissing(kd, "line " + (i + 1));
            } else if (t.startsWith("tls-auth") || t.startsWith("tls-crypt")) {
                if (afterFirstConn) orphaned++;
                else appendIfMissing(ta, "line " + (i + 1));
            } else if (t.startsWith("proto ")) {
                String v = t.substring(6).trim().split("\\s+")[0];
                if (afterFirstConn) orphaned++;
                proto.append(proto.length() == 0 ? "" : ", ").append(v);
            }
        }
        int blocksWithScramble = 0;
        for (int[] b : blocks) {
            for (int i = b[0]; i < b[1]; i++) {
                if (lines[i].trim().toLowerCase(Locale.ROOT).startsWith("scramble")) {
                    blocksWithScramble++;
                    break;
                }
            }
        }
        return "blocks=" + blocks.size()
                + " firstConnection=" + (firstConn < 0 ? "none" : "line " + (firstConn + 1))
                + "; scramble global=" + (globalScramble < 0 ? "none" : "line " + globalScramble)
                + " insideBlocks=" + blocksWithScramble + "/" + blocks.size()
                + (blocks.isEmpty() ? "" : " (scramble lines inside blocks: " + scrambleInBlocks + ")")
                + "; key-direction=" + (kd.length() == 0 ? "none" : kd)
                + "; tls-auth/crypt=" + (ta.length() == 0 ? "none" : ta)
                + "; proto=" + (proto.length() == 0 ? "none" : proto)
                + "; orphanedAfterFirstBlock=" + orphaned;
    }

    private static void appendIfMissing(StringBuilder sb, String value) {
        if (sb.length() > 0) sb.append(',');
        sb.append(value);
    }

    // ------------------------------------------------------------------
    // Secret-free diagnostics (0.5.4)
    // ------------------------------------------------------------------

    private static final Pattern KEY_DIRECTION = Pattern.compile("(?im)^\\s*key-direction\\s+(\\S+)");
    private static final Pattern TLS_AUTH_BLOCK = Pattern.compile("(?s)<tls-auth>(.*?)</tls-auth>");
    private static final Pattern CA_BLOCK = Pattern.compile("(?s)<ca>(.*?)</ca>");
    private static final Pattern CERT_BLOCK = Pattern.compile("(?s)<cert>(.*?)</cert>");
    private static final Pattern KEY_BLOCK = Pattern.compile("(?s)<key>(.*?)</key>");

    /** Verbosity requested by the config's `verb N` line (default 1 when absent). */
    public static int configuredVerb(String configText) {
        if (configText == null) return 1;
        int v = 1;
        for (String raw : configText.split("\\r?\\n")) {
            String t = raw.trim().toLowerCase(Locale.ROOT);
            if (t.startsWith("verb ")) {
                try {
                    v = Integer.parseInt(t.substring(5).trim().split("\\s+")[0]);
                } catch (NumberFormatException ignored) {
                }
            }
        }
        return Math.max(0, v);
    }

    /**
     * Secret-free diagnostics for the TLS / static-key material in the generated config:
     * only counts, sizes and presence flags — never any key, certificate or mask bytes.
     *
     * Example: "key-direction=1; tls-auth=inline 16 line(s), 512 hex chars = 256 bytes (standard);
     * ca=2 cert(s); client-cert=yes; private-key=yes"
     */
    public static String describeCryptoMaterials(String configText) {
        if (configText == null || configText.isEmpty()) return "(empty)";
        StringBuilder out = new StringBuilder();

        Matcher kd = KEY_DIRECTION.matcher(configText);
        String direction = "-";
        while (kd.find()) direction = kd.group(1);
        out.append("key-direction=").append(direction);

        Matcher ta = TLS_AUTH_BLOCK.matcher(configText);
        if (ta.find()) {
            String block = ta.group(1);
            int keyLines = 0;
            int hexChars = 0;
            boolean hexOk = true;
            boolean beginMarker = false;
            boolean endMarker = false;
            for (String raw : block.split("\\r?\\n")) {
                String t = raw.trim();
                if (t.isEmpty() || t.startsWith("#")) continue;
                if (t.startsWith("-----BEGIN OpenVPN Static key")) {
                    beginMarker = true;
                    continue;
                }
                if (t.startsWith("-----END OpenVPN Static key")) {
                    endMarker = true;
                    continue;
                }
                if (t.matches("[0-9a-fA-F]+")) {
                    keyLines++;
                    hexChars += t.length();
                } else {
                    hexOk = false;
                }
            }
            int keyBytes = hexChars / 2;
            boolean standard = hexOk && beginMarker && endMarker && (keyBytes == 128 || keyBytes == 256);
            out.append("; tls-auth=inline ").append(keyLines).append(" line(s), ")
                    .append(hexChars).append(" hex chars = ").append(keyBytes).append(" bytes")
                    .append(standard ? " (standard)" : " (non-standard!)");
        } else if (configText.toLowerCase(Locale.ROOT).contains("tls-auth ")) {
            out.append("; tls-auth=file reference (not inline)");
        } else {
            out.append("; tls-auth=none");
        }

        Matcher ca = CA_BLOCK.matcher(configText);
        int caCerts = 0;
        if (ca.find()) {
            String b = ca.group(1);
            int idx = 0;
            while ((idx = b.indexOf("-----BEGIN CERTIFICATE-----", idx)) >= 0) {
                caCerts++;
                idx += 5;
            }
        }
        out.append("; ca=").append(caCerts).append(" cert(s)");

        Matcher cert = CERT_BLOCK.matcher(configText);
        boolean clientCert = cert.find() && cert.group(1).contains("BEGIN CERTIFICATE");
        out.append("; client-cert=").append(clientCert ? "yes" : "no");

        Matcher key = KEY_BLOCK.matcher(configText);
        boolean privateKey = key.find() && key.group(1).contains("PRIVATE KEY");
        out.append("; private-key=").append(privateKey ? "yes" : "no");

        return out.toString();
    }

    /**
     * Secret-free summary of the `scramble` directives in the generated config (method and
     * mask length only — the mask itself is never printed).
     *
     * Example: "2 directive(s) [obfuscate maskLen=8 (quoted)]; global=1, inBlocks=1"
     */
    public static String describeScramble(String configText) {
        if (configText == null || configText.isEmpty()) return "(empty)";
        String[] lines = configText.split("\\r?\\n", -1);
        List<int[]> blocks = OpenVpnConfigRewriter.connectionBlocks(lines);
        int total = 0;
        int global = 0;
        int inBlocks = 0;
        StringBuilder detail = new StringBuilder();
        for (int i = 0; i < lines.length; i++) {
            String t = lines[i].trim();
            String lower = t.toLowerCase(Locale.ROOT);
            if (!(lower.equals("scramble") || lower.startsWith("scramble ") || lower.startsWith("scramble\t"))) continue;
            total++;
            String rest = t.length() > 8 ? t.substring(8).trim() : "";
            String method = rest;
            String mask = "";
            int sp = -1;
            for (int k = 0; k < rest.length(); k++) {
                if (Character.isWhitespace(rest.charAt(k))) {
                    sp = k;
                    break;
                }
            }
            if (sp >= 0) {
                method = rest.substring(0, sp);
                mask = rest.substring(sp + 1).trim();
            }
            boolean quoted = mask.length() >= 2 && mask.startsWith("\"") && mask.endsWith("\"");
            int maskLen = quoted ? mask.length() - 2 : mask.length();
            if (detail.length() > 0) detail.append(", ");
            detail.append(method.isEmpty() ? "?" : method)
                    .append(" maskLen=").append(maskLen)
                    .append(mask.isEmpty() ? " (no mask)" : (quoted ? " (quoted)" : ""));
            boolean inBlock = false;
            for (int[] b : blocks) {
                if (i >= b[0] && i < b[1]) {
                    inBlock = true;
                    break;
                }
            }
            if (inBlock) inBlocks++;
            else global++;
        }
        if (total == 0) return "0 directive(s)";
        return total + " directive(s) [" + detail + "]; global=" + global + ", inBlocks=" + inBlocks;
    }

    // ------------------------------------------------------------------
    // TUN route / DNS decisions (pure, unit-tested)
    // ------------------------------------------------------------------

    /** Explicit routing intent found in the generated config text. */
    public static final class ConfigIntent {
        public boolean routeNopull;
        public boolean redirectGateway;
        public boolean pullFilterIgnoresRedirect;
        public boolean blockIpv6;

        public String describe() {
            return "route-nopull=" + routeNopull + ", redirect-gateway=" + redirectGateway
                    + ", pull-filter-ignore-redirect=" + pullFilterIgnoresRedirect
                    + ", block-ipv6=" + blockIpv6;
        }
    }

    public static ConfigIntent configIntent(String configText) {
        ConfigIntent in = new ConfigIntent();
        if (configText == null) return in;
        for (String raw : configText.split("\r?\n")) {
            String t = raw.trim().toLowerCase(Locale.ROOT);
            if (t.isEmpty() || t.startsWith("#") || t.startsWith(";")) continue;
            if (t.equals("route-nopull") || t.startsWith("route-nopull ") || t.startsWith("route-nopull\t")) {
                in.routeNopull = true;
            } else if (t.startsWith("redirect-gateway")) {
                in.redirectGateway = true;
            } else if (t.startsWith("block-ipv6")) {
                in.blockIpv6 = true;
            } else if (t.startsWith("pull-filter") && t.contains("ignore")
                    && (t.contains("redirect-gateway") || t.contains("\"route"))) {
                in.pullFilterIgnoresRedirect = true;
            }
        }
        return in;
    }

    /** Normalised IPv4 CIDR (host bits masked), or null when invalid. */
    public static String normalizeRoute4(String ip, int prefix) {
        String net = NetUtils.normalizeIpv4Network(ip, prefix);
        return net == null ? null : net + "/" + prefix;
    }

    /** Normalised IPv6 CIDR (host bits masked), or null when invalid. */
    public static String normalizeRoute6(String ip, int prefix) {
        String net = NetUtils.normalizeIpv6Network(ip, prefix);
        return net == null ? null : net + "/" + prefix;
    }

    /** True when the route list already covers the whole IPv4 space (0.0.0.0/0 or both /1s). */
    public static boolean coversDefaultRoute4(List<String> routes4) {
        if (routes4 == null) return false;
        boolean low = false, high = false;
        for (String r : routes4) {
            if (r == null) continue;
            String[] c = NetUtils.splitCidr(r.trim());
            int prefix;
            try {
                prefix = Integer.parseInt(c[1]);
            } catch (Exception e) {
                continue;
            }
            String norm = normalizeRoute4(c[0], prefix);
            if ("0.0.0.0/0".equals(norm)) return true;
            if ("0.0.0.0/1".equals(norm)) low = true;
            if ("128.0.0.0/1".equals(norm)) high = true;
        }
        return low && high;
    }

    /** True when the route list already covers the whole IPv6 space (::/0 or both /1s). */
    public static boolean coversDefaultRoute6(List<String> routes6) {
        if (routes6 == null) return false;
        boolean low = false, high = false;
        for (String r : routes6) {
            if (r == null) continue;
            String[] c = NetUtils.splitCidr(r.trim());
            int prefix;
            try {
                prefix = Integer.parseInt(c[1]);
            } catch (Exception e) {
                continue;
            }
            String norm = normalizeRoute6(c[0], prefix);
            if ("::/0".equals(norm)) return true;
            if ("::/1".equals(norm)) low = true;
            if ("8000::/1".equals(norm)) high = true;
        }
        return low && high;
    }

    /**
     * Whether the TUN builder must add the def1 default route (0.0.0.0/1 + 128.0.0.0/1)
     * itself. This is the "tunnel up, no data" fix: many servers push only the tunnel
     * subnet (or redirect-gateway is lost), and without a default route Android sends
     * app traffic outside the TUN. Explicit split-tunnel intent is respected:
     * route-nopull, a pull-filter ignoring redirect-gateway, or user-configured
     * include routes all suppress the fallback.
     */
    public static boolean shouldAddDefaultRoute4(List<String> routes4, ConfigIntent intent,
                                                 boolean hasExplicitIncludeRoutes) {
        if (coversDefaultRoute4(routes4)) return false;
        if (intent != null && (intent.routeNopull || intent.pullFilterIgnoresRedirect)) return false;
        if (hasExplicitIncludeRoutes) return false;
        return true;
    }

    /** Reason string for the default-route decision, for the connect log. */
    public static String defaultRouteDecision(List<String> routes4, ConfigIntent intent,
                                              boolean hasExplicitIncludeRoutes) {
        if (coversDefaultRoute4(routes4)) return "pushed routes already cover default";
        if (intent != null && intent.routeNopull) return "route-nopull set (explicit split tunnel)";
        if (intent != null && intent.pullFilterIgnoresRedirect) {
            return "pull-filter ignores redirect-gateway (explicit split tunnel)";
        }
        if (hasExplicitIncludeRoutes) return "explicit include routes configured (split tunnel)";
        return "no pushed default route — adding 0.0.0.0/1 + 128.0.0.0/1 fallback";
    }

    /**
     * DNS servers to add when none were pushed/configured, so name resolution works
     * inside the tunnel. Empty when at least one DNS server was already added.
     * Uses the configured default DNS first, then 1.1.1.1 / 8.8.8.8.
     */
    public static List<String> dnsFallback(int dnsAlreadyAdded, String configuredDefaultDns) {
        List<String> out = new ArrayList<>();
        if (dnsAlreadyAdded > 0) return out;
        if (configuredDefaultDns != null) {
            for (String part : configuredDefaultDns.trim().split("[,;\\s]+")) {
                String s = part.trim();
                if ((NetUtils.isIpv4Literal(s) || NetUtils.isIpv6Literal(s)) && !out.contains(s)) {
                    out.add(s);
                }
            }
        }
        for (String s : new String[]{"1.1.1.1", "8.8.8.8"}) {
            if (!out.contains(s)) out.add(s);
            if (out.size() >= 2) break;
        }
        return out;
    }

    /** Redacts auth-token values from a PUSH_REPLY / options-import log line. */
    public static String redactPushReply(String line) {
        if (line == null) return "";
        return line.replaceAll("(?i)(auth-token\\s+)\\S+", "$1<redacted>");
    }

    /** Builds list of normalized CIDR strings from (address, netmask) for tests/util. */
    public static List<String> routeCidrs(List<String> routes) {
        List<String> out = new ArrayList<>();
        if (routes == null) return out;
        for (String r : routes) {
            if (r != null && !r.trim().isEmpty()) out.add(r.trim());
        }
        return out;
    }
}
