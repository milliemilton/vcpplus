package com.opentunnel.app.engine;

import com.opentunnel.app.model.Profile;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Pure-Java rewriting helpers for OpenVPN configs (raw .ovpn text):
 *   - UDP / TCP transport switch: rewrites every global and per-&lt;connection&gt; `proto` line
 *     plus the optional third protocol token of `remote host port proto`, and injects a
 *     `proto` directive when the config has none.
 *   - Connection-block-aware option injection: in OpenVPN 2.7 options placed AFTER a
 *     &lt;connection&gt; block are ignored ("ignored by previous &lt;connection&gt; blocks"), so
 *     global options (scramble, advanced directives) are placed BEFORE the first
 *     &lt;connection&gt; block, and scramble is also applied inside every &lt;connection&gt; block.
 *   - Trailing `key-direction` / `tls-auth` / `tls-crypt` hoisting before the first
 *     &lt;connection&gt; block.
 *   - Advanced options: cipher (data-ciphers), auth, tls-version-min, compression, mssfix,
 *     ping/ping-restart, remote-cert-tls server, redirect-gateway def1, block-ipv6 and custom
 *     directives.
 */
public final class OpenVpnConfigRewriter {

    private OpenVpnConfigRewriter() {
    }

    // ------------------------------------------------------------------
    // Transport (UDP / TCP)
    // ------------------------------------------------------------------

    /** Normalises "udp"/"UDP"/"tcp"/"TCP" to "udp" or "tcp"; "" when unknown. */
    public static String normalizeProto(String raw) {
        if (raw == null) return "";
        String p = raw.trim().toLowerCase(Locale.ROOT);
        if (p.startsWith("tcp")) return "tcp";
        if (p.startsWith("udp")) return "udp";
        return "";
    }

    private static boolean isProtoToken(String t) {
        String s = t == null ? "" : t.trim().toLowerCase(Locale.ROOT);
        return s.equals("udp") || s.equals("udp4") || s.equals("udp6")
                || s.equals("tcp") || s.equals("tcp-client") || s.equals("tcp4")
                || s.equals("tcp4-client") || s.equals("tcp6") || s.equals("tcp6-client")
                || s.equals("tcp-server") || s.equals("udp4-client") || s.equals("udp6-client");
    }

    /** First `proto` line or `remote host port proto` protocol token in raw config. */
    public static String protoFromRaw(String raw) {
        if (raw == null || raw.isEmpty()) return "";
        for (String line : raw.split("\\r?\\n")) {
            String t = line.trim();
            if (t.isEmpty() || t.startsWith("#") || t.startsWith(";")) continue;
            String lower = t.toLowerCase(Locale.ROOT);
            if (lower.startsWith("proto ")) {
                String p = normalizeProto(t.substring(6).trim().split("\\s+")[0]);
                if (!p.isEmpty()) return p;
            } else if (lower.startsWith("remote ")) {
                String[] parts = t.split("\\s+");
                if (parts.length >= 4 && isProtoToken(parts[3])) {
                    String p = normalizeProto(parts[3]);
                    if (!p.isEmpty()) return p;
                }
            }
        }
        return "";
    }

    /**
     * First `remote host [port [proto]]` directive in raw .ovpn text, skipping comments.
     * Handles a remote that shares the line with a `<connection>` opening tag
     * (`<connection> remote host 80 udp`) and remotes inside `<connection>` blocks.
     * Returns {host, portString} (portString "" when no numeric port was given), or null.
     */
    public static String[] firstRemote(String raw) {
        if (raw == null || raw.isEmpty()) return null;
        for (String rawLine : raw.split("\\r?\\n")) {
            String t = rawLine.trim();
            if (t.isEmpty() || t.startsWith("#") || t.startsWith(";")) continue;
            String lower = t.toLowerCase(Locale.ROOT);
            if (lower.startsWith("<connection")) {
                int gt = t.indexOf('>');
                if (gt < 0) continue;
                t = t.substring(gt + 1).trim();
                if (t.isEmpty()) continue;
                lower = t.toLowerCase(Locale.ROOT);
            }
            if (!lower.startsWith("remote ") && !lower.startsWith("remote\t")) continue;
            String[] parts = t.split("\\s+");
            if (parts.length < 2 || parts[1].isEmpty()) continue;
            String host = parts[1];
            String port = "";
            if (parts.length >= 3 && parts[2].matches("\\d+")) {
                port = parts[2];
            }
            return new String[]{host, port};
        }
        return null;
    }

    /**
     * Keeps profile.server / profile.port synced with the first `remote` line of rawConfig
     * (OpenVPN's default port 1194 is used when the remote line omits the port).
     * Returns true when at least one field changed.
     */
    public static boolean syncRemoteFields(Profile p) {
        if (p == null || p.rawConfig == null || p.rawConfig.trim().isEmpty()) return false;
        String[] r = firstRemote(p.rawConfig);
        if (r == null) return false;
        boolean changed = false;
        String host = r[0] == null ? "" : r[0].trim();
        if (!host.isEmpty() && !host.equals(p.server)) {
            p.server = host;
            changed = true;
        }
        int port = 1194;
        if (r[1] != null && !r[1].isEmpty()) {
            int parsed = -1;
            try {
                parsed = Integer.parseInt(r[1].trim());
            } catch (NumberFormatException ignored) {
            }
            if (parsed > 0 && parsed <= 65535) port = parsed;
        }
        if (port != p.port) {
            p.port = port;
            changed = true;
        }
        return changed;
    }

    /** Effective transport for the profile: explicit ovpnProto first, else raw config, else udp. */
    public static String effectiveProto(Profile p) {
        String explicit = normalizeProto(p == null ? null : p.ovpnProto);
        if (!explicit.isEmpty()) return explicit;
        String raw = protoFromRaw(p == null ? null : p.rawConfig);
        if (!raw.isEmpty()) return raw;
        return "udp";
    }

    /** OpenVPN `proto` value for the chosen transport ("udp" or "tcp-client"). */
    public static String protoDirective(String proto) {
        return "tcp".equals(normalizeProto(proto)) ? "tcp-client" : "udp";
    }

    /** Rewrites an existing proto token for the target transport, preserving 4/6 family suffixes. */
    private static String rewriteProtoToken(String token, String target) {
        String t = token.toLowerCase(Locale.ROOT);
        boolean tcp = "tcp".equals(target);
        boolean family4 = t.contains("4");
        boolean family6 = t.contains("6");
        if (tcp) {
            if (family4) return "tcp4-client";
            if (family6) return "tcp6-client";
            return "tcp-client";
        }
        if (family4) return "udp4";
        if (family6) return "udp6";
        return "udp";
    }

    /**
     * Rewrites every `proto ...` line and every `remote host port proto` third token in the
     * config (global and inside &lt;connection&gt; blocks). When the config has no proto line a
     * global `proto ...` is injected before the first &lt;connection&gt; block.
     */
    public static String rewriteProto(String raw, String proto) {
        String target = normalizeProto(proto);
        if (target.isEmpty()) target = "udp";
        if (raw == null) raw = "";
        String[] lines = raw.split("\\r?\\n", -1);
        List<String> out = new ArrayList<>();
        boolean sawProto = false;
        for (String line : lines) {
            String lead = leadingWhitespace(line);
            String t = line.trim();
            if (t.isEmpty() || t.startsWith("#") || t.startsWith(";")) {
                out.add(line);
                continue;
            }
            String lower = t.toLowerCase(Locale.ROOT);
            if (lower.startsWith("proto ") && t.split("\\s+").length >= 2) {
                String[] parts = t.split("\\s+");
                String newTok = rewriteProtoToken(parts[1], target);
                StringBuilder sb = new StringBuilder(lead).append("proto ").append(newTok);
                for (int i = 2; i < parts.length; i++) sb.append(' ').append(parts[i]);
                out.add(sb.toString());
                sawProto = true;
                continue;
            }
            if (lower.startsWith("remote ")) {
                String[] parts = t.split("\\s+");
                // remote host [port [proto]]
                if (parts.length >= 4 && isProtoToken(parts[3])) {
                    String newTok = rewriteProtoToken(parts[3], target);
                    out.add(lead + "remote " + parts[1] + " " + parts[2] + " " + newTok);
                    continue;
                }
            }
            out.add(line);
        }
        String result = join(out);
        if (!sawProto) {
            result = insertAtGlobalPoint(result, "proto " + protoDirective(target));
        }
        return result;
    }

    /**
     * Applies the profile's transport choice to raw config and (re)writes `ovpnProto`.
     * Used by both the editor on save and the engine at connect time.
     */
    public static String applyTransport(Profile p) {
        if (p == null) return "";
        String proto = effectiveProto(p);
        p.ovpnProto = proto;
        if (p.rawConfig != null && !p.rawConfig.trim().isEmpty()) {
            p.rawConfig = rewriteProto(p.rawConfig, proto);
        }
        return p.rawConfig;
    }

    // ------------------------------------------------------------------
    // Connection blocks
    // ------------------------------------------------------------------

    /** Tolerant `<connection>` opening-tag test (case-insensitive, optional attributes/whitespace). */
    static boolean isConnectionOpen(String line) {
        if (line == null) return false;
        String t = line.trim().toLowerCase(Locale.ROOT);
        if (!t.startsWith("<connection")) return false;
        int gt = t.indexOf('>');
        return gt > 0 && t.substring("<connection".length(), gt).trim().isEmpty();
    }

    /** Tolerant `</connection>` closing-tag test (case-insensitive, optional whitespace). */
    static boolean isConnectionClose(String line) {
        if (line == null) return false;
        String t = line.trim().toLowerCase(Locale.ROOT);
        if (!t.startsWith("</connection")) return false;
        int gt = t.indexOf('>');
        return gt > 0 && t.substring("</connection".length(), gt).trim().isEmpty();
    }

    /** Returns [startLine, endLineExclusive] pairs for every &lt;connection&gt;...&lt;/connection&gt;. */
    public static List<int[]> connectionBlocks(String[] lines) {
        List<int[]> blocks = new ArrayList<>();
        int start = -1;
        for (int i = 0; i < lines.length; i++) {
            if (start < 0 && isConnectionOpen(lines[i])) {
                start = i;
            } else if (start >= 0 && isConnectionClose(lines[i])) {
                blocks.add(new int[]{start, i + 1});
                start = -1;
            }
        }
        return blocks;
    }

    /** Index of the first &lt;connection&gt; line, or -1. */
    public static int firstConnectionLine(String[] lines) {
        for (int i = 0; i < lines.length; i++) {
            if (isConnectionOpen(lines[i])) return i;
        }
        return -1;
    }

    /**
     * Inserts one or more directive lines at the "global" point: right before the first
     * &lt;connection&gt; block, or right after the first non-empty line when there are no blocks.
     */
    public static String insertAtGlobalPoint(String config, String... directiveLines) {
        if (directiveLines == null || directiveLines.length == 0) return config == null ? "" : config;
        String[] lines = (config == null ? "" : config).split("\\r?\\n", -1);
        List<String> out = new ArrayList<>();
        int firstConn = firstConnectionLine(lines);
        int insertAt;
        if (firstConn >= 0) {
            insertAt = firstConn;
        } else {
            // after the first non-empty line (typically "client"), never above comments
            insertAt = 0;
            for (int i = 0; i < lines.length; i++) {
                if (!lines[i].trim().isEmpty()) {
                    insertAt = i + 1;
                    break;
                }
            }
        }
        for (int i = 0; i < lines.length; i++) {
            if (i == insertAt) {
                for (String d : directiveLines) if (d != null && !d.trim().isEmpty()) out.add(d);
            }
            out.add(lines[i]);
        }
        if (insertAt >= lines.length) {
            for (String d : directiveLines) if (d != null && !d.trim().isEmpty()) out.add(d);
        }
        return join(out);
    }

    /** Removes every line whose trimmed lowercase form starts with one of the prefixes. */
    public static String removeDirectives(String config, String... prefixLower) {
        if (config == null) return "";
        List<String> out = new ArrayList<>();
        for (String line : config.split("\\r?\\n", -1)) {
            String t = line.trim().toLowerCase(Locale.ROOT);
            boolean drop = false;
            for (String pre : prefixLower) {
                if (t.startsWith(pre)) {
                    drop = true;
                    break;
                }
            }
            if (!drop) out.add(line);
        }
        return join(out);
    }

    private static final java.util.regex.Pattern SCRAMBLE_LINE =
            java.util.regex.Pattern.compile("^\\s*scramble(\\s|$)", java.util.regex.Pattern.CASE_INSENSITIVE);

    /** True for a real scramble directive line ("scramble", "scramble reverse", tab-separated...). */
    public static boolean isScrambleLine(String line) {
        return line != null && SCRAMBLE_LINE.matcher(line).find();
    }

    /**
     * Removes every scramble directive (regex ^\s*scramble(\s|$), case-insensitive).
     * The old prefix strip ("scramble ") missed tab-separated and bare scramble lines,
     * leaving a second, conflicting scramble directive in the config.
     */
    public static String removeScrambleDirectives(String config) {
        if (config == null) return "";
        List<String> out = new ArrayList<>();
        for (String line : config.split("\r?\n", -1)) {
            if (!isScrambleLine(line)) out.add(line);
        }
        return join(out);
    }

    /** Removes every &lt;connection&gt;...&lt;/connection&gt; block (used for the single obfs relay). */
    public static String removeConnectionBlocks(String config) {
        if (config == null) return "";
        List<String> out = new ArrayList<>();
        boolean inBlock = false;
        for (String line : config.split("\\r?\\n", -1)) {
            if (isConnectionOpen(line)) {
                inBlock = true;
                continue;
            }
            if (inBlock) {
                if (isConnectionClose(line)) inBlock = false;
                continue;
            }
            out.add(line);
        }
        return join(out);
    }

    /** Counts &lt;connection&gt; blocks (or 1 when none) that contain a `scramble` line. */
    public static int scrambleApplicationCount(String config) {
        if (config == null) return 0;
        String[] lines = config.split("\\r?\\n", -1);
        List<int[]> blocks = connectionBlocks(lines);
        if (blocks.isEmpty()) {
            for (String l : lines) if (isScrambleLine(l)) return 1;
            return 0;
        }
        int n = 0;
        for (int[] b : blocks) {
            for (int i = b[0]; i < b[1]; i++) {
                if (isScrambleLine(lines[i])) {
                    n++;
                    break;
                }
            }
        }
        return n;
    }

    /**
     * Replaces every `scramble` line with {@code scrambleLine}, placing it globally before
     * the first &lt;connection&gt; block AND inside every &lt;connection&gt; block so every connection
     * profile actually gets xormethod/xormask.
     */
    public static String injectScramble(String config, String scrambleLine) {
        if (config == null) config = "";
        if (scrambleLine == null || scrambleLine.trim().isEmpty()) return config;
        // Strip every existing scramble line first (global and inside connection blocks).
        String cleaned = removeScrambleDirectives(config);
        List<String> lines = new ArrayList<>();
        for (String l : cleaned.split("\\r?\\n", -1)) lines.add(l);

        int firstConn = firstConnectionLine(lines.toArray(new String[0]));
        if (firstConn < 0) {
            return insertAtGlobalPoint(join(lines), scrambleLine);
        }
        // Recompute blocks on the cleaned line list.
        String[] arr = lines.toArray(new String[0]);
        List<int[]> blocks = connectionBlocks(arr);
        List<String> out = new ArrayList<>();
        boolean insertedGlobal = false;
        int blockIdx = 0;
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (i == firstConn && !insertedGlobal) {
                out.add(scrambleLine);
                insertedGlobal = true;
            }
            out.add(line);
            if (blockIdx < blocks.size() && i == blocks.get(blockIdx)[0]) {
                // right after the <connection> opening line
                out.add(scrambleLine);
            }
            if (blockIdx < blocks.size() && i == blocks.get(blockIdx)[1] - 1) {
                blockIdx++;
            }
        }
        return join(out);
    }

    /**
     * Moves trailing `key-direction`, `tls-auth` / `tls-crypt` directives and inline
     * &lt;tls-auth&gt;/&lt;tls-crypt&gt; XML blocks that appear after the first &lt;connection&gt; block to
     * the global area before the first &lt;connection&gt; block, so OpenVPN 2.7 does not ignore them.
     */
    public static String hoistTrailingConnectionOptions(String config) {
        if (config == null) return "";
        List<String> lines = new ArrayList<>();
        for (String l : config.split("\\r?\\n", -1)) lines.add(l);
        int firstConn = firstConnectionLine(lines.toArray(new String[0]));
        if (firstConn < 0) return config;

        List<String> hoisted = new ArrayList<>();
        List<String> hoistedNorm = new ArrayList<>();
        List<String> kept = new ArrayList<>();
        boolean seenBlock = false;
        boolean skippingInline = false;
        String skipTag = null;
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            String t = line.trim();
            String lower = t.toLowerCase(Locale.ROOT);
            if (isConnectionOpen(line)) seenBlock = true;

            if (skippingInline) {
                if (seenBlock) hoisted.add(line);
                else kept.add(line);
                if (lower.startsWith("</" + skipTag + ">")) {
                    skippingInline = false;
                    skipTag = null;
                }
                continue;
            }
            if (seenBlock && (lower.startsWith("<tls-auth>") || lower.startsWith("<tls-crypt>"))) {
                skipTag = lower.startsWith("<tls-auth>") ? "tls-auth" : "tls-crypt";
                skippingInline = true;
                hoisted.add(line);
                if (lower.contains("</" + skipTag + ">")) {
                    skippingInline = false;
                    skipTag = null;
                }
                continue;
            }
            boolean hoistable = seenBlock && (lower.startsWith("key-direction ")
                    || lower.startsWith("key-direction\t")
                    || lower.startsWith("tls-auth ")
                    || lower.startsWith("tls-auth\t")
                    || lower.startsWith("tls-crypt ")
                    || lower.startsWith("tls-crypt\t"));
            if (hoistable) {
                if (!hoistedNorm.contains(lower)) {
                    hoisted.add(t);
                    hoistedNorm.add(lower);
                }
                continue;
            }
            kept.add(line);
        }
        if (hoisted.isEmpty()) return config;

        // Insert hoisted lines before first <connection> in kept list (dedupe existing global copies).
        int ins = firstConnectionLine(kept.toArray(new String[0]));
        if (ins < 0) ins = 0;
        List<String> out = new ArrayList<>();
        for (int i = 0; i < kept.size(); i++) {
            if (i == ins) {
                for (String h : hoisted) {
                    if (!containsNormalized(kept.subList(0, ins), h)) out.add(h);
                }
            }
            out.add(kept.get(i));
        }
        return join(out);
    }

    private static boolean containsNormalized(List<String> lines, String needle) {
        String n = needle.trim().toLowerCase(Locale.ROOT);
        for (String l : lines) {
            if (l.trim().toLowerCase(Locale.ROOT).equals(n)) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // Advanced directives
    // ------------------------------------------------------------------

    /**
     * Applies the profile's OpenVPN advanced options on top of the config text: removes any
     * previous occurrence of the same directive and inserts the override before the first
     * &lt;connection&gt; block.
     */
    public static String applyAdvancedDirectives(String rawConfig, Profile p) {
        if (p == null) return rawConfig == null ? "" : rawConfig;
        String cfg = rawConfig == null ? "" : rawConfig;
        List<String> adds = new ArrayList<>();

        if (notEmpty(p.ovpnCipher)) {
            cfg = removeDirectives(cfg, "data-ciphers ", "cipher ");
            String cipher = p.ovpnCipher.trim();
            adds.add("data-ciphers " + cipher);
            if (cipher.toUpperCase(Locale.ROOT).endsWith("-CBC")) adds.add("cipher " + cipher);
        }
        if (notEmpty(p.ovpnAuth)) {
            cfg = removeDirectives(cfg, "auth ");
            adds.add("auth " + p.ovpnAuth.trim());
        }
        if (notEmpty(p.ovpnTlsMin)) {
            cfg = removeDirectives(cfg, "tls-version-min ");
            adds.add("tls-version-min " + p.ovpnTlsMin.trim());
        }
        if (notEmpty(p.ovpnCompress)) {
            cfg = removeDirectives(cfg, "compress", "comp-lzo", "allow-compression");
            String c = p.ovpnCompress.trim().toLowerCase(Locale.ROOT);
            if (c.equals("none")) adds.add("allow-compression no");
            else if (c.equals("lzo")) adds.add("comp-lzo");
            else adds.add("compress " + p.ovpnCompress.trim());
        }
        if (notEmpty(p.ovpnMssfix)) {
            cfg = removeDirectives(cfg, "mssfix");
            adds.add("mssfix " + p.ovpnMssfix.trim());
        }
        if (notEmpty(p.ovpnPing)) {
            cfg = removeDirectives(cfg, "ping ");
            adds.add("ping " + p.ovpnPing.trim());
        }
        if (notEmpty(p.ovpnPingRestart)) {
            cfg = removeDirectives(cfg, "ping-restart ");
            adds.add("ping-restart " + p.ovpnPingRestart.trim());
        }
        if (p.ovpnRemoteCertTls) {
            cfg = removeDirectives(cfg, "remote-cert-tls");
            adds.add("remote-cert-tls server");
        }
        if (p.ovpnRedirectGateway) {
            cfg = removeDirectives(cfg, "redirect-gateway");
            adds.add("redirect-gateway def1");
        }
        if (p.ovpnBlockIpv6) {
            cfg = removeDirectives(cfg, "block-ipv6");
            adds.add("block-ipv6");
        }
        if (notEmpty(p.ovpnCustomDirectives)) {
            for (String line : p.ovpnCustomDirectives.split("\\r?\\n")) {
                String t = line.trim();
                if (!t.isEmpty()) adds.add(t);
            }
        }
        if (adds.isEmpty()) return cfg;
        return insertAtGlobalPoint(cfg, adds.toArray(new String[0]));
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static boolean notEmpty(String s) {
        return s != null && !s.trim().isEmpty();
    }

    private static String leadingWhitespace(String line) {
        int i = 0;
        while (i < line.length() && Character.isWhitespace(line.charAt(i))) i++;
        return line.substring(0, i);
    }

    public static String join(List<String> lines) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            if (i > 0) sb.append('\n');
            sb.append(lines.get(i));
        }
        return sb.toString();
    }
}
