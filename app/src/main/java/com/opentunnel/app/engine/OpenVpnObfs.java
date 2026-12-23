package com.opentunnel.app.engine;

import com.opentunnel.app.model.Profile;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * OpenVPN obfuscation (XOR scramble / obfs3 / obfs4) fields, directive preview/export and
 * config parsing.
 *
 * HONESTY NOTE: the bundled stock OpenVPN 3 core (libovpn3.so) does NOT implement XOR
 * scramble nor obfs3/obfs4 (obfs4proxy). These fields are stored, exported as directives
 * for patched engines / the planned GitHub Actions native build, and the engine logs a
 * clear warning on connect stating that obfuscation is not active.
 */
public final class OpenVpnObfs {

    public static final String MODE_NONE = "NONE";
    public static final String MODE_XOR = "XOR";
    public static final String MODE_OBFS3 = "OBFS3";
    public static final String MODE_OBFS4 = "OBFS4";

    public static final String SCRAMBLE_REVERSE = "reverse";
    public static final String SCRAMBLE_XORMASK = "xormask";
    public static final String SCRAMBLE_XORPTRPOS = "xorptrpos";
    public static final String SCRAMBLE_OBFUSCATE = "obfuscate";

    private OpenVpnObfs() {
    }

    /** Normalizes editor / JSON values ("XOR (scramble)", "obfs4", null, ...) to a mode constant. */
    public static String normalizeMode(String mode) {
        if (mode == null) return MODE_NONE;
        String m = mode.trim().toUpperCase(Locale.ROOT);
        if (m.equals("XOR") || m.equals("SCRAMBLE") || m.startsWith("XOR ") || m.contains("SCRAMBLE")) return MODE_XOR;
        if (m.equals("OBFS3")) return MODE_OBFS3;
        if (m.equals("OBFS4")) return MODE_OBFS4;
        return MODE_NONE;
    }

    public static boolean isScrambleMethod(String method) {
        if (method == null) return false;
        String m = method.trim().toLowerCase(Locale.ROOT);
        return m.equals(SCRAMBLE_REVERSE) || m.equals(SCRAMBLE_XORMASK)
                || m.equals(SCRAMBLE_XORPTRPOS) || m.equals(SCRAMBLE_OBFUSCATE);
    }

    /** True for methods that take no password (Tunnelblick XOR patch syntax). */
    public static boolean scrambleTakesNoPassword(String method) {
        String m = method == null ? "" : method.trim().toLowerCase(Locale.ROOT);
        return m.equals(SCRAMBLE_REVERSE) || m.equals(SCRAMBLE_XORPTRPOS);
    }

    /**
     * Normalizes a scramble method. Unknown methods are preserved (lowercased) so
     * validation can reject them instead of silently connecting with obfuscate,
     * which would scramble differently from the server and fail the handshake.
     */
    public static String normalizeScrambleMethod(String method) {
        if (method == null || method.trim().isEmpty()) return SCRAMBLE_OBFUSCATE;
        return method.trim().toLowerCase(Locale.ROOT);
    }

    /** Plain-words validation error for the XOR settings, or null when usable. */
    public static String scrambleError(Profile p) {
        if (p == null || !MODE_XOR.equals(mode(p))) return null;
        String m = scrambleMethod(p);
        if (!isScrambleMethod(m)) {
            return "Unknown OpenVPN scramble method '" + m
                    + "' (expected reverse, xormask, xorptrpos or obfuscate)";
        }
        String pw = p.ovpnObfsPassword == null ? "" : p.ovpnObfsPassword;
        if (!scrambleTakesNoPassword(m) && pw.isEmpty()) {
            return "OpenVPN scramble " + m + " requires a password";
        }
        return null;
    }

    /** Quotes a value for an OpenVPN config directive (escapes backslash and quote). */
    /** Strips one pair of surrounding quotes (imported configs often store them). */
    static String unquotePassword(String v) {
        if (v != null && v.length() >= 2
                && ((v.startsWith("\"") && v.endsWith("\"")) || (v.startsWith("'") && v.endsWith("'")))) {
            return v.substring(1, v.length() - 1);
        }
        return v;
    }

    static String quoteDirectiveValue(String v) {
        return "\"" + v.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    public static String mode(Profile p) {
        return normalizeMode(p == null ? null : p.ovpnObfsMode);
    }

    public static String scrambleMethod(Profile p) {
        return normalizeScrambleMethod(p == null ? null : p.ovpnScrambleMethod);
    }

    public static boolean isEnabled(Profile p) {
        return !MODE_NONE.equals(mode(p));
    }

    /**
     * The `scramble <method> [password]` directive for XOR mode, or null when not XOR.
     * reverse/xorptrpos take no password; xormask/obfuscate require one (quoted, so
     * spaces/# /; in the password cannot break the directive).
     *
     * @throws IllegalArgumentException on an unknown method or a missing password,
     *         instead of silently emitting a directive that mismatches the server.
     */
    public static String scrambleDirective(Profile p) {
        if (!MODE_XOR.equals(mode(p))) return null;
        String err = scrambleError(p);
        if (err != null) throw new IllegalArgumentException(err);
        String m = scrambleMethod(p);
        StringBuilder sb = new StringBuilder("scramble ").append(m);
        if (!scrambleTakesNoPassword(m)) {
            sb.append(' ').append(quoteDirectiveValue(unquotePassword(p.ovpnObfsPassword)));
        }
        return sb.toString();
    }

    /** Remote:port for obfs3/obfs4 (falls back to the profile's server:port). */
    public static String obfsRemote(Profile p) {
        String remote = p.ovpnObfsRemote == null ? "" : p.ovpnObfsRemote.trim();
        if (remote.isEmpty()) remote = p.host();
        if (remote.isEmpty()) return "";
        String port = p.ovpnObfsPort == null ? "" : p.ovpnObfsPort.trim();
        if (port.isEmpty()) {
            int pn = p.portOrZero() > 0 ? p.portOrZero() : 1194;
            port = String.valueOf(pn);
        }
        return remote + ":" + port;
    }

    /**
     * Preview / export block with the obfuscation directives for a patched engine or
     * obfs4proxy. Empty when no obfuscation is configured.
     */
    public static List<String> exportDirectives(Profile p) {
        List<String> lines = new ArrayList<>();
        String m = mode(p);
        if (MODE_XOR.equals(m)) {
            String d = scrambleDirective(p);
            if (d != null) lines.add(d);
        } else if (MODE_OBFS3.equals(m)) {
            lines.add("# obfs3 " + obfsRemote(p));
        } else if (MODE_OBFS4.equals(m)) {
            StringBuilder sb = new StringBuilder("# obfs4 ").append(obfsRemote(p));
            String cert = p.ovpnObfsCert == null ? "" : p.ovpnObfsCert.trim();
            if (!cert.isEmpty()) sb.append(" cert=").append(cert);
            String iat = p.ovpnObfsIatMode == null ? "" : p.ovpnObfsIatMode.trim();
            if (!iat.isEmpty()) sb.append(" iat-mode=").append(iat);
            lines.add(sb.toString());
        }
        return lines;
    }

    public static String exportBlock(Profile p) {
        List<String> lines = exportDirectives(p);
        if (lines.isEmpty()) return "";
        StringBuilder sb = new StringBuilder("# OpenVPN obfuscation (requires patched engine / obfs4proxy)\n");
        for (String l : lines) sb.append(l).append('\n');
        return sb.toString();
    }

    /** Honest runtime warning logged when connecting with a stock OpenVPN 3 engine. */
    public static String runtimeWarning(Profile p) {
        switch (mode(p)) {
            case MODE_XOR:
                return "OpenVPN XOR (scramble) requires a patched engine / obfs4proxy binary planned for the Actions native build — connecting with standard OpenVPN 3 (obfuscation is NOT active)";
            case MODE_OBFS3:
                return "OpenVPN obfs3 requires an obfs3 plugin planned for the Actions native build — connecting with standard OpenVPN 3 (obfuscation is NOT active)";
            case MODE_OBFS4:
                return "OpenVPN obfs4 requires obfs4proxy planned for the Actions native build — connecting with standard OpenVPN 3 (obfuscation is NOT active)";
            default:
                return "";
        }
    }

    /**
     * Parses obfuscation settings out of .ovpn text:
     *   scramble <method> [password]   (or "scramble <password>")
     *   # obfs3 host:port
     *   # obfs4 host:port [cert=...] [iat-mode=...]
     */
    public static void applyFromConfigText(String configText, Profile p) {
        if (configText == null || p == null) return;
        for (String rawLine : configText.split("\\r?\\n")) {
            String line = rawLine.trim();
            if (line.isEmpty()) continue;
            String lower = line.toLowerCase(Locale.ROOT);
            if (lower.startsWith("scramble ") || lower.equals("scramble")) {
                List<String> parts = tokenizeConfigLine(line);
                if (parts.size() >= 2 && isScrambleMethod(parts.get(1))) {
                    // reverse/xorptrpos take NO password; xormask/obfuscate require one.
                    // (Previously "scramble reverse" was misparsed as obfuscate with
                    // password "reverse", so client and server scrambled differently.)
                    p.ovpnObfsMode = MODE_XOR;
                    p.ovpnScrambleMethod = parts.get(1).toLowerCase(Locale.ROOT);
                    p.ovpnObfsPassword = scrambleTakesNoPassword(p.ovpnScrambleMethod)
                            ? "" : joinFrom(parts, 2);
                } else if (parts.size() == 2) {
                    // Legacy form: "scramble <password>" means obfuscate with that password.
                    p.ovpnObfsMode = MODE_XOR;
                    p.ovpnScrambleMethod = SCRAMBLE_OBFUSCATE;
                    p.ovpnObfsPassword = parts.get(1);
                } else if (parts.size() >= 3) {
                    // Unknown method with extra tokens: keep it verbatim so validation
                    // rejects it loudly instead of silently using obfuscate.
                    p.ovpnObfsMode = MODE_XOR;
                    p.ovpnScrambleMethod = parts.get(1).toLowerCase(Locale.ROOT);
                    p.ovpnObfsPassword = joinFrom(parts, 2);
                }
            } else if (lower.startsWith("# obfs3 ")) {
                p.ovpnObfsMode = MODE_OBFS3;
                String rest = line.substring("# obfs3 ".length()).trim();
                String[] tokens = rest.split("\\s+");
                if (tokens.length > 0) applyRemotePort(tokens[0], p);
                if ((p.ovpnObfsPort == null || p.ovpnObfsPort.isEmpty()) && tokens.length > 1 && tokens[1].matches("\\d+")) {
                    p.ovpnObfsPort = tokens[1];
                }
            } else if (lower.startsWith("# obfs4 ")) {
                p.ovpnObfsMode = MODE_OBFS4;
                String rest = line.substring("# obfs4 ".length()).trim();
                String[] tokens = rest.split("\\s+");
                if (tokens.length > 0) applyRemotePort(tokens[0], p);
                int startIdx = 1;
                if ((p.ovpnObfsPort == null || p.ovpnObfsPort.isEmpty()) && tokens.length > 1 && tokens[1].matches("\\d+")) {
                    p.ovpnObfsPort = tokens[1];
                    startIdx = 2;
                }
                for (int i = startIdx; i < tokens.length; i++) {
                    String tok = tokens[i];
                    if (tok.startsWith("cert=")) p.ovpnObfsCert = tok.substring(5);
                    else if (tok.startsWith("iat-mode=")) p.ovpnObfsIatMode = tok.substring(9);
                }
            }
        }
    }

    private static String joinFrom(List<String> parts, int from) {
        if (from >= parts.size()) return "";
        return String.join(" ", parts.subList(from, parts.size()));
    }

    /** Splits a config line on whitespace, honouring single/double quotes and backslash escapes. */
    static List<String> tokenizeConfigLine(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        char quote = 0;
        boolean has = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (quote != 0) {
                if (c == '\\' && i + 1 < line.length()) {
                    cur.append(line.charAt(++i));
                } else if (c == quote) {
                    quote = 0;
                } else {
                    cur.append(c);
                }
            } else if (c == '"' || c == '\'') {
                quote = c;
                has = true;
            } else if (Character.isWhitespace(c)) {
                if (has || cur.length() > 0) {
                    out.add(cur.toString());
                    cur.setLength(0);
                    has = false;
                }
            } else {
                cur.append(c);
            }
        }
        if (has || cur.length() > 0) out.add(cur.toString());
        return out;
    }

    private static void applyRemotePort(String hostPort, Profile p) {
        if (hostPort == null || hostPort.isEmpty()) return;
        int colon = hostPort.startsWith("[") ? hostPort.indexOf(':', hostPort.indexOf(']')) : hostPort.lastIndexOf(':');
        if (colon > 0) {
            p.ovpnObfsRemote = hostPort.substring(0, colon);
            p.ovpnObfsPort = hostPort.substring(colon + 1);
        } else {
            p.ovpnObfsRemote = hostPort;
        }
    }
}
