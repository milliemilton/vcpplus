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

    public static String normalizeScrambleMethod(String method) {
        if (method == null) return SCRAMBLE_OBFUSCATE;
        String m = method.trim().toLowerCase(Locale.ROOT);
        switch (m) {
            case SCRAMBLE_REVERSE:
            case SCRAMBLE_XORMASK:
            case SCRAMBLE_XORPTRPOS:
            case SCRAMBLE_OBFUSCATE:
                return m;
            default:
                return SCRAMBLE_OBFUSCATE;
        }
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

    /** The `scramble <method> [password]` directive for XOR mode, or null when not XOR. */
    public static String scrambleDirective(Profile p) {
        if (!MODE_XOR.equals(mode(p))) return null;
        StringBuilder sb = new StringBuilder("scramble ").append(scrambleMethod(p));
        String pw = p.ovpnObfsPassword == null ? "" : p.ovpnObfsPassword;
        if (!pw.isEmpty()) sb.append(' ').append(pw);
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
                String[] parts = line.split("\\s+");
                if (parts.length >= 3 && isScrambleMethod(parts[1])) {
                    p.ovpnObfsMode = MODE_XOR;
                    p.ovpnScrambleMethod = parts[1].toLowerCase(Locale.ROOT);
                    p.ovpnObfsPassword = line.substring(line.indexOf(parts[1]) + parts[1].length()).trim();
                } else if (parts.length >= 2) {
                    p.ovpnObfsMode = MODE_XOR;
                    p.ovpnScrambleMethod = SCRAMBLE_OBFUSCATE;
                    p.ovpnObfsPassword = line.substring(line.indexOf(parts[0]) + parts[0].length()).trim();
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

    private static boolean isScrambleMethod(String token) {
        String t = token == null ? "" : token.toLowerCase(Locale.ROOT);
        return t.equals(SCRAMBLE_REVERSE) || t.equals(SCRAMBLE_XORMASK)
                || t.equals(SCRAMBLE_XORPTRPOS) || t.equals(SCRAMBLE_OBFUSCATE);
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
