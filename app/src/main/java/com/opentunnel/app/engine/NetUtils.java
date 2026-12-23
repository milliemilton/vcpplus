package com.opentunnel.app.engine;

/**
 * Pure-Java IPv4/IPv6 helpers shared by the OpenVPN 2 management engine and the
 * OpenConnect engine (VpnService.Builder only accepts address + prefix length, while
 * OpenVPN / OpenConnect report dotted netmasks and CIDR strings).
 */
public final class NetUtils {

    private NetUtils() {
    }

    /** Parses a dotted IPv4 address into an unsigned 32-bit value, or -1 when invalid. */
    public static long ipv4ToLong(String ip) {
        if (ip == null) return -1;
        String s = ip.trim();
        String[] parts = s.split("\\.");
        if (parts.length != 4) return -1;
        long out = 0;
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) return -1;
            try {
                int v = Integer.parseInt(part);
                if (v < 0 || v > 255) return -1;
                out = (out << 8) | v;
            } catch (NumberFormatException e) {
                return -1;
            }
        }
        return out;
    }

    /** Dotted netmask (255.255.255.0) to prefix length (24); -1 when the mask is not contiguous. */
    public static int ipv4PrefixFromMask(String mask) {
        long m = ipv4ToLong(mask);
        if (m < 0) return -1;
        int prefix = 0;
        boolean sawZero = false;
        for (int i = 31; i >= 0; i--) {
            boolean bit = ((m >> i) & 1L) != 0;
            if (bit) {
                if (sawZero) return -1;
                prefix++;
            } else {
                sawZero = true;
            }
        }
        return prefix;
    }

    /** Network address for an IPv4 + prefix, as dotted string (e.g. 10.8.0.2/24 -> 10.8.0.0). */
    public static String normalizeIpv4Network(String ip, int prefix) {
        long v = ipv4ToLong(ip);
        if (v < 0 || prefix < 0 || prefix > 32) return null;
        long mask = prefix == 0 ? 0L : (0xffffffffL << (32 - prefix)) & 0xffffffffL;
        long net = v & mask;
        return ((net >> 24) & 255) + "." + ((net >> 16) & 255) + "." + ((net >> 8) & 255) + "." + (net & 255);
    }

    public static boolean isIpv4Literal(String s) {
        return ipv4ToLong(s) >= 0;
    }

    public static boolean isIpv6Literal(String s) {
        if (s == null) return false;
        String t = s.trim();
        if (!t.contains(":") || t.contains("://")) return false;
        if (!t.matches("[0-9a-fA-F:]+")) return false;
        return t.contains("::") || countOccurrences(t, ':') == 7;
    }

    private static int countOccurrences(String s, char c) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) == c) n++;
        return n;
    }

    /** Splits "host:port" / "[v6]:port" into {host, portString}; portString is "" when absent. */
    public static String[] splitHostPort(String hostPort) {
        if (hostPort == null) return new String[]{"", ""};
        String s = hostPort.trim();
        if (s.startsWith("[")) {
            int close = s.indexOf(']');
            if (close > 0) {
                String host = s.substring(1, close);
                String rest = s.substring(close + 1);
                if (rest.startsWith(":")) return new String[]{host, rest.substring(1)};
                return new String[]{host, ""};
            }
        }
        int colon = s.lastIndexOf(':');
        if (colon > 0 && s.indexOf(':') == colon) {
            return new String[]{s.substring(0, colon), s.substring(colon + 1)};
        }
        return new String[]{s, ""};
    }

    /** Parses a positive port string, or returns fallback. */
    public static int parsePort(String port, int fallback) {
        if (port == null) return fallback;
        try {
            int v = Integer.parseInt(port.trim());
            if (v > 0 && v <= 65535) return v;
        } catch (NumberFormatException ignored) {
        }
        return fallback;
    }

    /**
     * Network address for an IPv6 + prefix, masking host bits (e.g. 2001:db8::1/32 ->
     * 2001:db8::). Returns null when the address or prefix is invalid. VpnService.Builder
     * rejects routes whose host bits are set, so pushed ROUTE6 values must be normalised
     * instead of dropped.
     */
    public static String normalizeIpv6Network(String ip, int prefix) {
        if (ip == null || prefix < 0 || prefix > 128) return null;
        int[] groups = parseIpv6Groups(ip.trim());
        if (groups == null) return null;
        for (int i = 0; i < 8; i++) {
            int bits = prefix - i * 16;
            if (bits <= 0) groups[i] = 0;
            else if (bits < 16) groups[i] &= (0xffff << (16 - bits)) & 0xffff;
        }
        return formatIpv6(groups);
    }

    /** Parses an IPv6 literal (with optional "::" compression) into 8 groups, or null. */
    public static int[] parseIpv6Groups(String ip) {
        if (ip == null) return null;
        String s = ip.trim().toLowerCase(java.util.Locale.ROOT);
        int zone = s.indexOf('%');
        if (zone >= 0) s = s.substring(0, zone);
        if (!s.contains(":")) return null;
        int dc = s.indexOf("::");
        java.util.List<Integer> head = new java.util.ArrayList<>();
        java.util.List<Integer> tail = new java.util.ArrayList<>();
        try {
            if (dc >= 0) {
                if (s.indexOf("::", dc + 2) >= 0) return null;
                addIpv6Parts(head, s.substring(0, dc));
                addIpv6Parts(tail, s.substring(dc + 2));
                if (head.size() + tail.size() > 7) return null;
            } else {
                addIpv6Parts(head, s);
                if (head.size() != 8) return null;
            }
        } catch (IllegalArgumentException e) {
            return null;
        }
        int[] out = new int[8];
        int i = 0;
        for (int g : head) out[i++] = g;
        i = 8 - tail.size();
        for (int g : tail) out[i++] = g;
        return out;
    }

    private static void addIpv6Parts(java.util.List<Integer> out, String part) {
        if (part == null || part.isEmpty()) return;
        for (String tok : part.split(":", -1)) {
            if (tok.isEmpty() || tok.length() > 4) throw new IllegalArgumentException(tok);
            int v = Integer.parseInt(tok, 16);
            if (v < 0 || v > 0xffff) throw new IllegalArgumentException(tok);
            out.add(v);
        }
    }

    /** Canonical compressed IPv6 text for 8 groups. */
    public static String formatIpv6(int[] g) {
        int bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
        for (int i = 0; i < 8; i++) {
            if (g[i] == 0) {
                if (curStart < 0) { curStart = i; curLen = 1; } else curLen++;
                if (curLen > bestLen) { bestLen = curLen; bestStart = curStart; }
            } else { curStart = -1; curLen = 0; }
        }
        if (bestLen < 2) bestStart = -1;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; ) {
            if (i == bestStart) {
                if (sb.length() == 0 || sb.charAt(sb.length() - 1) != ':') sb.append(':');
                sb.append(':');
                i += bestLen;
                if (i >= 8) break;
                continue;
            }
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != ':') sb.append(':');
            sb.append(Integer.toHexString(g[i]));
            i++;
        }
        return sb.length() == 0 ? "::" : sb.toString();
    }

    /** Splits "addr/prefix" into {addr, prefixString}; prefixString "" when absent. */
    public static String[] splitCidr(String cidr) {
        if (cidr == null) return new String[]{"", ""};
        String s = cidr.trim();
        int slash = s.indexOf('/');
        if (slash < 0) return new String[]{s, ""};
        return new String[]{s.substring(0, slash), s.substring(slash + 1)};
    }
}
