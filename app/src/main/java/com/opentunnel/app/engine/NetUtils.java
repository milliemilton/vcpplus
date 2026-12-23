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

    /** Splits "addr/prefix" into {addr, prefixString}; prefixString "" when absent. */
    public static String[] splitCidr(String cidr) {
        if (cidr == null) return new String[]{"", ""};
        String s = cidr.trim();
        int slash = s.indexOf('/');
        if (slash < 0) return new String[]{s, ""};
        return new String[]{s.substring(0, slash), s.substring(slash + 1)};
    }
}
