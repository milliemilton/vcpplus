package com.opentunnel.app.parsing;

import com.opentunnel.app.model.Profile;

import java.util.Locale;

/**
 * Parser and builder for WireGuard / AmneziaWG ".conf" text (INI-style).
 */
public final class WgConfParser {

    private WgConfParser() {
    }

    /** Returns true when the text looks like a WireGuard/AmneziaWG configuration. */
    public static boolean looksLikeWgConf(String text) {
        if (text == null) return false;
        String t = text.toLowerCase(Locale.ROOT);
        return t.contains("[interface]") && (t.contains("privatekey") || t.contains("address"));
    }

    /**
     * Fills a Profile from a .conf text. Detects AmneziaWG when obfuscation parameters
     * (Jc/Jmin/Jmax/S1/S2/H1..H4) are present, otherwise WireGuard.
     */
    public static Profile parse(String conf) {
        if (conf == null || conf.trim().isEmpty()) throw new IllegalArgumentException("Empty WireGuard config");
        Profile p = new Profile();
        p.rawConfig = conf;
        boolean amnezia = false;

        String section = "";
        for (String rawLine : conf.split("\\r?\\n")) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue;
            if (line.startsWith("[") && line.endsWith("]")) {
                section = line.substring(1, line.length() - 1).trim().toLowerCase(Locale.ROOT);
                continue;
            }
            int eq = line.indexOf('=');
            if (eq <= 0) continue;
            String key = line.substring(0, eq).trim().toLowerCase(Locale.ROOT).replace("_", "").replace(" ", "");
            String value = line.substring(eq + 1).trim();

            if ("interface".equals(section)) {
                switch (key) {
                    case "privatekey":
                        p.privateKey = value;
                        break;
                    case "address":
                        p.address = value;
                        break;
                    case "dns":
                        p.dnsOverride = value.replace(" ", "");
                        break;
                    case "mtu":
                        p.wgMtu = value;
                        break;
                    case "listenport":
                        p.listenPort = value;
                        break;
                    case "reserved":
                        // 3 reserved bytes used by some commercial WireGuard providers
                        // (consumed by the Xray wireguard outbound in Proxy mode).
                        p.wgReserved = value;
                        break;
                    case "jc":
                        p.jc = value;
                        amnezia = true;
                        break;
                    case "jmin":
                        p.jmin = value;
                        amnezia = true;
                        break;
                    case "jmax":
                        p.jmax = value;
                        amnezia = true;
                        break;
                    case "s1":
                        p.s1 = value;
                        amnezia = true;
                        break;
                    case "s2":
                        p.s2 = value;
                        amnezia = true;
                        break;
                    case "h1":
                        p.h1 = value;
                        amnezia = true;
                        break;
                    case "h2":
                        p.h2 = value;
                        amnezia = true;
                        break;
                    case "h3":
                        p.h3 = value;
                        amnezia = true;
                        break;
                    case "h4":
                        p.h4 = value;
                        amnezia = true;
                        break;
                    default:
                        break;
                }
            } else if ("peer".equals(section)) {
                switch (key) {
                    case "publickey":
                        p.publicKey = value;
                        break;
                    case "presharedkey":
                        p.presharedKey = value;
                        break;
                    case "allowedips":
                        p.allowedIps = value;
                        break;
                    case "endpoint":
                        p.endpoint = value;
                        applyEndpoint(p, value);
                        break;
                    case "persistentkeepalive":
                        p.keepalive = value;
                        break;
                    default:
                        break;
                }
            }
        }

        p.protocol = amnezia ? Profile.Protocol.AMNEZIAWG : Profile.Protocol.WIREGUARD;
        if (p.name == null || p.name.isEmpty()) p.name = p.host();
        if (p.privateKey.isEmpty() && p.publicKey.isEmpty() && p.address.isEmpty()) {
            throw new IllegalArgumentException("Config has no usable [Interface] fields");
        }
        if (p.allowedIps == null || p.allowedIps.trim().isEmpty()) p.allowedIps = "0.0.0.0/0, ::/0";
        if (p.keepalive == null || p.keepalive.trim().isEmpty()) p.keepalive = "0";
        return p;
    }

    private static void applyEndpoint(Profile p, String endpoint) {
        String ep = endpoint.trim();
        int colon;
        if (ep.startsWith("[")) {
            int close = ep.indexOf(']');
            colon = close >= 0 ? ep.indexOf(':', close) : -1;
        } else {
            colon = ep.lastIndexOf(':');
        }
        if (colon > 0) {
            String host = ep.substring(0, colon);
            if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
            p.server = host;
            try {
                p.port = Integer.parseInt(ep.substring(colon + 1).trim());
            } catch (NumberFormatException ignored) {
            }
        } else {
            p.server = ep;
        }
    }

    /**
     * Builds a wg-quick style config from a WireGuard profile (used by the WireGuard engine
     * and by "Export config").
     */
    public static String build(Profile p) {
        StringBuilder sb = new StringBuilder();
        sb.append("[Interface]\n");
        sb.append("PrivateKey = ").append(nz(p.privateKey)).append('\n');
        if (!nz(p.address).isEmpty()) sb.append("Address = ").append(p.address.trim()).append('\n');
        String dns = nz(p.dnsOverride).replace(" ", "");
        if (!dns.isEmpty()) sb.append("DNS = ").append(dns).append('\n');
        if (!nz(p.wgMtu).isEmpty()) sb.append("MTU = ").append(p.wgMtu.trim()).append('\n');
        if (!nz(p.listenPort).isEmpty()) sb.append("ListenPort = ").append(p.listenPort.trim()).append('\n');
        sb.append('\n').append("[Peer]\n");
        sb.append("PublicKey = ").append(nz(p.publicKey)).append('\n');
        if (!nz(p.presharedKey).isEmpty()) sb.append("PresharedKey = ").append(p.presharedKey.trim()).append('\n');
        sb.append("AllowedIPs = ").append(nz(p.allowedIps).isEmpty() ? "0.0.0.0/0, ::/0" : p.allowedIps.trim()).append('\n');
        String ep = nz(p.endpoint).trim();
        if (ep.isEmpty()) ep = p.host() + ":" + p.portOrZero();
        sb.append("Endpoint = ").append(ep).append('\n');
        String ka = nz(p.keepalive).trim();
        if (!ka.isEmpty() && !"0".equals(ka)) sb.append("PersistentKeepalive = ").append(ka).append('\n');
        return sb.toString();
    }

    /** Builds an AmneziaWG conf (WireGuard conf plus Jc/Jmin/Jmax/S1/S2/H1..H4) for "Export config". */
    public static String buildAmnezia(Profile p) {
        StringBuilder sb = new StringBuilder();
        sb.append("[Interface]\n");
        sb.append("PrivateKey = ").append(nz(p.privateKey)).append('\n');
        if (!nz(p.address).isEmpty()) sb.append("Address = ").append(p.address.trim()).append('\n');
        String dns = nz(p.dnsOverride).replace(" ", "");
        if (!dns.isEmpty()) sb.append("DNS = ").append(dns).append('\n');
        if (!nz(p.wgMtu).isEmpty()) sb.append("MTU = ").append(p.wgMtu.trim()).append('\n');
        appendIf(sb, "Jc", p.jc);
        appendIf(sb, "Jmin", p.jmin);
        appendIf(sb, "Jmax", p.jmax);
        appendIf(sb, "S1", p.s1);
        appendIf(sb, "S2", p.s2);
        appendIf(sb, "H1", p.h1);
        appendIf(sb, "H2", p.h2);
        appendIf(sb, "H3", p.h3);
        appendIf(sb, "H4", p.h4);
        sb.append('\n').append("[Peer]\n");
        sb.append("PublicKey = ").append(nz(p.publicKey)).append('\n');
        if (!nz(p.presharedKey).isEmpty()) sb.append("PresharedKey = ").append(p.presharedKey.trim()).append('\n');
        sb.append("AllowedIPs = ").append(nz(p.allowedIps).isEmpty() ? "0.0.0.0/0, ::/0" : p.allowedIps.trim()).append('\n');
        String ep = nz(p.endpoint).trim();
        if (ep.isEmpty()) ep = p.host() + ":" + p.portOrZero();
        sb.append("Endpoint = ").append(ep).append('\n');
        String ka = nz(p.keepalive).trim();
        if (!ka.isEmpty() && !"0".equals(ka)) sb.append("PersistentKeepalive = ").append(ka).append('\n');
        return sb.toString();
    }

    private static void appendIf(StringBuilder sb, String k, String v) {
        if (v != null && !v.trim().isEmpty()) sb.append(k).append(" = ").append(v.trim()).append('\n');
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }
}
