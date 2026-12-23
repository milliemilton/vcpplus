package com.opentunnel.app.engine;

import com.opentunnel.app.model.Profile;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Builds the OpenVPN client configuration text handed to the bundled OpenVPN 3 core
 * (io.github.tim06:openvpn 1.1.3, libovpn3.so).
 *
 * Pure Java (no Android imports) so it can be unit tested on the JVM.
 */
public final class OpenVpnConfigBuilder {

    private static final Pattern REMOTE = Pattern.compile("(?im)^\\s*remote\\s+(\\S+)(?:\\s+(\\d+))?");
    private static final Pattern PROTO = Pattern.compile("(?im)^\\s*proto\\s+(\\S+)");

    private OpenVpnConfigBuilder() {
    }

    /**
     * Returns the .ovpn text to connect with: the profile's raw config when present
     * (used verbatim), otherwise a minimal client config generated from the profile fields.
     */
    public static String buildConfigText(Profile p) {
        return buildConfigText(p, null);
    }

    /**
     * @param globalDnsOverride optional comma separated global DNS override; when non-empty,
     *                          pure-IP servers are appended as `dhcp-option DNS` lines.
     */
    public static String buildConfigText(Profile p, String globalDnsOverride) {
        String base;
        if (p.rawConfig != null && !p.rawConfig.trim().isEmpty()) {
            base = p.rawConfig.trim();
        } else {
            String host = p.host();
            if (host == null || host.isEmpty()) throw new IllegalArgumentException("OpenVPN server address is required");
            int port = p.portOrZero() > 0 ? p.portOrZero() : 1194;
            StringBuilder sb = new StringBuilder();
            sb.append("client\n");
            sb.append("dev tun\n");
            sb.append("proto ").append(transport(p)).append('\n');
            sb.append("remote ").append(host).append(' ').append(port).append('\n');
            sb.append("nobind\n");
            sb.append("persist-key\n");
            sb.append("persist-tun\n");
            sb.append("remote-cert-tls server\n");
            sb.append("verb 3\n");
            base = sb.toString();
        }
        return applyGlobalDns(base, globalDnsOverride);
    }

    /**
     * Inserts `dhcp-option DNS <ip>` lines for pure-IP entries of the global DNS override
     * at the global point (before the first &lt;connection&gt; block). Appending them at EOF
     * put them after connection blocks, where OpenVPN 2.7 ignores connection-profile
     * options — the tunnel came up with no DNS at all.
     */
    public static String applyGlobalDns(String configText, String globalDnsOverride) {
        if (configText == null) configText = "";
        if (globalDnsOverride == null || globalDnsOverride.trim().isEmpty()) return configText;
        List<String> adds = new ArrayList<>();
        for (String part : globalDnsOverride.trim().split("[,;\\s]+")) {
            String s = part.trim();
            if (s.isEmpty() || s.contains("://")) continue;
            if (!com.opentunnel.app.model.GlobalSettings.isIpLiteral(s)) continue;
            String line = "dhcp-option DNS " + s;
            if (!configText.contains(line) && !adds.contains(line)) adds.add(line);
        }
        if (adds.isEmpty()) return configText;
        return OpenVpnConfigRewriter.insertAtGlobalPoint(configText, adds.toArray(new String[0]));
    }

    /** Config text + obfuscation directive preview/export block (for export / patched engines). */
    public static String buildExportText(Profile p) {
        String cfg = buildConfigText(p).trim();
        String obfs = OpenVpnObfs.exportBlock(p);
        if (obfs.isEmpty()) return cfg;
        return cfg + "\n\n" + obfs.trim();
    }

    /**
     * Transport directive value: "udp" (default) or "tcp" (or "tcp-client").
     * The explicit profile choice ({@code ovpnProto}) wins over the raw config.
     */
    public static String transport(Profile p) {
        String explicit = OpenVpnConfigRewriter.normalizeProto(p == null ? null : p.ovpnProto);
        if (!explicit.isEmpty()) return explicit;
        String text = p == null || p.rawConfig == null ? "" : p.rawConfig;
        Matcher m = PROTO.matcher(text);
        if (m.find()) {
            String proto = m.group(1).toLowerCase(Locale.ROOT);
            if (proto.startsWith("tcp")) return "tcp";
            if (proto.startsWith("udp")) return "udp";
        }
        return "udp";
    }

    /** Remote host parsed from the raw config, falling back to profile.server. */
    public static String remoteHost(Profile p) {
        String[] r = OpenVpnConfigRewriter.firstRemote(p.rawConfig);
        if (r != null) return r[0];
        return p.host();
    }

    /** Remote port parsed from the raw config, falling back to profile.port / 1194. */
    public static int remotePort(Profile p) {
        String[] r = OpenVpnConfigRewriter.firstRemote(p.rawConfig);
        if (r != null && r[1] != null && !r[1].isEmpty()) {
            try {
                return Integer.parseInt(r[1]);
            } catch (NumberFormatException ignored) {
            }
        }
        return p.portOrZero() > 0 ? p.portOrZero() : 1194;
    }

    /**
     * Split-tunnel app list for the legacy OpenVPN service: the library's service only
     * supports an allow-list of apps (ProtocolsVpnService.allowedApplications).
     */
    public static String[] allowedApplications(Profile p, String selfPackage) {
        return allowedApplications(p, selfPackage, null);
    }

    /** Same as above, honouring the GlobalSettings split-tunnel override when active. */
    public static String[] allowedApplications(Profile p, String selfPackage, com.opentunnel.app.model.GlobalSettings settings) {
        List<String> apps = new ArrayList<>();
        String mode = com.opentunnel.app.model.GlobalSettings.effectiveSplitMode(p, settings);
        if ("ALLOW".equals(mode)) {
            for (String a : com.opentunnel.app.model.GlobalSettings.effectiveSplitApps(p, settings)) {
                if (a == null) continue;
                String t = a.trim();
                if (t.isEmpty() || t.equals(selfPackage)) continue;
                if (!apps.contains(t)) apps.add(t);
            }
        }
        return apps.toArray(new String[0]);
    }

    /**
     * Neither io.github.tim06:openvpn 1.1.3 nor io.github.tim06:vpnprotocols-openvpn 3.0.4
     * calls ClientAPI_OpenVPNClient.provide_creds() (verified via javap: the only references to
     * provide_creds are inside ovpncliJNI / ClientAPI_OpenVPNClient themselves, and both
     * OpenVPNConfig constructors have no username/password field), so auth-user-pass credentials
     * cannot be injected. Certificate or inline-config auth works.
     */
    public static boolean hasUserPasswordAuth(Profile p) {
        if (p.username != null && !p.username.trim().isEmpty()) return true;
        String text = p.rawConfig == null ? "" : p.rawConfig.toLowerCase(Locale.ROOT);
        return text.contains("auth-user-pass");
    }
}
