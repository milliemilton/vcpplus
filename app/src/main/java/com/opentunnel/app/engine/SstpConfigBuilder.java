package com.opentunnel.app.engine;

import com.opentunnel.app.model.Profile;
import com.tim.vpnprotocols.sstp.config.SstpAuthProtocol;
import com.tim.vpnprotocols.sstp.config.SstpConfiguration;
import com.tim.vpnprotocols.sstp.config.SstpProxyConfig;
import com.tim.vpnprotocols.sstp.config.SstpReconnectionConfig;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

import kotlinx.serialization.json.Json;

/**
 * Maps an OpenTunnel SSTP profile onto the SstpConfiguration JSON consumed by the
 * io.github.tim06:vpnprotocols-sstp 3.x runtime (VpnConfig.raw).
 */
public final class SstpConfigBuilder {

    private SstpConfigBuilder() {
    }

    /** Maps the editor's TLS label ("tls1_2", "TLSv1.2", ...) to a JSSE SSLContext protocol. */
    public static String mapTlsVersion(String raw) {
        if (raw == null) return "DEFAULT";
        String v = raw.trim().toLowerCase(Locale.ROOT).replace("_", "").replace("-", "").replace(".", "").replace(" ", "");
        switch (v) {
            case "":
            case "default":
            case "auto":
                return "DEFAULT";
            case "tlsv1":
            case "tls1":
            case "tls10":
            case "tlsv10":
                return "TLSv1";
            case "tlsv11":
            case "tls11":
                return "TLSv1.1";
            case "tlsv12":
            case "tls12":
                return "TLSv1.2";
            case "tlsv13":
            case "tls13":
                return "TLSv1.3";
            default:
                // Already a JSSE protocol name such as "TLSv1.2"
                return raw.trim();
        }
    }

    /** Maps the editor's PPP auth label to the library's auth protocol list. */
    public static List<SstpAuthProtocol> mapAuthProtocols(String raw) {
        String v = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT).replace("-", "").replace("_", "");
        switch (v) {
            case "pap":
                return Collections.singletonList(SstpAuthProtocol.PAP);
            case "eap":
            case "eapmschapv2":
            case "eapmschap2":
                return Collections.singletonList(SstpAuthProtocol.EAP_MSCHAP_V2);
            case "mschapv2":
            case "mschap":
            case "":
            default:
                return Arrays.asList(SstpAuthProtocol.MSCHAP_V2, SstpAuthProtocol.PAP);
        }
    }

    public static int effectivePort(Profile p) {
        return p.portOrZero() > 0 ? p.portOrZero() : 443;
    }

    /** First pure-IP DNS entry from dnsOverride, or null. */
    public static String customDns(Profile p) {
        return customDns(p, null);
    }

    /**
     * First pure-IP DNS entry, preferring the global DNS override (when non-empty) over the
     * profile's own dnsOverride. Returns null when neither has a pure IP entry.
     */
    public static String customDns(Profile p, String globalDnsOverride) {
        String raw = globalDnsOverride == null ? "" : globalDnsOverride.trim();
        String first = firstPureIp(raw);
        if (first != null) return first;
        String own = p.dnsOverride == null ? "" : p.dnsOverride.trim();
        return firstPureIp(own);
    }

    private static String firstPureIp(String raw) {
        if (raw.isEmpty()) return null;
        for (String part : raw.split("[,;\\s]+")) {
            String s = part.trim();
            if (s.isEmpty() || s.contains("://")) continue;
            if (s.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}") || s.matches("[0-9a-fA-F:]+") && s.contains(":")) return s;
        }
        return null;
    }

    public static List<String> allowedApplications(Profile p, String selfPackage) {
        return allowedApplications(p, selfPackage, null);
    }

    /**
     * SSTP's io.github.tim06:vpnprotocols-sstp runtime only supports an allow-list of apps
     * (allowedApplications). The global split-tunnel override is honoured for ALLOW; DISALLOW
     * cannot be represented by the library and results in an empty allow-list (full tunnel).
     */
    public static List<String> allowedApplications(Profile p, String selfPackage, com.opentunnel.app.model.GlobalSettings settings) {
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
        return apps;
    }

    /** Builds the SstpConfiguration instance for a profile. */
    public static SstpConfiguration toConfiguration(Profile p, String selfPackage) {
        return toConfiguration(p, selfPackage, null);
    }

    /** Builds SstpConfiguration using the global DNS override when non-empty. */
    public static SstpConfiguration toConfiguration(Profile p, String selfPackage, String globalDnsOverride) {
        return toConfiguration(p, selfPackage, globalDnsOverride, null);
    }

    /** Builds SstpConfiguration using global DNS + global split-tunnel override when set. */
    public static SstpConfiguration toConfiguration(Profile p, String selfPackage, String globalDnsOverride,
                                                    com.opentunnel.app.model.GlobalSettings settings) {
        String host = p.host();
        if (host == null || host.isEmpty()) throw new IllegalArgumentException("SSTP server address is required");
        String username = p.username == null ? "" : p.username.trim();
        String password = p.password == null ? "" : p.password;

        SstpProxyConfig proxy = null;
        String proxyMode = p.proxyMode == null ? "NONE" : p.proxyMode.toUpperCase(Locale.ROOT);
        if (!"NONE".equals(proxyMode) && p.proxyAddress != null && !p.proxyAddress.trim().isEmpty()) {
            int proxyPort = 0;
            try {
                proxyPort = Integer.parseInt(p.proxyPort == null ? "" : p.proxyPort.trim());
            } catch (NumberFormatException ignored) {
            }
            if (proxyPort > 0) proxy = new SstpProxyConfig(p.proxyAddress.trim(), proxyPort, null, null);
        }

        String dns = customDns(p, globalDnsOverride);
        int retry = 10;
        try {
            retry = Math.max(1, Integer.parseInt(p.retrySeconds == null ? "" : p.retrySeconds.trim()));
        } catch (NumberFormatException ignored) {
        }
        SstpReconnectionConfig reconnection = new SstpReconnectionConfig(p.autoReconnect, 3, retry);

        String sni = p.sni == null || p.sni.trim().isEmpty() ? null : p.sni.trim();

        return new SstpConfiguration(
                host,
                username,
                password,
                effectivePort(p),
                mapTlsVersion(p.sstpTls),
                !p.sstpIgnoreCert,
                false,                                   // useCustomCipherSuites
                Collections.<String>emptyList(),         // customCipherSuites
                sni,
                proxy,
                p.effectiveMtu(),
                1500,                                    // mru
                3,                                       // authTimeoutSeconds
                mapAuthProtocols(p.sstpPpp),
                true,                                    // enableIPv4
                false,                                   // enableIPv6
                false,                                   // requestStaticIPv4
                null,                                    // staticIPv4Address
                true,                                    // requestDnsAddress
                dns != null,                             // useCustomDnsServer
                dns,
                true,                                    // addDefaultRoute
                false,                                   // routePrivateAddresses
                Collections.<String>emptyList(),         // customRoutes
                allowedApplications(p, selfPackage, settings),
                reconnection,
                false,                                   // saveLogs
                null                                     // logDirectoryUri
        );
    }

    /** Serialised SstpConfiguration JSON — the raw payload of VpnConfig. */
    public static String buildJson(Profile p, String selfPackage) {
        return buildJson(p, selfPackage, null);
    }

    public static String buildJson(Profile p, String selfPackage, String globalDnsOverride) {
        return buildJson(p, selfPackage, globalDnsOverride, null);
    }

    public static String buildJson(Profile p, String selfPackage, String globalDnsOverride,
                                   com.opentunnel.app.model.GlobalSettings settings) {
        SstpConfiguration cfg = toConfiguration(p, selfPackage, globalDnsOverride, settings);
        return Json.Default.encodeToString(SstpConfiguration.Companion.serializer(), cfg);
    }
}
