package com.opentunnel.app.engine;

import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;

import org.strongswan.android.data.VpnType;

import java.util.Locale;
import java.util.UUID;

/**
 * Plain value object describing the strongSwan IKEv2 profile OpenTunnel writes into the
 * bundled strongswan/io.github.tim06:ikev2 1.1.3 profile database.
 *
 * Two auth modes are supported:
 *   - EAP  -> VpnType.IKEV2_EAP (username/password EAP-MSCHAPv2)
 *   - CERT -> VpnType.IKEV2_EAP_TLS (client certificate / EAP-TLS)
 *             CA certificate: imported into strongSwan's LocalCertificateStore and referenced
 *             through VpnProfile.certificateAlias ("local:<sha1>").
 *             Client certificate: must be a private key installed in Android KeyChain; its
 *             alias is written to VpnProfile.userCertificateAlias (CharonVpnService reads it
 *             via KeyChain.getCertificateChain / KeyChain.getPrivateKey).
 */
public final class Ikev2Config {

    /** Fixed profile UUID used by the io.github.tim06:ikev2 wrapper (Ikev2Connection). */
    public static final String PROFILE_UUID = "f000aa01-0451-4000-b000-000000000000";

    public static final String AUTH_EAP = "EAP";
    public static final String AUTH_CERT = "CERT";

    public final String name;
    public final String gateway;
    public final String username;
    public final String password;
    // ---- certificate mode ----
    public final String authMode;          // EAP | CERT
    public final String caCertPem;         // CA certificate PEM text ("" when unused)
    public final String clientCertBase64;  // PKCS#12 bytes base64 ("" when unused)
    public final String clientCertPass;
    public final String clientCertAlias;   // Android KeyChain alias ("" when not installed)
    // ---- global DNS ----
    public final String dnsServers;        // comma separated DNS servers ("" = server-pushed / none)
    // ---- strongSwan advanced ----
    public final String localId;           // IKE local identity ("" = strongSwan default)
    public final String remoteId;          // IKE remote identity / server ID ("" = gateway)
    public final String excludedSubnets;   // comma separated CIDRs excluded from the tunnel
    public final String mtu;               // integer MTU as text ("" = default)

    public Ikev2Config(String name, String gateway, String username, String password) {
        this(name, gateway, username, password, AUTH_EAP, "", "", "", "", "", "", "", "", "");
    }

    public Ikev2Config(String name, String gateway, String username, String password,
                       String authMode, String caCertPem, String clientCertBase64,
                       String clientCertPass, String clientCertAlias, String dnsServers) {
        this(name, gateway, username, password, authMode, caCertPem, clientCertBase64,
                clientCertPass, clientCertAlias, dnsServers, "", "", "", "");
    }

    public Ikev2Config(String name, String gateway, String username, String password,
                       String authMode, String caCertPem, String clientCertBase64,
                       String clientCertPass, String clientCertAlias, String dnsServers,
                       String localId, String remoteId, String excludedSubnets, String mtu) {
        this.name = name;
        this.gateway = gateway;
        this.username = username;
        this.password = password;
        this.authMode = AUTH_CERT.equals(normalizeAuthMode(authMode)) ? AUTH_CERT : AUTH_EAP;
        this.caCertPem = caCertPem == null ? "" : caCertPem;
        this.clientCertBase64 = clientCertBase64 == null ? "" : clientCertBase64;
        this.clientCertPass = clientCertPass == null ? "" : clientCertPass;
        this.clientCertAlias = clientCertAlias == null ? "" : clientCertAlias;
        this.dnsServers = dnsServers == null ? "" : dnsServers;
        this.localId = localId == null ? "" : localId.trim();
        this.remoteId = remoteId == null ? "" : remoteId.trim();
        this.excludedSubnets = excludedSubnets == null ? "" : excludedSubnets.trim();
        this.mtu = mtu == null ? "" : mtu.trim();
    }

    /** Parsed MTU or null when unset/invalid. */
    public Integer mtuOrNull() {
        if (mtu == null || mtu.trim().isEmpty()) return null;
        try {
            int v = Integer.parseInt(mtu.trim());
            return v >= 576 && v <= 65535 ? v : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public UUID uuid() {
        return UUID.fromString(PROFILE_UUID);
    }

    public boolean isCertMode() {
        return AUTH_CERT.equals(authMode);
    }

    /** strongSwan VpnType for this auth mode. */
    public VpnType vpnType() {
        return isCertMode() ? VpnType.IKEV2_EAP_TLS : VpnType.IKEV2_EAP;
    }

    public static String normalizeAuthMode(String mode) {
        if (mode == null) return AUTH_EAP;
        String m = mode.trim().toUpperCase(Locale.ROOT);
        if (m.equals("CERT") || m.contains("CERT") || m.contains("TLS")) return AUTH_CERT;
        return AUTH_EAP;
    }

    /** Normalises a server entry: strips a scheme ("ikev2://"), path and :port suffix. */
    public static String gatewayFrom(String server) {
        if (server == null) return "";
        String s = server.trim();
        int scheme = s.indexOf("://");
        if (scheme >= 0) s = s.substring(scheme + 3);
        int slash = s.indexOf('/');
        if (slash >= 0) s = s.substring(0, slash);
        if (s.startsWith("[")) {
            int end = s.indexOf(']');
            if (end > 0) s = s.substring(1, end);
        } else {
            int colon = s.indexOf(':');
            if (colon > 0 && s.indexOf(':', colon + 1) < 0) s = s.substring(0, colon);
        }
        return s.toLowerCase(Locale.ROOT).equals("") ? "" : s;
    }

    public static Ikev2Config from(Profile p) {
        return from(p, null);
    }

    /**
     * @param globalDnsOverride optional comma separated global DNS override (from GlobalSettings);
     *                          null/empty keeps the profile's own DNS.
     */
    public static Ikev2Config from(Profile p, String globalDnsOverride) {
        String gateway = gatewayFrom(p.host());
        if (gateway.isEmpty() && p.rawConfig != null) {
            // Allow a single "host = ..." / "gateway = ..." line in the optional notes box.
            for (String line : p.rawConfig.split("\\r?\\n")) {
                String l = line.trim();
                String lower = l.toLowerCase(Locale.ROOT);
                if (lower.startsWith("host") || lower.startsWith("gateway") || lower.startsWith("server")) {
                    int eq = l.indexOf('=');
                    if (eq > 0) {
                        gateway = gatewayFrom(l.substring(eq + 1));
                        break;
                    }
                }
            }
        }
        String username = p.username == null ? "" : p.username.trim();
        String password = p.password == null ? "" : p.password;
        String mode = p.isIkev2CertMode() ? AUTH_CERT : AUTH_EAP;
        String dns;
        if (globalDnsOverride != null && !globalDnsOverride.trim().isEmpty()) {
            dns = GlobalSettings.joinCsv(GlobalSettings.parseDnsList(globalDnsOverride));
        } else {
            dns = GlobalSettings.joinCsv(GlobalSettings.parseDnsList(p.dnsOverride));
        }
        return new Ikev2Config(
                p.displayName(),
                gateway,
                username,
                password,
                mode,
                trim(p.ikev2CaCert),
                trim(p.ikev2ClientCert),
                p.ikev2ClientCertPass == null ? "" : p.ikev2ClientCertPass,
                trim(p.ikev2ClientCertAlias),
                dns,
                trim(p.ikev2LocalId),
                trim(p.ikev2RemoteId),
                trim(p.ikev2ExcludedSubnets),
                trim(p.ikev2Mtu));
    }

    private static String trim(String s) {
        return s == null ? "" : s.trim();
    }
}
