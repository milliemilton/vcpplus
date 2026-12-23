package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.junit.Test;
import org.strongswan.android.data.VpnType;

public class Ikev2CertConfigTest {

    private static Profile certProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.IKEV2;
        p.name = "Corp IKEv2";
        p.server = "ikev2.corp.example";
        p.ikev2AuthMode = "CERT";
        p.ikev2CaCert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
        p.ikev2ClientCert = "UEsDBBQAAAAIAA==";
        p.ikev2ClientCertPass = "p12pass";
        p.ikev2ClientCertAlias = "corp-client";
        return p;
    }

    @Test
    public void certModeMapsFieldsAndVpnType() {
        Profile p = certProfile();
        assertTrue(p.isIkev2CertMode());

        Ikev2Config cfg = Ikev2Config.from(p);
        assertEquals(Ikev2Config.AUTH_CERT, cfg.authMode);
        assertTrue(cfg.isCertMode());
        assertEquals("Corp IKEv2", cfg.name);
        assertEquals("ikev2.corp.example", cfg.gateway);
        assertEquals("corp-client", cfg.clientCertAlias);
        assertEquals("UEsDBBQAAAAIAA==", cfg.clientCertBase64);
        assertEquals("p12pass", cfg.clientCertPass);
        assertEquals("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----", cfg.caCertPem);
        assertEquals(VpnType.IKEV2_EAP_TLS, cfg.vpnType());
        assertEquals("f000aa01-0451-4000-b000-000000000000", cfg.uuid().toString());
    }

    @Test
    public void eapModeKeepsUsernamePasswordAndIkev2EapType() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.IKEV2;
        p.server = "vpn.example.com";
        p.username = "alice";
        p.password = "secret";
        assertFalse(p.isIkev2CertMode());
        Ikev2Config cfg = Ikev2Config.from(p);
        assertEquals(Ikev2Config.AUTH_EAP, cfg.authMode);
        assertEquals("alice", cfg.username);
        assertEquals("secret", cfg.password);
        assertEquals(VpnType.IKEV2_EAP, cfg.vpnType());
    }

    @Test
    public void certModeValidationRequiresCertOrAlias() {
        Profile p = certProfile();
        assertEquals(null, p.validate());

        p.ikev2ClientCertAlias = "";
        p.ikev2ClientCert = "";
        assertNotNull(p.validate());

        p.ikev2ClientCert = "UEsDBBQAAAAIAA==";
        assertEquals(null, p.validate());

        p.ikev2ClientCert = "";
        p.ikev2ClientCertAlias = "corp-client";
        assertEquals(null, p.validate());

        // certificate mode does not require username/password
        p.username = "";
        p.password = "";
        assertEquals(null, p.validate());
    }

    @Test
    public void certFieldsSurviveProfileJsonRoundTrip() {
        Profile p = certProfile();
        Profile copy = Profile.fromJson(p.toJson());
        assertEquals("CERT", copy.ikev2AuthMode);
        assertEquals(p.ikev2CaCert, copy.ikev2CaCert);
        assertEquals(p.ikev2ClientCert, copy.ikev2ClientCert);
        assertEquals(p.ikev2ClientCertPass, copy.ikev2ClientCertPass);
        assertEquals(p.ikev2ClientCertAlias, copy.ikev2ClientCertAlias);
        assertTrue(copy.isIkev2CertMode());
    }

    @Test
    public void eapModeCanStillCarryCaCertificateForPrivateCa() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.IKEV2;
        p.server = "vpn.corp.example";
        p.username = "alice";
        p.password = "secret";
        p.ikev2CaCert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
        assertFalse(p.isIkev2CertMode());
        Ikev2Config cfg = Ikev2Config.from(p);
        assertEquals(Ikev2Config.AUTH_EAP, cfg.authMode);
        assertEquals("alice", cfg.username);
        assertEquals("secret", cfg.password);
        assertTrue(cfg.caCertPem.startsWith("-----BEGIN CERTIFICATE-----"));
        assertEquals(VpnType.IKEV2_EAP, cfg.vpnType());
        // CA cert survives JSON round trip in EAP mode too
        Profile copy = Profile.fromJson(p.toJson());
        assertEquals(p.ikev2CaCert, copy.ikev2CaCert);
        assertFalse(copy.isIkev2CertMode());
    }

    @Test
    public void authModeNormalization() {
        assertEquals("CERT", Ikev2Config.normalizeAuthMode("cert"));
        assertEquals("CERT", Ikev2Config.normalizeAuthMode("Certificate / EAP-TLS"));
        assertEquals("EAP", Ikev2Config.normalizeAuthMode("EAP"));
        assertEquals("EAP", Ikev2Config.normalizeAuthMode(null));
        assertTrue(new Ikev2Config("n", "g", "u", "p").dnsServers.isEmpty());
    }
}
