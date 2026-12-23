package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;
import com.tim.vpnprotocols.sstp.config.SstpAuthProtocol;
import com.tim.vpnprotocols.sstp.config.SstpConfiguration;

import org.junit.Test;

import java.util.Arrays;
import java.util.List;

public class SstpConfigBuilderTest {

    private static Profile baseProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.SSTP;
        p.name = "Work SSTP";
        p.server = "sstp.example.com";
        p.port = 443;
        p.username = "alice";
        p.password = "s3cret";
        p.sstpTls = "tls1_2";
        p.sstpPpp = "mschapv2";
        p.sstpIgnoreCert = false;
        return p;
    }

    @Test
    public void mapsTlsVersionLabels() {
        assertEquals("TLSv1.2", SstpConfigBuilder.mapTlsVersion("tls1_2"));
        assertEquals("TLSv1.2", SstpConfigBuilder.mapTlsVersion("TLSv1.2"));
        assertEquals("TLSv1.3", SstpConfigBuilder.mapTlsVersion("tls1_3"));
        assertEquals("TLSv1", SstpConfigBuilder.mapTlsVersion("tls1_0"));
        assertEquals("TLSv1.1", SstpConfigBuilder.mapTlsVersion("tls1_1"));
        assertEquals("DEFAULT", SstpConfigBuilder.mapTlsVersion(""));
        assertEquals("DEFAULT", SstpConfigBuilder.mapTlsVersion(null));
    }

    @Test
    public void mapsAuthProtocols() {
        assertEquals(Arrays.asList(SstpAuthProtocol.MSCHAP_V2, SstpAuthProtocol.PAP),
                SstpConfigBuilder.mapAuthProtocols("mschapv2"));
        assertEquals(Arrays.asList(SstpAuthProtocol.PAP), SstpConfigBuilder.mapAuthProtocols("pap"));
        assertEquals(Arrays.asList(SstpAuthProtocol.EAP_MSCHAP_V2), SstpConfigBuilder.mapAuthProtocols("eap"));
        List<SstpAuthProtocol> def = SstpConfigBuilder.mapAuthProtocols(null);
        assertTrue(def.contains(SstpAuthProtocol.MSCHAP_V2));
    }

    @Test
    public void defaultPortIs443() {
        Profile p = baseProfile();
        p.port = 0;
        assertEquals(443, SstpConfigBuilder.effectivePort(p));
    }

    @Test
    public void picksPureIpCustomDns() {
        Profile p = baseProfile();
        assertEquals(null, SstpConfigBuilder.customDns(p));
        p.dnsOverride = "https://dns.google/dns-query, 9.9.9.10";
        assertEquals("9.9.9.10", SstpConfigBuilder.customDns(p));
    }

    @Test
    public void allowListExcludesSelf() {
        Profile p = baseProfile();
        p.splitMode = "ALLOW";
        p.splitApps = Arrays.asList("com.example.app", "com.opentunnel.app");
        assertEquals(Arrays.asList("com.example.app"),
                SstpConfigBuilder.allowedApplications(p, "com.opentunnel.app"));
    }

    @Test
    public void buildsSstpConfigurationFields() {
        Profile p = baseProfile();
        SstpConfiguration cfg = SstpConfigBuilder.toConfiguration(p, "com.opentunnel.app");
        assertNotNull(cfg);
        assertEquals("sstp.example.com", cfg.getHostname());
        assertEquals("alice", cfg.getUsername());
        assertEquals("s3cret", cfg.getPassword());
        assertEquals(443, cfg.getPort());
        assertEquals("TLSv1.2", cfg.getSslVersion());
        assertTrue(cfg.getVerifyServerCertificate());
        assertEquals(p.effectiveMtu(), cfg.getMtu());
        assertEquals(Arrays.asList(SstpAuthProtocol.MSCHAP_V2, SstpAuthProtocol.PAP), cfg.getAuthProtocols());
        assertTrue(cfg.getEnableIPv4());
        assertFalse(cfg.getEnableIPv6());
        assertTrue(cfg.getAddDefaultRoute());
        assertFalse(cfg.getUseCustomDnsServer());
    }

    @Test
    public void serialisesConfigurationToJson() {
        Profile p = baseProfile();
        String json = SstpConfigBuilder.buildJson(p, "com.opentunnel.app");
        assertNotNull(json);
        assertTrue(json.contains("\"hostname\":\"sstp.example.com\""));
        assertTrue(json.contains("\"username\":\"alice\""));
        assertTrue(json.contains("\"sslVersion\":\"TLSv1.2\""));

        // Round-trip through the same serializer the SSTP service uses in wrapConfig().
        SstpConfiguration decoded = kotlinx.serialization.json.Json.Default.decodeFromString(
                SstpConfiguration.Companion.serializer(), json);
        assertNotNull(decoded);
        assertEquals("sstp.example.com", decoded.getHostname());
        assertEquals("alice", decoded.getUsername());
        assertEquals("s3cret", decoded.getPassword());
        assertEquals(443, decoded.getPort());
        assertEquals("TLSv1.2", decoded.getSslVersion());
        assertTrue(decoded.getVerifyServerCertificate());
        assertEquals(Arrays.asList(SstpAuthProtocol.MSCHAP_V2, SstpAuthProtocol.PAP), decoded.getAuthProtocols());
        assertTrue(decoded.getEnableIPv4());
        assertFalse(decoded.getEnableIPv6());
        assertTrue(decoded.getAddDefaultRoute());
    }
}
