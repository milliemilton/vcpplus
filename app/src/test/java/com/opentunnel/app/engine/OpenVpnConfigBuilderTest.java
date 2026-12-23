package com.opentunnel.app.engine;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

import java.util.Arrays;

public class OpenVpnConfigBuilderTest {

    private static Profile baseProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.name = "Office";
        p.server = "vpn.example.com";
        p.port = 1194;
        return p;
    }

    @Test
    public void rawConfigIsUsedVerbatim() {
        Profile p = baseProfile();
        String raw = "client\ndev tun\nproto tcp\nremote office.example.org 443\nremote-cert-tls server\n";
        p.rawConfig = raw;
        assertEquals(raw.trim(), OpenVpnConfigBuilder.buildConfigText(p));
    }

    @Test
    public void generatesMinimalConfigFromFieldsWhenNoRawConfig() {
        Profile p = baseProfile();
        String cfg = OpenVpnConfigBuilder.buildConfigText(p);
        assertTrue(cfg.contains("client\n"));
        assertTrue(cfg.contains("dev tun\n"));
        assertTrue(cfg.contains("proto udp\n"));
        assertTrue(cfg.contains("remote vpn.example.com 1194\n"));
        assertTrue(cfg.contains("remote-cert-tls server\n"));
    }

    @Test
    public void defaultPortIs1194() {
        Profile p = baseProfile();
        p.port = 0;
        assertTrue(OpenVpnConfigBuilder.buildConfigText(p).contains("remote vpn.example.com 1194\n"));
    }

    @Test
    public void parsesRemoteAndProtoFromRawConfig() {
        Profile p = baseProfile();
        p.rawConfig = "client\nproto tcp-client\nremote gw.example.net 8443\n";
        assertEquals("tcp", OpenVpnConfigBuilder.transport(p));
        assertEquals("gw.example.net", OpenVpnConfigBuilder.remoteHost(p));
        assertEquals(8443, OpenVpnConfigBuilder.remotePort(p));
    }

    @Test
    public void fallsBackToProfileValuesForRemote() {
        Profile p = baseProfile();
        assertEquals("udp", OpenVpnConfigBuilder.transport(p));
        assertEquals("vpn.example.com", OpenVpnConfigBuilder.remoteHost(p));
        assertEquals(1194, OpenVpnConfigBuilder.remotePort(p));
    }

    @Test
    public void allowListExcludesSelfAndBlanks() {
        Profile p = baseProfile();
        p.splitMode = "ALLOW";
        p.splitApps = Arrays.asList("com.example.browser", "com.opentunnel.app", " ", "com.example.chat", "com.example.browser");
        assertArrayEquals(new String[]{"com.example.browser", "com.example.chat"},
                OpenVpnConfigBuilder.allowedApplications(p, "com.opentunnel.app"));
    }

    @Test
    public void disallowAndOffModesProduceEmptyAllowList() {
        Profile p = baseProfile();
        p.splitMode = "DISALLOW";
        p.splitApps = Arrays.asList("com.example.browser");
        assertEquals(0, OpenVpnConfigBuilder.allowedApplications(p, "com.opentunnel.app").length);
        p.splitMode = "OFF";
        assertEquals(0, OpenVpnConfigBuilder.allowedApplications(p, "com.opentunnel.app").length);
    }

    @Test
    public void detectsUserPasswordAuth() {
        Profile p = baseProfile();
        assertFalse(OpenVpnConfigBuilder.hasUserPasswordAuth(p));
        p.rawConfig = "client\nauth-user-pass\nremote a 1194\n";
        assertTrue(OpenVpnConfigBuilder.hasUserPasswordAuth(p));
        p.rawConfig = "";
        p.username = "alice";
        assertTrue(OpenVpnConfigBuilder.hasUserPasswordAuth(p));
    }
}
