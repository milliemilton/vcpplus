package com.opentunnel.app.engine;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

public class AmneziaWgEngineTest {

    private static Profile awgProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.AMNEZIAWG;
        p.name = "AWG";
        p.privateKey = "PRIV=";
        p.publicKey = "PUB=";
        p.presharedKey = "PSK=";
        p.address = "10.8.1.2/32";
        p.endpoint = "awg.example.com:51820";
        p.server = "awg.example.com";
        p.port = 51820;
        p.allowedIps = "0.0.0.0/0, ::/0";
        p.keepalive = "25";
        p.dnsOverride = "1.1.1.2";
        p.wgMtu = "1280";
        p.jc = "4";
        p.jmin = "40";
        p.jmax = "70";
        p.s1 = "20";
        p.s2 = "30";
        p.h1 = "1111111";
        p.h2 = "2222222";
        p.h3 = "3333333";
        p.h4 = "4444444";
        return p;
    }

    @Test
    public void buildsAmneziaWgConfigWithAllObfuscationParams() {
        Profile p = awgProfile();
        String cfg = AmneziaWgEngine.buildConfigText(p, "com.opentunnel.app", null);
        assertTrue(cfg.startsWith("[Interface]\n"));
        assertTrue(cfg.contains("PrivateKey = PRIV=\n"));
        assertTrue(cfg.contains("Address = 10.8.1.2/32\n"));
        assertTrue(cfg.contains("DNS = 1.1.1.2\n"));
        assertTrue(cfg.contains("MTU = 1280\n"));
        assertTrue(cfg.contains("Jc = 4\n"));
        assertTrue(cfg.contains("Jmin = 40\n"));
        assertTrue(cfg.contains("Jmax = 70\n"));
        assertTrue(cfg.contains("S1 = 20\n"));
        assertTrue(cfg.contains("S2 = 30\n"));
        assertTrue(cfg.contains("H1 = 1111111\n"));
        assertTrue(cfg.contains("H2 = 2222222\n"));
        assertTrue(cfg.contains("H3 = 3333333\n"));
        assertTrue(cfg.contains("H4 = 4444444\n"));
        assertTrue(cfg.contains("[Peer]\n"));
        assertTrue(cfg.contains("PublicKey = PUB=\n"));
        assertTrue(cfg.contains("PresharedKey = PSK=\n"));
        assertTrue(cfg.contains("AllowedIPs = 0.0.0.0/0, ::/0\n"));
        assertTrue(cfg.contains("Endpoint = awg.example.com:51820\n"));
        assertTrue(cfg.contains("PersistentKeepalive = 25\n"));
        // default split mode keeps the app itself outside the tunnel
        assertTrue(cfg.contains("ExcludedApplications = com.opentunnel.app\n"));
    }

    @Test
    public void globalDnsOverrideReplacesProfileDns() {
        Profile p = awgProfile();
        String cfg = AmneziaWgEngine.buildConfigText(p, "com.opentunnel.app", "9.9.9.9, 8.8.8.8");
        assertTrue(cfg.contains("DNS = 9.9.9.9,8.8.8.8\n"));
        assertFalse(cfg.contains("DNS = 1.1.1.2\n"));
    }

    @Test
    public void omitsEmptyObfuscationParamsAndFallsBackToDefaultDns() {
        Profile p = awgProfile();
        p.dnsOverride = "";
        p.s1 = "";
        p.h2 = "  ";
        p.keepalive = "0";
        p.endpoint = "";
        String cfg = AmneziaWgEngine.buildConfigText(p, "com.opentunnel.app", null);
        assertTrue(cfg.contains("DNS = 1.1.1.1\n"));
        assertFalse(cfg.contains("S1 ="));
        assertFalse(cfg.contains("H2 ="));
        assertFalse(cfg.contains("PersistentKeepalive"));
        assertTrue(cfg.contains("Endpoint = awg.example.com:51820\n"));
    }

    @Test
    public void splitTunnelAllowAndDisallowModes() {
        Profile p = awgProfile();
        p.splitMode = "ALLOW";
        p.splitApps.add("com.example.browser");
        p.splitApps.add("com.opentunnel.app");
        String allow = AmneziaWgEngine.buildConfigText(p, "com.opentunnel.app", null);
        assertTrue(allow.contains("IncludedApplications = com.example.browser\n"));
        assertFalse(allow.contains("ExcludedApplications"));

        p.splitMode = "DISALLOW";
        p.splitApps.clear();
        p.splitApps.add("com.example.chat");
        String disallow = AmneziaWgEngine.buildConfigText(p, "com.opentunnel.app", null);
        assertTrue(disallow.contains("ExcludedApplications = com.opentunnel.app, com.example.chat\n"));
    }
}
