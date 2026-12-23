package com.opentunnel.app.model;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class ProfileModelTest {

    private static Profile awgProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.AMNEZIAWG;
        p.name = "AWG";
        p.privateKey = "PRIV=";
        p.publicKey = "PUB=";
        p.address = "10.0.0.2/32";
        p.endpoint = "awg.example.com:51820";
        p.server = "awg.example.com";
        p.port = 51820;
        p.allowedIps = "0.0.0.0/0, ::/0";
        p.jc = "4";
        p.jmin = "40";
        p.jmax = "70";
        p.s1 = "12";
        p.s2 = "24";
        p.h1 = "100";
        p.h2 = "200";
        p.h3 = "300";
        p.h4 = "400";
        return p;
    }

    @Test
    public void validAmneziaWgPassesValidation() {
        assertNull(awgProfile().validate());
    }

    @Test
    public void amneziaWgValidationRejectsBadParams() {
        Profile p = awgProfile();
        p.jc = "";
        assertNotNull(p.validate());

        p = awgProfile();
        p.jc = "abc";
        assertNotNull(p.validate());

        p = awgProfile();
        p.jc = "0";
        assertNotNull(p.validate());

        p = awgProfile();
        p.jmin = "80";
        p.jmax = "70";
        assertNotNull(p.validate());

        p = awgProfile();
        p.s1 = "-5";
        assertNotNull(p.validate());

        p = awgProfile();
        p.h1 = "notnum";
        assertNotNull(p.validate());

        p = awgProfile();
        p.jmin = "";
        p.jmax = "";
        assertNull(p.validate());
    }

    @Test
    public void amneziaWgParamsSurviveJsonRoundTrip() {
        Profile p = awgProfile();
        Profile copy = Profile.fromJson(p.toJson());
        assertEquals("4", copy.jc);
        assertEquals("40", copy.jmin);
        assertEquals("70", copy.jmax);
        assertEquals("12", copy.s1);
        assertEquals("24", copy.s2);
        assertEquals("100", copy.h1);
        assertEquals("400", copy.h4);
        assertEquals(Profile.Protocol.AMNEZIAWG, copy.protocol);
    }

    @Test
    public void openVpnSubtitleReflectsEffectiveTransport() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.server = "uk2-auto-udp-obf.dns2use.com";
        p.port = 80;
        p.rawConfig = "client\ndev tun\nproto udp\nremote uk2-auto-udp-obf.dns2use.com 80\n";
        // Raw config is UDP -> must NOT show the hardcoded TCP label.
        assertEquals("OpenVPN · uk2-auto-udp-obf.dns2use.com:80 UDP", p.subtitle());
        // Explicit editor choice wins.
        p.ovpnProto = "tcp";
        assertEquals("OpenVPN · uk2-auto-udp-obf.dns2use.com:80 TCP", p.subtitle());
        p.ovpnProto = "udp";
        assertEquals("OpenVPN · uk2-auto-udp-obf.dns2use.com:80 UDP", p.subtitle());
        // No ovpnProto -> derived from raw config (tcp raw -> TCP); 0.5.5: the subtitle's
        // host:port also follows the first `remote` line of the raw config.
        p.ovpnProto = "";
        p.rawConfig = "client\nproto tcp-client\nremote h.example 443\n";
        assertEquals("OpenVPN · h.example:443 TCP", p.subtitle());
    }

    @Test
    public void globalSettingsDefaultsAreSane() {
        GlobalSettings s = new GlobalSettings();
        assertEquals("1500", s.defaultMtu);
        assertEquals("1.1.1.1", s.defaultDns);
        assertEquals(GlobalSettings.MODE_VPN, s.connectionMode);
        assertEquals(10808, s.proxySocksPort);
        assertEquals(10809, s.proxyHttpPort);
        assertTrue(s.proxyLocalhostOnly);
        assertTrue(!s.isProxyMode());
    }
}
