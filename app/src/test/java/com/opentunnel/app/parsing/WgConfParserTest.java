package com.opentunnel.app.parsing;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

public class WgConfParserTest {

    private static final String WG_CONF = "# comment\n"
            + "[Interface]\n"
            + "PrivateKey = PRIVATE_KEY_BASE64=\n"
            + "Address = 10.0.0.2/32, fd00::2/128\n"
            + "DNS = 1.1.1.1, 8.8.8.8\n"
            + "MTU = 1420\n"
            + "\n"
            + "[Peer]\n"
            + "PublicKey = PUBLIC_KEY_BASE64=\n"
            + "PresharedKey = PSK_BASE64=\n"
            + "AllowedIPs = 0.0.0.0/0, ::/0\n"
            + "Endpoint = vpn.example.com:51820\n"
            + "PersistentKeepalive = 25\n";

    private static final String AWG_CONF = WG_CONF.replace("MTU = 1420\n",
            "MTU = 1280\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 12\nS2 = 24\nH1 = 100\nH2 = 200\nH3 = 300\nH4 = 400\n");

    @Test
    public void parsesWireGuardConf() {
        Profile p = WgConfParser.parse(WG_CONF);
        assertEquals(Profile.Protocol.WIREGUARD, p.protocol);
        assertEquals("PRIVATE_KEY_BASE64=", p.privateKey);
        assertEquals("PUBLIC_KEY_BASE64=", p.publicKey);
        assertEquals("PSK_BASE64=", p.presharedKey);
        assertEquals("10.0.0.2/32, fd00::2/128", p.address);
        assertEquals("vpn.example.com", p.server);
        assertEquals(51820, p.port);
        assertEquals("vpn.example.com:51820", p.endpoint);
        assertEquals("0.0.0.0/0, ::/0", p.allowedIps);
        assertEquals("25", p.keepalive);
        assertEquals("1420", p.wgMtu);
        assertEquals("1.1.1.1,8.8.8.8", p.dnsOverride);
        assertTrue(p.jc.isEmpty());
    }

    @Test
    public void detectsAmneziaWgAndParameters() {
        Profile p = WgConfParser.parse(AWG_CONF);
        assertEquals(Profile.Protocol.AMNEZIAWG, p.protocol);
        assertEquals("4", p.jc);
        assertEquals("40", p.jmin);
        assertEquals("70", p.jmax);
        assertEquals("12", p.s1);
        assertEquals("24", p.s2);
        assertEquals("100", p.h1);
        assertEquals("400", p.h4);
        assertEquals("1280", p.wgMtu);
    }

    @Test
    public void buildsConfFromProfile() {
        Profile p = WgConfParser.parse(WG_CONF);
        p.name = "Test WG";
        String built = WgConfParser.build(p);
        assertTrue(built.contains("[Interface]"));
        assertTrue(built.contains("PrivateKey = PRIVATE_KEY_BASE64="));
        assertTrue(built.contains("Address = 10.0.0.2/32, fd00::2/128"));
        assertTrue(built.contains("Endpoint = vpn.example.com:51820"));
        assertTrue(built.contains("PersistentKeepalive = 25"));
        // Round trip through the parser
        Profile again = WgConfParser.parse(built);
        assertEquals("vpn.example.com", again.server);
        assertEquals(51820, again.port);
        assertEquals("PUBLIC_KEY_BASE64=", again.publicKey);
    }

    @Test
    public void buildsAmneziaConfWithParams() {
        Profile p = WgConfParser.parse(AWG_CONF);
        String built = WgConfParser.buildAmnezia(p);
        assertTrue(built.contains("Jc = 4"));
        assertTrue(built.contains("H4 = 400"));
        assertNotNull(WgConfParser.parse(built));
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsGarbage() {
        WgConfParser.parse("not a config at all");
    }
}
