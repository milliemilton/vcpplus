package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.opentunnel.app.model.Profile;

import org.junit.Test;
import org.strongswan.android.data.VpnType;

public class XorIkev2FixesTest {

    private static Profile ovpn() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.server = "vpn.example.com";
        p.port = 1194;
        return p;
    }

    @Test
    public void scrambleReverseAndXorptrposTakeNoPassword() {
        Profile p = ovpn();
        OpenVpnObfs.applyFromConfigText("client\nscramble reverse\n", p);
        assertEquals("XOR", p.ovpnObfsMode);
        assertEquals("reverse", p.ovpnScrambleMethod);
        assertEquals("", p.ovpnObfsPassword);
        assertEquals("scramble reverse", OpenVpnObfs.scrambleDirective(p));

        Profile p2 = ovpn();
        OpenVpnObfs.applyFromConfigText("client\nscramble xorptrpos\n", p2);
        assertEquals("xorptrpos", p2.ovpnScrambleMethod);
        assertEquals("", p2.ovpnObfsPassword);
        assertEquals("scramble xorptrpos", OpenVpnObfs.scrambleDirective(p2));
    }

    @Test
    public void scrambleQuotedPasswordUnquotedAndRequoted() {
        Profile p = ovpn();
        OpenVpnObfs.applyFromConfigText("client\nscramble obfuscate \"z7+B4h{& x\"\n", p);
        assertEquals("obfuscate", p.ovpnScrambleMethod);
        assertEquals("z7+B4h{& x", p.ovpnObfsPassword);
        assertEquals("scramble obfuscate \"z7+B4h{& x\"", OpenVpnObfs.scrambleDirective(p));
    }

    @Test
    public void scrambleMissingPasswordAndUnknownMethodError() {
        Profile p = ovpn();
        OpenVpnObfs.applyFromConfigText("client\nscramble xormask\n", p);
        assertEquals("xormask", p.ovpnScrambleMethod);
        assertNotNull(OpenVpnObfs.scrambleError(p));
        try {
            OpenVpnObfs.scrambleDirective(p);
            fail("expected IllegalArgumentException");
        } catch (IllegalArgumentException expected) {
        }

        Profile p2 = ovpn();
        OpenVpnObfs.applyFromConfigText("client\nscramble frobnicate pw\n", p2);
        assertEquals("frobnicate", p2.ovpnScrambleMethod);
        assertNotNull(OpenVpnObfs.scrambleError(p2));
    }

    @Test
    public void ikev2CertIsCertNotEapTlsUnlessExplicit() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.IKEV2;
        p.server = "ike.example.com";
        p.ikev2AuthMode = "CERT";
        assertEquals(VpnType.IKEV2_CERT, Ikev2Config.from(p).vpnType());
        p.ikev2AuthMode = "EAP_TLS";
        assertEquals(VpnType.IKEV2_EAP_TLS, Ikev2Config.from(p).vpnType());
        assertTrue(Ikev2Config.from(p).isCertMode());
    }

    @Test
    public void ikev2PortAndProposals() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.IKEV2;
        p.server = "ike.example.com:8443";
        p.username = "u";
        p.password = "pw";
        Ikev2Config cfg = Ikev2Config.from(p);
        assertEquals("ike.example.com", cfg.gateway);
        assertEquals(Integer.valueOf(8443), cfg.portOrNull());

        p.ikev2Port = "4500";
        p.ikev2IkeProposal = "aes256-sha256-modp2048";
        p.ikev2EspProposal = "aes256-sha256";
        cfg = Ikev2Config.from(p);
        assertEquals(Integer.valueOf(4500), cfg.portOrNull());
        assertEquals("aes256-sha256-modp2048", cfg.ikeProposal);
        assertEquals("aes256-sha256", cfg.espProposal);

        Profile copy = Profile.fromJson(p.toJson());
        assertEquals("4500", copy.ikev2Port);
        assertEquals("aes256-sha256-modp2048", copy.ikev2IkeProposal);
        assertEquals("aes256-sha256", copy.ikev2EspProposal);
        assertNull(new Ikev2Config("n", "g", "u", "p").portOrNull());
    }
}
