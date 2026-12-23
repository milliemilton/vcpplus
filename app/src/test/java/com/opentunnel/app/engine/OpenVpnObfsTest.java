package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.json.JSONObject;
import org.junit.Test;

import java.util.List;

public class OpenVpnObfsTest {

    private static Profile openVpnProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.name = "OV";
        p.server = "vpn.example.com";
        p.port = 1194;
        p.rawConfig = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\n";
        return p;
    }

    @Test
    public void obfuscationFieldsSurviveJsonRoundTrip() {
        Profile p = openVpnProfile();
        p.ovpnObfsMode = "OBFS4";
        p.ovpnObfsPassword = "pw";
        p.ovpnScrambleMethod = "xorptrpos";
        p.ovpnObfsRemote = "203.0.113.5";
        p.ovpnObfsPort = "8443";
        p.ovpnObfsCert = "CERT/STRING==";
        p.ovpnObfsIatMode = "2";

        Profile copy = Profile.fromJson(p.toJson());
        assertEquals("OBFS4", copy.ovpnObfsMode);
        assertEquals("pw", copy.ovpnObfsPassword);
        assertEquals("xorptrpos", copy.ovpnScrambleMethod);
        assertEquals("203.0.113.5", copy.ovpnObfsRemote);
        assertEquals("8443", copy.ovpnObfsPort);
        assertEquals("CERT/STRING==", copy.ovpnObfsCert);
        assertEquals("2", copy.ovpnObfsIatMode);
    }

    @Test
    public void modeAndMethodNormalization() {
        assertEquals("NONE", OpenVpnObfs.normalizeMode(null));
        assertEquals("NONE", OpenVpnObfs.normalizeMode("none"));
        assertEquals("XOR", OpenVpnObfs.normalizeMode("XOR (scramble)"));
        assertEquals("XOR", OpenVpnObfs.normalizeMode("scramble"));
        assertEquals("OBFS3", OpenVpnObfs.normalizeMode("obfs3"));
        assertEquals("OBFS4", OpenVpnObfs.normalizeMode("OBFS4"));
        assertEquals("reverse", OpenVpnObfs.normalizeScrambleMethod("REVERSE"));
        assertEquals("xormask", OpenVpnObfs.normalizeScrambleMethod("xormask"));
        assertEquals("xorptrpos", OpenVpnObfs.normalizeScrambleMethod("xorptrpos"));
        assertEquals("obfuscate", OpenVpnObfs.normalizeScrambleMethod("obfuscate"));
        assertEquals("bogus", OpenVpnObfs.normalizeScrambleMethod("bogus")); // preserved so validation rejects it
    }

    @Test
    public void xorScrambleDirectivePreview() {
        Profile p = openVpnProfile();
        assertFalse(OpenVpnObfs.isEnabled(p));
        assertNull(OpenVpnObfs.scrambleDirective(p));

        p.ovpnObfsMode = "XOR";
        p.ovpnScrambleMethod = "xormask";
        p.ovpnObfsPassword = "secret";
        assertTrue(OpenVpnObfs.isEnabled(p));
        assertEquals("scramble xormask \"secret\"", OpenVpnObfs.scrambleDirective(p));
        List<String> lines = OpenVpnObfs.exportDirectives(p);
        assertEquals(1, lines.size());
        assertEquals("scramble xormask \"secret\"", lines.get(0));

        p.ovpnScrambleMethod = "reverse";
        p.ovpnObfsPassword = "";
        assertEquals("scramble reverse", OpenVpnObfs.scrambleDirective(p));
    }

    @Test
    public void obfs3AndObfs4ExportBlocks() {
        Profile p = openVpnProfile();
        p.ovpnObfsMode = "OBFS3";
        p.ovpnObfsRemote = "203.0.113.5";
        p.ovpnObfsPort = "443";
        assertEquals("# obfs3 203.0.113.5:443", OpenVpnObfs.exportDirectives(p).get(0));

        p.ovpnObfsMode = "OBFS4";
        p.ovpnObfsCert = "AAA/BBB";
        p.ovpnObfsIatMode = "1";
        assertEquals("# obfs4 203.0.113.5:443 cert=AAA/BBB iat-mode=1", OpenVpnObfs.exportDirectives(p).get(0));
        String block = OpenVpnObfs.exportBlock(p);
        assertTrue(block.contains("obfs4 203.0.113.5:443 cert=AAA/BBB iat-mode=1"));

        // Falls back to profile server:port when remote/port empty
        p.ovpnObfsRemote = "";
        p.ovpnObfsPort = "";
        assertTrue(OpenVpnObfs.exportDirectives(p).get(0).startsWith("# obfs4 vpn.example.com:1194"));
    }

    @Test
    public void parsesObfuscationDirectivesFromConfigText() {
        Profile p = openVpnProfile();
        OpenVpnObfs.applyFromConfigText(
                "client\ndev tun\nremote vpn.example.com 1194\nscramble xormask mypass\n",
                p);
        assertEquals("XOR", p.ovpnObfsMode);
        assertEquals("xormask", p.ovpnScrambleMethod);
        assertEquals("mypass", p.ovpnObfsPassword);

        Profile p2 = openVpnProfile();
        OpenVpnObfs.applyFromConfigText("client\nscramble legacyPass\n", p2);
        assertEquals("XOR", p2.ovpnObfsMode);
        assertEquals("obfuscate", p2.ovpnScrambleMethod);
        assertEquals("legacyPass", p2.ovpnObfsPassword);

        Profile p3 = openVpnProfile();
        OpenVpnObfs.applyFromConfigText("client\n# obfs3 198.51.100.7 8443\n", p3);
        assertEquals("OBFS3", p3.ovpnObfsMode);
        assertEquals("198.51.100.7", p3.ovpnObfsRemote);
        assertEquals("8443", p3.ovpnObfsPort);

        Profile p4 = openVpnProfile();
        OpenVpnObfs.applyFromConfigText("client\n# obfs4 198.51.100.7:9000 cert=CERT123 iat-mode=2\n", p4);
        assertEquals("OBFS4", p4.ovpnObfsMode);
        assertEquals("198.51.100.7", p4.ovpnObfsRemote);
        assertEquals("9000", p4.ovpnObfsPort);
        assertEquals("CERT123", p4.ovpnObfsCert);
        assertEquals("2", p4.ovpnObfsIatMode);
    }

    @Test
    public void exportConfigIncludesScrambleBlockButConnectConfigStaysStandard() {
        Profile p = openVpnProfile();
        p.ovpnObfsMode = "XOR";
        p.ovpnScrambleMethod = "xormask";
        p.ovpnObfsPassword = "secret";

        String export = OpenVpnConfigBuilder.buildExportText(p);
        assertTrue(export.contains("remote vpn.example.com 1194"));
        assertTrue(export.contains("scramble xormask \"secret\""));

        String connectCfg = OpenVpnConfigBuilder.buildConfigText(p);
        assertFalse(connectCfg.contains("scramble"));
    }

    @Test
    public void runtimeWarningIsHonest() {
        Profile p = openVpnProfile();
        p.ovpnObfsMode = "XOR";
        String xor = OpenVpnObfs.runtimeWarning(p);
        assertNotNull(xor);
        assertTrue(xor.contains("XOR"));
        assertTrue(xor.contains("NOT active"));

        p.ovpnObfsMode = "OBFS4";
        assertTrue(OpenVpnObfs.runtimeWarning(p).contains("NOT active"));
        p.ovpnObfsMode = "OBFS3";
        assertTrue(OpenVpnObfs.runtimeWarning(p).contains("NOT active"));
        p.ovpnObfsMode = "NONE";
        assertEquals("", OpenVpnObfs.runtimeWarning(p));
    }
}
