package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

import java.util.Arrays;

public class OpenVpnXorEngineTest {

    private static Profile ovpn() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.name = "Office";
        p.server = "vpn.example.com";
        p.port = 1194;
        p.rawConfig = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nremote-cert-tls server\n";
        return p;
    }

    @Test
    public void addsManagementHoldAndQueryPasswords() {
        Profile p = ovpn();
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/data/cache/mgmt.sock", 0);
        assertTrue(cfg.contains("management /data/cache/mgmt.sock unix\n"));
        assertTrue(cfg.contains("management-client\n"));
        assertTrue(cfg.contains("management-query-passwords\n"));
        assertTrue(cfg.contains("management-hold\n"));
        assertTrue(cfg.contains("remote vpn.example.com 1194\n"));
        assertFalse(cfg.contains("auth-user-pass"));
    }

    @Test
    public void xorScrambleReplacesRawScrambleDirective() {
        Profile p = ovpn();
        p.rawConfig = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nscramble reverse oldpass\n";
        p.ovpnObfsMode = "XOR";
        p.ovpnScrambleMethod = "xormask";
        p.ovpnObfsPassword = "secret";
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 0);
        assertTrue(cfg.contains("scramble xormask \"secret\"\n"));
        assertFalse(cfg.contains("scramble reverse oldpass"));
        assertEquals(1, countOccurrences(cfg, "scramble "));
    }

    @Test
    public void xorScrambleInjectedWhenProfileUsesXor() {
        Profile p = ovpn();
        p.ovpnObfsMode = "XOR";
        p.ovpnScrambleMethod = "obfuscate";
        p.ovpnObfsPassword = "hunter2";
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 0);
        assertTrue(cfg.contains("scramble obfuscate \"hunter2\"\n"));
        assertTrue(OpenVpnXorEngine.usesObfs(p) == false);
    }

    @Test
    public void authUserPassRewritesFileArgumentAndAddsWhenUsernameStored() {
        Profile p = ovpn();
        p.rawConfig = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nauth-user-pass /sdcard/creds.txt\n";
        p.username = "alice";
        p.password = "s3cret";
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 0);
        assertTrue(cfg.contains("\nauth-user-pass\n"));
        assertFalse(cfg.contains("/sdcard/creds.txt"));
        assertEquals(1, countOccurrences(cfg, "auth-user-pass"));

        // username stored but raw config has no auth-user-pass line -> directive added
        Profile p2 = ovpn();
        p2.username = "bob";
        String cfg2 = OpenVpnXorEngine.buildConfigText(p2, "com.opentunnel.app", null, "/tmp/m.sock", 0);
        assertTrue(cfg2.contains("auth-user-pass\n"));
    }

    @Test
    public void obfs4RewritesRemoteToLocalRelayWithTcpClient() {
        Profile p = ovpn();
        p.ovpnObfsMode = "OBFS4";
        p.ovpnObfsRemote = "203.0.113.5";
        p.ovpnObfsPort = "443";
        p.ovpnObfsCert = "AAA/BBB+CCC=";
        p.ovpnObfsIatMode = "1";
        assertTrue(OpenVpnXorEngine.usesObfs(p));
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 45678);
        assertTrue(cfg.contains("proto tcp-client\n"));
        assertTrue(cfg.contains("remote 127.0.0.1 45678\n"));
        assertFalse(cfg.contains("remote vpn.example.com"));
        assertFalse(cfg.contains("proto udp"));
        assertFalse(cfg.contains("203.0.113.5"));
    }

    @Test
    public void obfs3AlsoUsesRelay() {
        Profile p = ovpn();
        p.ovpnObfsMode = "OBFS3";
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 1234);
        assertTrue(cfg.contains("remote 127.0.0.1 1234\n"));
        assertTrue(cfg.contains("proto tcp-client\n"));
    }

    @Test
    public void globalDnsOverrideIsAppended() {
        Profile p = ovpn();
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", "9.9.9.9, 8.8.8.8", "/tmp/m.sock", 0);
        assertTrue(cfg.contains("dhcp-option DNS 9.9.9.9"));
        assertTrue(cfg.contains("dhcp-option DNS 8.8.8.8"));
    }

    @Test
    public void generatedConfigWhenNoRawConfig() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.server = "gw.example.net";
        p.port = 443;
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 0);
        assertTrue(cfg.contains("client\n"));
        assertTrue(cfg.contains("dev tun\n"));
        assertTrue(cfg.contains("remote gw.example.net 443\n"));
        assertTrue(cfg.contains("management /tmp/m.sock unix\n"));
    }

    @Test
    public void openVpnEscapeMatchesIcsOpenVpn() {
        assertEquals("plain", OpenVpnXorEngine.openVpnEscape("plain"));
        assertEquals("\"has space\"", OpenVpnXorEngine.openVpnEscape("has space"));
        assertEquals("\"a\\\"b\"", OpenVpnXorEngine.openVpnEscape("a\"b"));
        assertEquals("\"\"", OpenVpnXorEngine.openVpnEscape(""));
        assertEquals("\"a#b\"", OpenVpnXorEngine.openVpnEscape("a#b"));
        assertEquals("\"semi;colon\"", OpenVpnXorEngine.openVpnEscape("semi;colon"));
        assertEquals("\"quote'inside\"", OpenVpnXorEngine.openVpnEscape("quote'inside"));
    }

    @Test
    public void managementLineParsers() {
        String needOk = "Need 'OPENTUN' confirmation MSG:tun";
        assertEquals("OPENTUN", OpenVpnXorEngine.parseNeededQuote(needOk));
        assertEquals("tun", OpenVpnXorEngine.parseNeedOkPayload(needOk));

        String ifconfig = "Need 'IFCONFIG' confirmation MSG:10.8.0.2 255.255.255.0 1500 subnet";
        assertEquals("IFCONFIG", OpenVpnXorEngine.parseNeededQuote(ifconfig));
        assertEquals("10.8.0.2 255.255.255.0 1500 subnet", OpenVpnXorEngine.parseNeedOkPayload(ifconfig));

        String route = "Need 'ROUTE' confirmation MSG:0.0.0.0 0.0.0.0 10.8.0.1 dev tun";
        String[] r = OpenVpnXorEngine.parseRoute(OpenVpnXorEngine.parseNeedOkPayload(route));
        assertNotNull(r);
        assertEquals("0.0.0.0", r[0]);
        assertEquals("0.0.0.0", r[1]);
        assertEquals("10.8.0.1", r[2]);
        assertEquals("tun", r[3]);
        assertTrue(OpenVpnXorEngine.isTunDevice("tun"));
        assertTrue(OpenVpnXorEngine.isTunDevice("(null)"));
        assertFalse(OpenVpnXorEngine.isTunDevice("wlan0"));

        assertEquals("CONNECTED", OpenVpnXorEngine.parseStateName("1699999.0,CONNECTED,SUCCESS,10.8.0.2"));
        long[] bc = OpenVpnXorEngine.parseByteCount("1234,5678");
        assertNotNull(bc);
        assertEquals(1234L, bc[0]);
        assertEquals(5678L, bc[1]);
        assertNull(OpenVpnXorEngine.parseByteCount("garbage"));
    }

    @Test
    public void summarizeDoesNotLeakSecrets() {
        Profile p = ovpn();
        p.ovpnObfsMode = "XOR";
        p.ovpnScrambleMethod = "xormask";
        p.ovpnObfsPassword = "topsecretpw";
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 0);
        String sum = OpenVpnXorEngine.summarize(cfg);
        assertTrue(sum.contains("scramble=on"));
        assertTrue(sum.contains("remote=vpn.example.com:1194"));
        assertFalse(sum.contains("topsecretpw"));
    }

    @Test
    public void routeCidrsFiltersEmpty() {
        assertEquals(Arrays.asList("10.0.0.0/8", "0.0.0.0/0"),
                OpenVpnXorEngine.routeCidrs(Arrays.asList("10.0.0.0/8", "", null, " 0.0.0.0/0 ")));
    }

    @Test
    public void configuredVerbReadsVerbLine() {
        assertEquals(4, OpenVpnXorEngine.configuredVerb("client\nverb 4\ndev tun\n"));
        assertEquals(1, OpenVpnXorEngine.configuredVerb("client\ndev tun\n"));
        assertEquals(5, OpenVpnXorEngine.configuredVerb("verb 3\nverb  5\n"));
    }

    @Test
    public void describeCryptoMaterialsReportsKeySizesWithoutLeakingKey() {
        StringBuilder hexLines = new StringBuilder();
        String keyPart1 = "2a081d1a94f133e0c3e1b36ff414f609";
        for (int i = 0; i < 16; i++) hexLines.append(keyPart1).append('\n');
        // 16 * 32 hex = 512 hex chars = 256 bytes (2048-bit static key)
        String cfg = "dev tun\nkey-direction 1\n<tls-auth>\n#\n-----BEGIN OpenVPN Static key V1-----\n"
                + hexLines + "-----END OpenVPN Static key V1-----\n\n</tls-auth>\n"
                + "<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
                + "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n</ca>\n"
                + "<cert>\n-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----\n</cert>\n"
                + "<key>\n-----BEGIN RSA PRIVATE KEY-----\nDDDD\n-----END RSA PRIVATE KEY-----\n</key>\n";
        String desc = OpenVpnXorEngine.describeCryptoMaterials(cfg);
        assertTrue(desc.contains("key-direction=1"));
        assertTrue(desc.contains("tls-auth=inline 16 line(s), 512 hex chars = 256 bytes (standard)"));
        assertTrue(desc.contains("ca=2 cert(s)"));
        assertTrue(desc.contains("client-cert=yes"));
        assertTrue(desc.contains("private-key=yes"));
        assertFalse(desc.contains(keyPart1));
        assertFalse(desc.contains("BEGIN RSA PRIVATE KEY"));
    }

    @Test
    public void describeCryptoMaterialsFlagsBadTlsAuthSize() {
        String cfg = "<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\n"
                + "0011223344556677\n-----END OpenVPN Static key V1-----\n</tls-auth>\n";
        String desc = OpenVpnXorEngine.describeCryptoMaterials(cfg);
        assertTrue(desc.contains("8 bytes (non-standard!)"));
        assertTrue(desc.contains("ca=0 cert(s)"));
        assertTrue(desc.contains("client-cert=no"));
        assertTrue(desc.contains("private-key=no"));
    }

    @Test
    public void describeScrambleCountsDirectivesWithoutLeakingMask() {
        Profile p = ovpn();
        p.rawConfig = "client\ndev tun\n<connection>\nremote vpn.example.com 1194 udp\nscramble obfuscate \"z7+B4h{&\"\n</connection>\n";
        p.ovpnObfsMode = "XOR";
        p.ovpnScrambleMethod = "obfuscate";
        p.ovpnObfsPassword = "\"z7+B4h{&\"";
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 0);
        String desc = OpenVpnXorEngine.describeScramble(cfg);
        assertTrue(desc, desc.startsWith("2 directive(s)"));
        assertTrue(desc, desc.contains("obfuscate maskLen=8 (quoted)"));
        assertTrue(desc, desc.contains("global=1, inBlocks=1"));
        assertFalse(desc, desc.contains("z7+B4h"));
    }

    @Test
    public void describeScrambleUnquotedAndEmpty() {
        assertEquals("0 directive(s)", OpenVpnXorEngine.describeScramble("client\ndev tun\n"));
        String d = OpenVpnXorEngine.describeScramble("client\nscramble xormask secret123\n");
        assertTrue(d, d.contains("xormask maskLen=9"));
        assertFalse(d, d.contains("secret123"));
        assertTrue(d, d.contains("global=1, inBlocks=0"));
    }

    private static int countOccurrences(String s, String needle) {
        int n = 0, i = 0;
        while ((i = s.indexOf(needle, i)) >= 0) {
            n++;
            i += needle.length();
        }
        return n;
    }
}
