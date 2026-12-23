package com.opentunnel.app.parsing;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class ClipboardImporterTest {

    private static String vmessUri() {
        String json = "{\"v\":\"2\",\"ps\":\"Amsterdam VMess\",\"add\":\"vm.example.net\",\"port\":\"443\",\"id\":\"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\",\"aid\":\"0\",\"net\":\"ws\",\"path\":\"/v\",\"host\":\"h.example.net\",\"tls\":\"tls\"}";
        return "vmess://" + Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static String ssUri() {
        String user = Base64.getEncoder().encodeToString("aes-256-gcm:sspass".getBytes(StandardCharsets.UTF_8));
        return "ss://" + user + "@ss.example.com:8388#SS%20Node";
    }

    @Test
    public void mixedMultiLineBatchParsesEveryProtocol() {
        String clip = "\uFEFF"
                + "vless://11111111-2222-3333-4444-555555555555@vless.example.com:8443?type=ws&security=tls&sni=cdn.example.com#VLESS%20Node\r\n"
                + vmessUri() + "\r\n"
                + "trojan://tpass@trojan.example.com:443?sni=t.example.com#Trojan%20Node\r\n"
                + ssUri() + "\r\n"
                + "ssh://alice:p%40ss@ssh.example.com:2222#SSH%20Box\r\n";
        ClipboardImporter.Result res = ClipboardImporter.importText(clip);
        assertEquals(0, res.skipped);
        assertEquals(5, res.profiles.size());
        assertEquals(Profile.Protocol.XRAY, res.profiles.get(0).protocol);
        assertEquals("VLESS Node", res.profiles.get(0).name);
        assertEquals(Profile.Protocol.XRAY, res.profiles.get(1).protocol);
        assertEquals("vmess", res.profiles.get(1).xrayType);
        assertEquals(Profile.Protocol.XRAY, res.profiles.get(2).protocol);
        assertEquals("trojan", res.profiles.get(2).xrayType);
        assertEquals(Profile.Protocol.SHADOWSOCKS, res.profiles.get(3).protocol);
        assertEquals("aes-256-gcm", res.profiles.get(3).method);
        assertEquals("sspass", res.profiles.get(3).password);
        assertEquals("ss.example.com", res.profiles.get(3).server);
        assertEquals(8388, res.profiles.get(3).port);
        Profile ssh = res.profiles.get(4);
        assertEquals(Profile.Protocol.SSH, ssh.protocol);
        assertEquals("alice", ssh.username);
        assertEquals("p@ss", ssh.password); // percent-decoded
        assertEquals("ssh.example.com", ssh.server);
        assertEquals(2222, ssh.port);
        assertEquals("SSH Box", ssh.name);
    }

    @Test
    public void detectsAmneziaWgVsStandardWireGuard() {
        String wg = "[Interface]\nPrivateKey = cHJpdmF0ZQ==\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = cHVibGlj\nEndpoint = wg.example.com:51820\nAllowedIPs = 0.0.0.0/0\n";
        ClipboardImporter.Result r1 = ClipboardImporter.importText(wg);
        assertEquals(1, r1.profiles.size());
        assertEquals(Profile.Protocol.WIREGUARD, r1.profiles.get(0).protocol);
        assertEquals("wg.example.com", r1.profiles.get(0).server);
        assertEquals(51820, r1.profiles.get(0).port);

        String awg = "[Interface]\nPrivateKey = cHJpdmF0ZQ==\nAddress = 10.0.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 10\nS2 = 20\nH1 = 12345\nH2 = 23456\nH3 = 34567\nH4 = 45678\n\n[Peer]\nPublicKey = cHVibGlj\nEndpoint = awg.example.com:443\nAllowedIPs = 0.0.0.0/0\n";
        ClipboardImporter.Result r2 = ClipboardImporter.importText(awg);
        assertEquals(1, r2.profiles.size());
        assertEquals(Profile.Protocol.AMNEZIAWG, r2.profiles.get(0).protocol);
        assertEquals("4", r2.profiles.get(0).jc);
        assertEquals(443, r2.profiles.get(0).port);
    }

    @Test
    public void detectsOpenVpnConfig() {
        String ovpn = "\uFEFFclient\r\ndev tun\r\nproto udp\r\nremote vpn.example.com 1194\r\ncipher AES-256-GCM\r\nauth-user-pass\r\n<ca>\r\n-----BEGIN CERTIFICATE-----\r\nMIIB\r\n-----END CERTIFICATE-----\r\n</ca>\r\n";
        assertTrue(ClipboardImporter.looksLikeOpenVpn(ovpn));
        ClipboardImporter.Result res = ClipboardImporter.importText(ovpn);
        assertEquals(1, res.profiles.size());
        Profile p = res.profiles.get(0);
        assertEquals(Profile.Protocol.OPENVPN, p.protocol);
        assertEquals("vpn.example.com", p.server);
        assertEquals(1194, p.port);
        assertFalse(p.rawConfig.isEmpty());
    }

    @Test
    public void parsesOpenConnectSstpAndIkev2Uris() {
        Profile oc = ClipboardImporter.parseUriLine("openconnect://bob:secret@oc.example.com#Office");
        assertEquals(Profile.Protocol.OPENCONNECT, oc.protocol);
        assertEquals("bob", oc.username);
        assertEquals("secret", oc.password);
        assertEquals("oc.example.com", oc.server);
        assertEquals(443, oc.port);
        assertEquals("Office", oc.name);

        Profile sstp = ClipboardImporter.parseUriLine("sstp://carol:pw@ss.example.net:4443#SSTP%20GW");
        assertEquals(Profile.Protocol.SSTP, sstp.protocol);
        assertEquals("carol", sstp.username);
        assertEquals("pw", sstp.password);
        assertEquals("ss.example.net", sstp.server);
        assertEquals(4443, sstp.port);
        assertEquals("SSTP GW", sstp.name);

        Profile ike = ClipboardImporter.parseUriLine("ikev2://ike.example.org:500#IKEv2%20Home");
        assertEquals(Profile.Protocol.IKEV2, ike.protocol);
        assertEquals("ike.example.org", ike.server);
        assertEquals(500, ike.port);
        assertEquals("IKEv2 Home", ike.name);
    }

    @Test
    public void parsesWireguardUriBestEffort() {
        Profile wg = ClipboardImporter.parseUriLine("wg://cHJpdg==@wg.example.com:51820?address=10.0.0.2/32&publickey=cHVi&keepalive=25#WG%20URI");
        assertEquals(Profile.Protocol.WIREGUARD, wg.protocol);
        assertEquals("wg.example.com", wg.server);
        assertEquals(51820, wg.port);
        assertEquals("cHJpdg==", wg.privateKey);
        assertEquals("cHVi", wg.publicKey);
        assertEquals("10.0.0.2/32", wg.address);
        assertEquals("WG URI", wg.name);
    }

    @Test
    public void emptyOrGarbageClipboardReturnsZeroProfilesCleanly() {
        ClipboardImporter.Result empty = ClipboardImporter.importText("   \n\t ");
        assertTrue(empty.profiles.isEmpty());
        assertEquals(0, empty.skipped);

        ClipboardImporter.Result garbage = ClipboardImporter.importText("hello world\nthis is not a vpn config\nhttp://example.com");
        assertTrue(garbage.profiles.isEmpty());
        assertEquals(3, garbage.skipped);
    }

    @Test
    public void mixedBatchSkipsBadLinesButKeepsValidOnes() {
        String clip = "hello not a config\n" + ssUri() + "\nssh://:2222";
        ClipboardImporter.Result res = ClipboardImporter.importText(clip);
        assertEquals(1, res.profiles.size());
        assertEquals(Profile.Protocol.SHADOWSOCKS, res.profiles.get(0).protocol);
        assertEquals(2, res.skipped);
        assertNotNull(res.profiles.get(0).name);
    }
}
