package com.opentunnel.app.parsing;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

public class XrayUriParserTest {

    @Test
    public void parsesVlessRealityXhttp() {
        String uri = "vless://11111111-2222-3333-4444-555555555555@example.com:8443?type=xhttp&security=reality&sni=cdn.example.com&pbk=PUBKEY&sid=abcd&fp=chrome&spx=%2F&mode=auto&flow=#Frankfurt%20VLESS";
        Profile p = XrayUriParser.parse(uri);
        assertEquals(Profile.Protocol.XRAY, p.protocol);
        assertEquals("vless", p.xrayType);
        assertEquals("11111111-2222-3333-4444-555555555555", p.uuid);
        assertEquals("example.com", p.server);
        assertEquals(8443, p.port);
        assertEquals("xhttp", p.network);
        assertEquals("reality", p.security);
        assertEquals("cdn.example.com", p.sni);
        assertEquals("PUBKEY", p.realityPublicKey);
        assertEquals("abcd", p.realityShortId);
        assertEquals("chrome", p.fingerprint);
        assertEquals("/", p.spiderX);
        assertEquals("Frankfurt VLESS", p.name);
        assertTrue(p.subtitle().startsWith("VLESS XHTTP · example.com:8443"));
    }

    @Test
    public void parsesVlessWsTls() {
        String uri = "vless://uuid-1@1.2.3.4:443?type=ws&security=tls&sni=a.example.com&host=a.example.com&path=%2Fws%3Fed%3D2048#Node";
        Profile p = XrayUriParser.parse(uri);
        assertEquals("ws", p.network);
        assertEquals("tls", p.security);
        assertEquals("a.example.com", p.sni);
        assertEquals("a.example.com", p.wsHost);
        assertEquals("/ws?ed=2048", p.wsPath);
    }

    @Test
    public void parsesVmessBase64Json() {
        String json = "{\"v\":\"2\",\"ps\":\"Amsterdam VMess\",\"add\":\"vm.example.net\",\"port\":\"443\",\"id\":\"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\",\"aid\":\"0\",\"net\":\"ws\",\"path\":\"/v\",\"host\":\"h.example.net\",\"tls\":\"tls\",\"sni\":\"s.example.net\"}";
        String uri = "vmess://" + base64(json);
        Profile p = XrayUriParser.parse(uri);
        assertEquals("vmess", p.xrayType);
        assertEquals("Amsterdam VMess", p.name);
        assertEquals("vm.example.net", p.server);
        assertEquals(443, p.port);
        assertEquals("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", p.uuid);
        assertEquals("ws", p.network);
        assertEquals("tls", p.security);
        assertEquals("s.example.net", p.sni);
        assertEquals("/v", p.wsPath);
    }

    @Test
    public void parsesTrojan() {
        String uri = "trojan://p%40ss@t.example.com:8443?sni=t.example.com&type=grpc&serviceName=svc#Trojan%20Node";
        Profile p = XrayUriParser.parse(uri);
        assertEquals("trojan", p.xrayType);
        assertEquals("p@ss", p.password);
        assertEquals("t.example.com", p.server);
        assertEquals(8443, p.port);
        assertEquals("grpc", p.network);
        assertEquals("svc", p.grpcServiceName);
        assertEquals("tls", p.security); // trojan default
        assertEquals("Trojan Node", p.name);
    }

    @Test
    public void parsesShadowsocksSip002() {
        String userInfo = base64("aes-256-gcm:secret123");
        String uri = "ss://" + userInfo + "@ss.example.com:8388#SS%20Node";
        Profile p = XrayUriParser.parse(uri);
        assertEquals("ss", p.xrayType);
        assertEquals("aes-256-gcm", p.method);
        assertEquals("secret123", p.password);
        assertEquals("ss.example.com", p.server);
        assertEquals(8388, p.port);
        assertEquals("SS Node", p.name);
    }

    @Test
    public void parsesShadowsocksLegacy() {
        String uri = "ss://" + base64("chacha20-ietf-poly1305:pw@host.example.com:443") + "#Legacy";
        Profile p = XrayUriParser.parse(uri);
        assertEquals("chacha20-ietf-poly1305", p.method);
        assertEquals("pw", p.password);
        assertEquals("host.example.com", p.server);
        assertEquals(443, p.port);
    }

    @Test
    public void rejectsUnknownScheme() {
        try {
            XrayUriParser.parse("http://example.com");
            fail("expected IllegalArgumentException");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("Unsupported URI scheme"));
        }
    }

    private static String base64(String s) {
        byte[] data = s.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        return java.util.Base64.getEncoder().encodeToString(data);
    }
}
