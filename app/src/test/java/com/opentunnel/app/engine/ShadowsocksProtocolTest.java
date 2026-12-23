package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;
import com.opentunnel.app.parsing.XrayUriParser;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

public class ShadowsocksProtocolTest {

    private static Profile ssProfile() {
        Profile p = XrayUriParser.parseShadowsocksProfile(
                "ss://YWVzLTI1Ni1nY206c3NwYXNz@ss.example.com:8388#SS%20Node");
        return p;
    }

    @Test
    public void ssUriParsesAsDedicatedShadowsocksProtocol() {
        Profile p = ssProfile();
        assertEquals(Profile.Protocol.SHADOWSOCKS, p.protocol);
        assertEquals("ss", p.xrayType);
        assertEquals("ss.example.com", p.server);
        assertEquals(8388, p.port);
        assertEquals("aes-256-gcm", p.method);
        assertEquals("sspass", p.password);
        assertEquals("SS Node", p.name);
        assertEquals("Shadowsocks", p.protocol.title);
        assertEquals("Shadowsocks · aes-256-gcm", p.protocolLine());
        assertEquals(null, p.validate());
    }

    @Test
    public void ssUriWithPluginStoresPluginForReference() {
        Profile p = XrayUriParser.parseShadowsocksProfile(
                "ss://MjAyMi1ibGFrZTMtYWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:443?plugin=v2ray-plugin%3Btls%3Bhost%3Dexample.com#BL%20SS");
        assertEquals(Profile.Protocol.SHADOWSOCKS, p.protocol);
        assertEquals("2022-blake3-aes-256-gcm", p.method);
        assertEquals("v2ray-plugin", p.ssPlugin);
        assertEquals("tls;host=example.com", p.ssPluginOpts);
    }

    @Test
    public void shadowsocksJsonRoundTripPreservesFields() throws Exception {
        Profile p = ssProfile();
        p.group = "Work";
        p.ssPlugin = "obfs-local";
        p.ssPluginOpts = "obfs=http";
        JSONObject json = p.toJson();
        assertEquals("SHADOWSOCKS", json.getString("protocol"));
        Profile back = Profile.fromJson(json);
        assertEquals(Profile.Protocol.SHADOWSOCKS, back.protocol);
        assertEquals("aes-256-gcm", back.method);
        assertEquals("sspass", back.password);
        assertEquals("ss.example.com", back.server);
        assertEquals(8388, back.port);
        assertEquals("Work", back.group);
        assertEquals("obfs-local", back.ssPlugin);
        assertEquals("obfs=http", back.ssPluginOpts);
        assertEquals(Profile.Protocol.SHADOWSOCKS, Profile.Protocol.fromKey("shadowsocks"));
    }

    @Test
    public void validationRejectsMissingPasswordAndMethod() {
        Profile p = ssProfile();
        p.password = "";
        assertNotNull(p.validate());
        p = ssProfile();
        p.method = " ";
        assertNotNull(p.validate());
        p = ssProfile();
        p.port = 0;
        assertNotNull(p.validate());
    }

    @Test
    public void xrayVpnModeBuildsShadowsocksOutbound() throws Exception {
        Profile p = ssProfile();
        JSONObject root = new JSONObject(XrayConfigBuilder.build(p, "9.9.9.9"));
        JSONArray outbounds = root.getJSONArray("outbounds");
        JSONObject proxy = outbounds.getJSONObject(0);
        assertEquals("proxy", proxy.getString("tag"));
        assertEquals("shadowsocks", proxy.getString("protocol"));
        // Flat settings (Xray-core v26.12.22 refuses settings.servers[])
        JSONObject server = proxy.getJSONObject("settings");
        assertFalse(server.has("servers"));
        assertEquals("ss.example.com", server.getString("address"));
        assertEquals(8388, server.getInt("port"));
        assertEquals("aes-256-gcm", server.getString("method"));
        assertEquals("sspass", server.getString("password"));
        // Global DNS override is respected
        String dnsText = root.getJSONObject("dns").toString();
        assertTrue(dnsText.contains("9.9.9.9"));
        // TUN inbound present in VPN mode
        assertEquals("tun", root.getJSONArray("inbounds").getJSONObject(0).getString("protocol"));
    }

    @Test
    public void xrayProxyModeBuildsShadowsocksOutboundAndLocalInbounds() throws Exception {
        Profile p = ssProfile();
        JSONObject root = new JSONObject(XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true));
        JSONObject proxy = root.getJSONArray("outbounds").getJSONObject(0);
        assertEquals("shadowsocks", proxy.getString("protocol"));
        JSONObject server = proxy.getJSONObject("settings");
        assertFalse(server.has("servers"));
        assertEquals("ss.example.com", server.getString("address"));
        assertEquals(8388, server.getInt("port"));
        assertEquals("aes-256-gcm", server.getString("method"));
        assertEquals("sspass", server.getString("password"));
        JSONArray inbounds = root.getJSONArray("inbounds");
        assertEquals(2, inbounds.length());
        assertEquals("socks", inbounds.getJSONObject(0).getString("protocol"));
        assertEquals("http", inbounds.getJSONObject(1).getString("protocol"));
    }

    @Test
    public void shadowsocksOutboundUsesXrayTypeSsEvenIfLegacyXrayTypeIsWrong() throws Exception {
        Profile p = ssProfile();
        p.xrayType = "vless";
        JSONObject root = new JSONObject(XrayConfigBuilder.build(p));
        assertEquals("shadowsocks", root.getJSONArray("outbounds").getJSONObject(0).getString("protocol"));
    }

    @Test
    public void ss2022Blake3ChachaBase64UserinfoParsesAndBuildsFlat() throws Exception {
        // Dummy password only (never a real link): base64("2022-blake3-chacha20-poly1305:dummykey")
        String userinfo = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                "2022-blake3-chacha20-poly1305:dummykey".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Profile p = XrayUriParser.parseShadowsocksProfile(
                "ss://" + userinfo + "@ss2022.example.com:443#SS2022");
        assertEquals(Profile.Protocol.SHADOWSOCKS, p.protocol);
        assertEquals("2022-blake3-chacha20-poly1305", p.method);
        assertEquals("dummykey", p.password);
        assertEquals("ss2022.example.com", p.server);
        assertEquals(443, p.port);

        JSONObject root = new JSONObject(XrayConfigBuilder.build(p));
        JSONObject proxy = root.getJSONArray("outbounds").getJSONObject(0);
        assertEquals("shadowsocks", proxy.getString("protocol"));
        JSONObject settings = proxy.getJSONObject("settings");
        assertFalse(settings.has("servers"));
        assertEquals("2022-blake3-chacha20-poly1305", settings.getString("method"));
        assertEquals("dummykey", settings.getString("password"));
        assertEquals("ss2022.example.com", settings.getString("address"));
        assertEquals(443, settings.getInt("port"));
    }

    @Test
    public void ss2022PlainSip022UserinfoParses() {
        // SIP022 plain form: method:base64key (dummy key) without whole-userinfo base64.
        Profile p = XrayUriParser.parseShadowsocksProfile(
                "ss://2022-blake3-chacha20-poly1305:ZHVtbXlrZXk%3D@ss2022.example.com:8443#SS2022");
        assertEquals("2022-blake3-chacha20-poly1305", p.method);
        assertEquals("ZHVtbXlrZXk=", p.password);
        assertEquals(8443, p.port);
    }
}
