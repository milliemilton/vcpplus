package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.opentunnel.app.model.Profile;
import com.opentunnel.app.parsing.XrayUriParser;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

public class XrayConfigBuilderTest {

    private static Profile vlessProfile() {
        Profile p = XrayUriParser.parse("vless://11111111-2222-3333-4444-555555555555@example.com:8443?type=ws&security=tls&sni=cdn.example.com&host=cdn.example.com&path=%2Fws#Node");
        p.name = "Node";
        return p;
    }

    @Test
    public void buildsVlessWsTlsConfig() throws Exception {
        Profile p = vlessProfile();
        JSONObject root = new JSONObject(XrayConfigBuilder.build(p));

        assertTrue(root.has("stats"));
        assertEquals(true, root.getJSONObject("policy").getJSONObject("system").getBoolean("statsOutboundUplink"));

        JSONArray inbounds = root.getJSONArray("inbounds");
        assertEquals(1, inbounds.length());
        JSONObject tun = inbounds.getJSONObject(0);
        assertEquals("tun", tun.getString("protocol"));
        assertEquals(XrayConfigBuilder.TUN_TAG, tun.getString("tag"));
        assertEquals(1500, tun.getJSONObject("settings").getInt("mtu"));

        JSONArray outbounds = root.getJSONArray("outbounds");
        JSONObject proxy = outbounds.getJSONObject(0);
        assertEquals("proxy", proxy.getString("tag"));
        assertEquals("vless", proxy.getString("protocol"));
        JSONObject settings = proxy.getJSONObject("settings");
        assertFalse(settings.has("vnext"));
        assertEquals("example.com", settings.getString("address"));
        assertEquals(8443, settings.getInt("port"));
        assertEquals("11111111-2222-3333-4444-555555555555", settings.getString("id"));
        assertEquals("none", settings.getString("encryption"));
        JSONObject stream = proxy.getJSONObject("streamSettings");
        assertEquals("ws", stream.getString("network"));
        assertEquals("tls", stream.getString("security"));
        assertEquals("cdn.example.com", stream.getJSONObject("tlsSettings").getString("serverName"));
        assertEquals("/ws", stream.getJSONObject("wsSettings").getString("path"));
        assertEquals("cdn.example.com", stream.getJSONObject("wsSettings").getJSONObject("headers").getString("Host"));

        // dns-out outbound + port 53 rule
        boolean hasDnsOut = false;
        for (int i = 0; i < outbounds.length(); i++) {
            if ("dns-out".equals(outbounds.getJSONObject(i).optString("tag"))) {
                hasDnsOut = true;
                assertEquals("dns", outbounds.getJSONObject(i).getString("protocol"));
            }
        }
        assertTrue(hasDnsOut);
        JSONArray rules = root.getJSONObject("routing").getJSONArray("rules");
        assertEquals("dns-out", rules.getJSONObject(0).getString("outboundTag"));
        assertEquals("53", rules.getJSONObject(0).getString("port"));
    }

    @Test
    public void appliesRoutingOptions() throws Exception {
        Profile p = vlessProfile();
        p.excludeRoutes.add("192.168.50.0/24");
        p.includeRoutes.add("10.0.0.0/8"); // handled by VpnService, must not break config
        p.bypassLan = true;
        p.dnsOverride = "9.9.9.9, https://dns.google/dns-query";
        p.setMtu = true;
        p.tunnelMtu = "1400";

        JSONObject root = new JSONObject(XrayConfigBuilder.build(p));
        JSONArray rules = root.getJSONObject("routing").getJSONArray("rules");
        JSONObject directRule = rules.getJSONObject(1);
        assertEquals("direct", directRule.getString("outboundTag"));
        JSONArray ips = directRule.getJSONArray("ip");
        assertEquals("192.168.50.0/24", ips.getString(0));
        assertEquals("geoip:private", ips.getString(1));

        JSONArray servers = root.getJSONObject("dns").getJSONArray("servers");
        assertEquals("9.9.9.9", servers.getString(0));
        assertEquals("https://dns.google/dns-query", servers.getString(1));
        assertEquals(1400, root.getJSONArray("inbounds").getJSONObject(0).getJSONObject("settings").getInt("mtu"));
    }

    @Test
    public void buildsRealityAndProxyChain() throws Exception {
        Profile p = XrayUriParser.parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=reality&sni=cdn.example.com&pbk=PUB&sid=ab&fp=chrome&mode=auto#R");
        p.proxyMode = "SOCKS";
        p.proxyAddress = "127.0.0.1";
        p.proxyPort = "1080";
        p.excludeRoutes.clear();
        p.bypassLan = false;

        JSONObject root = new JSONObject(XrayConfigBuilder.build(p));
        JSONObject proxy = root.getJSONArray("outbounds").getJSONObject(0);
        JSONObject stream = proxy.getJSONObject("streamSettings");
        assertEquals("xhttp", stream.getString("network"));
        assertEquals("reality", stream.getString("security"));
        assertEquals("PUB", stream.getJSONObject("realitySettings").getString("publicKey"));
        assertEquals("ab", stream.getJSONObject("realitySettings").getString("shortId"));
        assertEquals("auto", stream.getJSONObject("xhttpSettings").getString("mode"));
        assertEquals("dialer-proxy", stream.getJSONObject("sockopt").getString("dialerProxy"));

        // dialer outbound present with socks protocol
        boolean hasDialer = false;
        JSONArray outbounds = root.getJSONArray("outbounds");
        for (int i = 0; i < outbounds.length(); i++) {
            JSONObject o = outbounds.getJSONObject(i);
            if ("dialer-proxy".equals(o.optString("tag"))) {
                hasDialer = true;
                assertEquals("socks", o.getString("protocol"));
                assertFalse(o.getJSONObject("settings").has("servers"));
                assertEquals("127.0.0.1", o.getJSONObject("settings").getString("address"));
                assertEquals(1080, o.getJSONObject("settings").getInt("port"));
            }
        }
        assertTrue(hasDialer);
        // no direct rule when bypassLan is off and no excludes
        assertEquals(1, root.getJSONObject("routing").getJSONArray("rules").length());
    }

    @Test
    public void buildsTrojanAndShadowsocks() throws Exception {
        Profile t = XrayUriParser.parse("trojan://pw@t.example.com:8443?sni=t.example.com#T");
        JSONObject troot = new JSONObject(XrayConfigBuilder.build(t));
        JSONObject tp = troot.getJSONArray("outbounds").getJSONObject(0);
        assertEquals("trojan", tp.getString("protocol"));
        JSONObject tserver = tp.getJSONObject("settings");
        assertFalse(tserver.has("servers"));
        assertEquals("t.example.com", tserver.getString("address"));
        assertEquals("pw", tserver.getString("password"));
        assertEquals("tls", tp.getJSONObject("streamSettings").getString("security"));

        Profile s = XrayUriParser.parse("ss://" + java.util.Base64.getEncoder().encodeToString("aes-256-gcm:secret".getBytes()) + "@ss.example.com:8388#S");
        JSONObject sroot = new JSONObject(XrayConfigBuilder.build(s));
        JSONObject sp = sroot.getJSONArray("outbounds").getJSONObject(0);
        assertEquals("shadowsocks", sp.getString("protocol"));
        JSONObject sserver = sp.getJSONObject("settings");
        assertFalse(sserver.has("servers"));
        assertEquals("aes-256-gcm", sserver.getString("method"));
        assertEquals("secret", sserver.getString("password"));
    }

    @Test
    public void adaptsRawJsonConfig() throws Exception {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.XRAY;
        p.xrayJson = "{\"outbounds\":[{\"tag\":\"my-out\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"raw.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]}}],\"dns\":{\"servers\":[\"1.1.1.1\"]}}";
        JSONObject root = new JSONObject(XrayConfigBuilder.build(p));
        assertTrue(root.has("stats"));
        // tun inbound added
        boolean hasTun = false;
        JSONArray inbounds = root.getJSONArray("inbounds");
        for (int i = 0; i < inbounds.length(); i++) {
            if ("tun".equals(inbounds.getJSONObject(i).optString("protocol"))) hasTun = true;
        }
        assertTrue(hasTun);
        // dns-out outbound added and rule prepended
        boolean hasDnsOut = false;
        JSONArray outbounds = root.getJSONArray("outbounds");
        for (int i = 0; i < outbounds.length(); i++) {
            if ("dns".equals(outbounds.getJSONObject(i).optString("protocol"))) hasDnsOut = true;
        }
        assertTrue(hasDnsOut);
        assertEquals("dns-out", root.getJSONObject("routing").getJSONArray("rules").getJSONObject(0).getString("outboundTag"));
        // The user's outbound is preserved and migrated to the flat form
        assertEquals("my-out", outbounds.getJSONObject(0).getString("tag"));
        JSONObject rawSettings = outbounds.getJSONObject(0).getJSONObject("settings");
        assertFalse(rawSettings.has("vnext"));
        assertEquals("raw.example.com", rawSettings.getString("address"));
        assertEquals(443, rawSettings.getInt("port"));
        assertEquals("u", rawSettings.getString("id"));
    }

    @Test
    public void rejectsInvalidRawJson() {
        Profile p = new Profile();
        p.xrayJson = "{\"inbounds\":[]}";
        try {
            XrayConfigBuilder.build(p);
            fail("expected exception");
        } catch (Exception expected) {
            assertTrue(expected.getMessage().contains("outbounds"));
        }
    }

    @Test
    public void validatesCidrs() {
        assertTrue(XrayConfigBuilder.isValidCidr("192.168.1.0/24"));
        assertTrue(XrayConfigBuilder.isValidCidr("0.0.0.0/0"));
        assertTrue(XrayConfigBuilder.isValidCidr("fc00::/7"));
        assertFalse(XrayConfigBuilder.isValidCidr("192.168.1.0"));
        assertFalse(XrayConfigBuilder.isValidCidr("999.1.1.1/24"));
        assertFalse(XrayConfigBuilder.isValidCidr("192.168.1.0/33"));
    }

    @Test
    public void parsesXrayStatsPayload() {
        long[] stats = XrayStats.parse("proxy,uplink,100;proxy,downlink,250;direct,downlink,50;");
        assertNotNull(stats);
        assertEquals(300, stats[0]);
        assertEquals(100, stats[1]);
        long[] empty = XrayStats.parse("");
        assertEquals(0, empty[0]);
        assertEquals(0, empty[1]);
    }
}
