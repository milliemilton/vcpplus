package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.opentunnel.app.model.Profile;
import com.opentunnel.app.parsing.XrayUriParser;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

public class XrayProxyModeTest {

    private static Profile vlessProfile() {
        Profile p = XrayUriParser.parse("vless://11111111-2222-3333-4444-555555555555@example.com:8443?type=ws&security=tls&sni=cdn.example.com&host=cdn.example.com&path=%2Fws#Node");
        p.name = "Node";
        return p;
    }

    @Test
    public void proxyModeHasSocksAndHttpInboundsAndNoTun() throws Exception {
        Profile p = vlessProfile();
        JSONObject root = new JSONObject(XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true));

        JSONArray inbounds = root.getJSONArray("inbounds");
        assertEquals(2, inbounds.length());
        JSONObject socks = inbounds.getJSONObject(0);
        JSONObject http = inbounds.getJSONObject(1);
        assertEquals("socks", socks.getString("protocol"));
        assertEquals(XrayConfigBuilder.SOCKS_TAG, socks.getString("tag"));
        assertEquals("127.0.0.1", socks.getString("listen"));
        assertEquals(10808, socks.getInt("port"));
        assertEquals("http", http.getString("protocol"));
        assertEquals(XrayConfigBuilder.HTTP_TAG, http.getString("tag"));
        assertEquals("127.0.0.1", http.getString("listen"));
        assertEquals(10809, http.getInt("port"));

        for (int i = 0; i < inbounds.length(); i++) {
            assertFalse("tun".equalsIgnoreCase(inbounds.getJSONObject(i).optString("protocol")));
        }

        // outbounds: proxy + direct + block + dns-out, stats enabled
        JSONArray outbounds = root.getJSONArray("outbounds");
        assertEquals("proxy", outbounds.getJSONObject(0).getString("tag"));
        assertEquals("vless", outbounds.getJSONObject(0).getString("protocol"));
        boolean hasDirect = false, hasDnsOut = false;
        for (int i = 0; i < outbounds.length(); i++) {
            String tag = outbounds.getJSONObject(i).optString("tag");
            if ("direct".equals(tag)) hasDirect = true;
            if ("dns-out".equals(tag)) hasDnsOut = true;
        }
        assertTrue(hasDirect);
        assertTrue(hasDnsOut);
        assertTrue(root.has("stats"));
        assertTrue(root.getJSONObject("policy").getJSONObject("system").getBoolean("statsOutboundUplink"));

        // routing: dns rule for both proxy inbounds + direct rule for LAN
        JSONArray rules = root.getJSONObject("routing").getJSONArray("rules");
        JSONObject dnsRule = rules.getJSONObject(0);
        assertEquals("dns-out", dnsRule.getString("outboundTag"));
        assertEquals("53", dnsRule.getString("port"));
        JSONArray inboundTags = dnsRule.getJSONArray("inboundTag");
        assertEquals(2, inboundTags.length());
        assertEquals(XrayConfigBuilder.SOCKS_TAG, inboundTags.getString(0));
        assertEquals(XrayConfigBuilder.HTTP_TAG, inboundTags.getString(1));
        JSONObject directRule = rules.getJSONObject(1);
        assertEquals("direct", directRule.getString("outboundTag"));
        assertEquals("geoip:private", directRule.getJSONArray("ip").getString(0));
    }

    @Test
    public void proxyModeListenAllInterfacesAndKeepsProxyChainDialer() throws Exception {
        Profile p = vlessProfile();
        p.proxyMode = "SOCKS";
        p.proxyAddress = "127.0.0.1";
        p.proxyPort = "1080";
        p.excludeRoutes.add("192.168.50.0/24");
        p.bypassLan = false;

        JSONObject root = new JSONObject(XrayConfigBuilder.buildProxyMode(p, 2080, 2081, false, "9.9.9.9, 8.8.8.8"));

        JSONArray inbounds = root.getJSONArray("inbounds");
        assertEquals("0.0.0.0", inbounds.getJSONObject(0).getString("listen"));
        assertEquals("0.0.0.0", inbounds.getJSONObject(1).getString("listen"));

        // dialer-proxy outbound + sockopt kept
        JSONArray outbounds = root.getJSONArray("outbounds");
        boolean hasDialer = false;
        for (int i = 0; i < outbounds.length(); i++) {
            JSONObject o = outbounds.getJSONObject(i);
            if (XrayConfigBuilder.DIALER_TAG.equals(o.optString("tag"))) {
                hasDialer = true;
                assertEquals("socks", o.getString("protocol"));
            }
        }
        assertTrue(hasDialer);
        JSONObject proxy = outbounds.getJSONObject(0);
        assertEquals(XrayConfigBuilder.DIALER_TAG,
                proxy.getJSONObject("streamSettings").getJSONObject("sockopt").getString("dialerProxy"));

        // global DNS override in dns section
        JSONArray dnsServers = root.getJSONObject("dns").getJSONArray("servers");
        assertEquals("9.9.9.9", dnsServers.getString(0));
        assertEquals("8.8.8.8", dnsServers.getString(1));

        // direct rule for exclude route only (no geoip:private since bypassLan=false)
        JSONArray rules = root.getJSONObject("routing").getJSONArray("rules");
        JSONArray ips = rules.getJSONObject(1).getJSONArray("ip");
        assertEquals(1, ips.length());
        assertEquals("192.168.50.0/24", ips.getString(0));
    }

    @Test
    public void proxyModeRawJsonReplacesTunWithSocksAndHttp() throws Exception {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.XRAY;
        p.xrayJson = "{\"outbounds\":[{\"tag\":\"my-out\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"raw.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]}}],\"inbounds\":[{\"tag\":\"old-tun\",\"protocol\":\"tun\"}],\"dns\":{\"servers\":[\"1.1.1.1\"]}}";

        JSONObject root = new JSONObject(XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true));

        JSONArray inbounds = root.getJSONArray("inbounds");
        assertEquals(2, inbounds.length());
        assertEquals("socks", inbounds.getJSONObject(0).getString("protocol"));
        assertEquals("http", inbounds.getJSONObject(1).getString("protocol"));
        // user outbound preserved
        assertEquals("my-out", root.getJSONArray("outbounds").getJSONObject(0).getString("tag"));
        // dns-out rule references the new proxy inbounds, not old-tun
        JSONObject rule = root.getJSONObject("routing").getJSONArray("rules").getJSONObject(0);
        assertEquals("dns-out", rule.getString("outboundTag"));
        assertEquals(XrayConfigBuilder.SOCKS_TAG, rule.getJSONArray("inboundTag").getString(0));
    }

    @Test
    public void proxyModeRejectsInvalidPorts() throws Exception {
        Profile p = vlessProfile();
        try {
            XrayConfigBuilder.buildProxyMode(p, 0, 10809, true);
            fail("expected invalid SOCKS port");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("SOCKS5"));
        }
        try {
            XrayConfigBuilder.buildProxyMode(p, 10808, 10808, true);
            fail("expected equal ports rejection");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("differ"));
        }
    }
}
