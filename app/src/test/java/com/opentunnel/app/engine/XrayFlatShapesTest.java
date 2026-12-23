package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;
import com.opentunnel.app.parsing.XrayUriParser;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

/**
 * Xray-core v26.12.22 JSON shapes: flat proxy outbounds (no settings.vnext[] /
 * settings.servers[]), settings.multiplex for VLESS/VMess only, and the
 * wireguard/socks/http/dns/routing/tun shapes the builder emits.
 */
public class XrayFlatShapesTest {

    private static JSONObject proxyOf(JSONObject root) throws Exception {
        return root.getJSONArray("outbounds").getJSONObject(0);
    }

    private static void assertFlat(JSONObject outbound) throws Exception {
        JSONObject settings = outbound.getJSONObject("settings");
        assertFalse("settings.vnext must be gone", settings.has("vnext"));
        assertFalse("settings.servers must be gone", settings.has("servers"));
        assertFalse("settings.mux must be gone", settings.has("mux"));
        assertFalse("outbound mux must be gone", outbound.has("mux"));
    }

    @Test
    public void vmessFlatShape() throws Exception {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.XRAY;
        p.xrayType = "vmess";
        p.server = "vm.example.com";
        p.port = 443;
        p.uuid = "11111111-2222-3333-4444-555555555555";
        p.alterId = "0";
        p.network = "ws";
        p.security = "tls";
        p.sni = "vm.example.com";
        JSONObject proxy = proxyOf(new JSONObject(XrayConfigBuilder.build(p)));
        assertEquals("vmess", proxy.getString("protocol"));
        assertFlat(proxy);
        JSONObject s = proxy.getJSONObject("settings");
        assertEquals("vm.example.com", s.getString("address"));
        assertEquals(443, s.getInt("port"));
        assertEquals("11111111-2222-3333-4444-555555555555", s.getString("id"));
        assertEquals(0, s.getInt("alterId"));
        assertEquals("auto", s.getString("security"));
    }

    @Test
    public void vlessTrojanSsFlatShapes() throws Exception {
        Profile v = XrayUriParser.parse(
                "vless://11111111-2222-3333-4444-555555555555@v.example.com:443?security=tls&sni=v.example.com#V");
        JSONObject vp = proxyOf(new JSONObject(XrayConfigBuilder.build(v)));
        assertFlat(vp);
        assertEquals("v.example.com", vp.getJSONObject("settings").getString("address"));
        assertEquals("none", vp.getJSONObject("settings").getString("encryption"));

        Profile t = XrayUriParser.parse("trojan://pw@t.example.com:8443?sni=t.example.com#T");
        JSONObject tp = proxyOf(new JSONObject(XrayConfigBuilder.build(t)));
        assertFlat(tp);
        assertEquals("pw", tp.getJSONObject("settings").getString("password"));

        Profile ss = XrayUriParser.parseShadowsocksProfile(
                "ss://YWVzLTI1Ni1nY206c3NwYXNz@ss.example.com:8388#SS");
        JSONObject sp = proxyOf(new JSONObject(XrayConfigBuilder.build(ss)));
        assertFlat(sp);
        assertEquals("aes-256-gcm", sp.getJSONObject("settings").getString("method"));
    }

    @Test
    public void socksHttpDialerAndSshSocksFlatShapes() throws Exception {
        Profile p = XrayUriParser.parse(
                "vless://11111111-2222-3333-4444-555555555555@v.example.com:443?security=tls&sni=v.example.com#V");
        for (String mode : new String[]{"SOCKS", "HTTP"}) {
            p.proxyMode = mode;
            p.proxyAddress = "127.0.0.1";
            p.proxyPort = "1080";
            JSONObject root = new JSONObject(XrayConfigBuilder.build(p));
            JSONObject dialer = null;
            JSONArray outs = root.getJSONArray("outbounds");
            for (int i = 0; i < outs.length(); i++) {
                if ("dialer-proxy".equals(outs.getJSONObject(i).optString("tag"))) {
                    dialer = outs.getJSONObject(i);
                }
            }
            assertTrue(dialer != null);
            assertEquals(mode.toLowerCase(java.util.Locale.ROOT), dialer.getString("protocol"));
            assertFlat(dialer);
            assertEquals("127.0.0.1", dialer.getJSONObject("settings").getString("address"));
            assertEquals(1080, dialer.getJSONObject("settings").getInt("port"));
        }
        JSONObject ssh = XrayConfigBuilder.buildSshSocksOutbound(10808);
        assertEquals("socks", ssh.getString("protocol"));
        assertFlat(ssh);
        assertEquals("127.0.0.1", ssh.getJSONObject("settings").getString("address"));
        assertEquals(10808, ssh.getJSONObject("settings").getInt("port"));
    }

    @Test
    public void wireguardShapeUnchanged() throws Exception {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.WIREGUARD;
        p.privateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        p.publicKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
        p.address = "10.0.0.2/32";
        p.endpoint = "wg.example.com:51820";
        p.allowedIps = "0.0.0.0/0, ::/0";
        JSONObject root = new JSONObject(
                XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true, "1.1.1.1"));
        JSONObject wg = proxyOf(root);
        assertEquals("wireguard", wg.getString("protocol"));
        JSONObject s = wg.getJSONObject("settings");
        assertEquals(p.privateKey, s.getString("secretKey"));
        assertEquals("10.0.0.2/32", s.getJSONArray("address").getString(0));
        assertTrue(s.getBoolean("noKernelTun"));
        JSONObject peer = s.getJSONArray("peers").getJSONObject(0);
        assertEquals(p.publicKey, peer.getString("publicKey"));
        assertEquals("wg.example.com:51820", peer.getString("endpoint"));
        assertEquals(2, peer.getJSONArray("allowedIPs").length());
    }

    @Test
    public void tunSocksHttpDnsRoutingShapes() throws Exception {
        Profile p = XrayUriParser.parse(
                "vless://11111111-2222-3333-4444-555555555555@v.example.com:443?security=tls&sni=v.example.com#V");
        JSONObject vpn = new JSONObject(XrayConfigBuilder.build(p, "9.9.9.9"));
        JSONObject tun = vpn.getJSONArray("inbounds").getJSONObject(0);
        assertEquals("tun", tun.getString("protocol"));
        assertEquals(1500, tun.getJSONObject("settings").getInt("mtu"));
        // dns.servers is the DNS module list — still valid in v26.12.22.
        assertEquals("9.9.9.9", vpn.getJSONObject("dns").getJSONArray("servers").getString(0));
        assertEquals("UseIPv4", vpn.getJSONObject("dns").getString("queryStrategy"));
        JSONObject rule = vpn.getJSONObject("routing").getJSONArray("rules").getJSONObject(0);
        assertEquals("field", rule.getString("type"));
        assertEquals("53", rule.getString("port"));
        assertEquals("dns-out", rule.getString("outboundTag"));

        JSONObject proxyMode = new JSONObject(XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true));
        JSONArray inbounds = proxyMode.getJSONArray("inbounds");
        assertEquals("socks", inbounds.getJSONObject(0).getString("protocol"));
        assertEquals("noauth", inbounds.getJSONObject(0).getJSONObject("settings").getString("auth"));
        assertTrue(inbounds.getJSONObject(0).getJSONObject("settings").getBoolean("udp"));
        assertEquals("http", inbounds.getJSONObject(1).getString("protocol"));
        assertEquals(10809, inbounds.getJSONObject(1).getInt("port"));
    }

    @Test
    public void rawJsonNestedOutboundsMigratedToFlat() throws Exception {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.XRAY;
        p.xrayJson = "{\"outbounds\":["
                + "{\"tag\":\"ss-out\",\"protocol\":\"shadowsocks\",\"settings\":{\"servers\":["
                + "{\"address\":\"ss.example.com\",\"port\":8388,\"method\":\"aes-256-gcm\",\"password\":\"pw\"}],"
                + "\"mux\":{\"enabled\":true,\"concurrency\":4}}},"
                + "{\"tag\":\"v-out\",\"protocol\":\"vless\",\"mux\":{\"enabled\":true,\"concurrency\":8},"
                + "\"settings\":{\"vnext\":[{\"address\":\"v.example.com\",\"port\":443,"
                + "\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},"
                + "\"streamSettings\":{\"network\":\"h2\",\"security\":\"tls\","
                + "\"h2Settings\":{\"path\":\"/h2\",\"host\":[\"v.example.com\"]}}}"
                + "],\"dns\":{\"servers\":[\"1.1.1.1\"]}}";
        JSONObject root = new JSONObject(XrayConfigBuilder.build(p));
        JSONArray outs = root.getJSONArray("outbounds");
        JSONObject ss = outs.getJSONObject(0);
        assertFlat(ss);
        assertEquals("ss.example.com", ss.getJSONObject("settings").getString("address"));
        assertEquals("aes-256-gcm", ss.getJSONObject("settings").getString("method"));
        assertFalse(ss.getJSONObject("settings").has("multiplex"));
        JSONObject v = outs.getJSONObject(1);
        assertFlat(v);
        assertEquals("v.example.com", v.getJSONObject("settings").getString("address"));
        assertEquals("u", v.getJSONObject("settings").getString("id"));
        assertEquals(8, v.getJSONObject("settings").getJSONObject("multiplex").getInt("maxInnerConns"));
        assertEquals("xhttp", v.getJSONObject("streamSettings").getString("network"));
        assertFalse(v.getJSONObject("streamSettings").has("h2Settings"));
    }
}
