package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;
import com.opentunnel.app.parsing.XrayUriParser;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

public class XrayAdvancedTest {

    private static Profile vlessTls() {
        Profile p = XrayUriParser.parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=tls&sni=cdn.example.com#Node");
        p.name = "Node";
        return p;
    }

    @Test
    public void allowInsecureWritesTlsSetting() throws Exception {
        Profile p = vlessTls();
        JSONObject root = new JSONObject(XrayConfigBuilder.build(p));
        JSONObject stream = root.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings");
        assertFalse(stream.getJSONObject("tlsSettings").getBoolean("allowInsecure"));
        p.xrayAllowInsecure = true;
        root = new JSONObject(XrayConfigBuilder.build(p));
        stream = root.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings");
        assertTrue(stream.getJSONObject("tlsSettings").getBoolean("allowInsecure"));
    }

    @Test
    public void h2NetworkEmitsXhttpSettings() throws Exception {
        // h2 transport was removed from Xray-core; it is emitted as xhttp.
        Profile p = vlessTls();
        p.network = "h2";
        p.wsPath = "/h2path";
        p.wsHost = "h2.example.com";
        JSONObject root = new JSONObject(XrayConfigBuilder.build(p));
        JSONObject stream = root.getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings");
        assertEquals("xhttp", stream.getString("network"));
        assertFalse(stream.has("h2Settings"));
        JSONObject xhttp = stream.getJSONObject("xhttpSettings");
        assertEquals("/h2path", xhttp.getString("path"));
        assertEquals("h2.example.com", xhttp.getString("host"));
    }

    @Test
    public void multiplexEmitsClampedMaxInnerConns() throws Exception {
        Profile p = vlessTls();
        assertFalse(new JSONObject(XrayConfigBuilder.build(p)).getJSONArray("outbounds")
                .getJSONObject(0).getJSONObject("settings").has("multiplex"));

        p.xrayMux = true;
        p.xrayMuxConcurrency = "16";
        JSONObject root = new JSONObject(XrayConfigBuilder.build(p));
        JSONObject mux = root.getJSONArray("outbounds").getJSONObject(0).getJSONObject("settings").getJSONObject("multiplex");
        assertEquals(16, mux.getInt("maxInnerConns"));
        assertEquals(16, mux.getInt("xudpMaxInnerConns"));
        assertFalse(root.getJSONArray("outbounds").getJSONObject(0).getJSONObject("settings").has("mux"));

        p.xrayMuxConcurrency = "99";
        root = new JSONObject(XrayConfigBuilder.build(p));
        assertEquals(16, root.getJSONArray("outbounds").getJSONObject(0).getJSONObject("settings")
                .getJSONObject("multiplex").getInt("maxInnerConns"));

        p.xrayMuxConcurrency = "0";
        root = new JSONObject(XrayConfigBuilder.build(p));
        assertEquals(1, root.getJSONArray("outbounds").getJSONObject(0).getJSONObject("settings")
                .getJSONObject("multiplex").getInt("maxInnerConns"));

        // VLESS with xtls-rprx-vision flow cannot be multiplexed
        p.flow = "xtls-rprx-vision";
        p.xrayMuxConcurrency = "8";
        root = new JSONObject(XrayConfigBuilder.build(p));
        assertFalse(root.getJSONArray("outbounds").getJSONObject(0).getJSONObject("settings").has("multiplex"));
    }

    @Test
    public void fragmentAddsFreedomOutboundAndChainsDialerProxy() throws Exception {
        Profile p = vlessTls();
        p.xrayFragment = true;
        p.xrayFragmentPackets = "tlshello";
        p.xrayFragmentLength = "100-200";
        p.xrayFragmentInterval = "10-20";
        JSONObject root = new JSONObject(XrayConfigBuilder.build(p));
        JSONArray outbounds = root.getJSONArray("outbounds");
        JSONObject proxy = outbounds.getJSONObject(0);
        assertEquals("fragment-out", proxy.getJSONObject("streamSettings").getJSONObject("sockopt").getString("dialerProxy"));

        JSONObject frag = null;
        for (int i = 0; i < outbounds.length(); i++) {
            if ("fragment-out".equals(outbounds.getJSONObject(i).optString("tag"))) frag = outbounds.getJSONObject(i);
        }
        assertTrue(frag != null);
        assertEquals("freedom", frag.getString("protocol"));
        JSONObject f = frag.getJSONObject("settings").getJSONObject("fragment");
        assertEquals("tlshello", f.getString("packets"));
        assertEquals("100-200", f.getString("length"));
        assertEquals("10-20", f.getString("interval"));
        assertFalse(frag.has("streamSettings"));
    }

    @Test
    public void fragmentChainsThroughUpstreamProxyDialer() throws Exception {
        Profile p = vlessTls();
        p.xrayFragment = true;
        p.proxyMode = "SOCKS";
        p.proxyAddress = "127.0.0.1";
        p.proxyPort = "1080";
        JSONObject root = new JSONObject(XrayConfigBuilder.build(p));
        JSONArray outbounds = root.getJSONArray("outbounds");
        JSONObject proxy = outbounds.getJSONObject(0);
        assertEquals("fragment-out", proxy.getJSONObject("streamSettings").getJSONObject("sockopt").getString("dialerProxy"));
        JSONObject frag = null;
        boolean dialer = false;
        for (int i = 0; i < outbounds.length(); i++) {
            JSONObject o = outbounds.getJSONObject(i);
            if ("fragment-out".equals(o.optString("tag"))) frag = o;
            if ("dialer-proxy".equals(o.optString("tag"))) dialer = true;
        }
        assertTrue(frag != null);
        assertTrue(dialer);
        assertEquals("dialer-proxy", frag.getJSONObject("streamSettings").getJSONObject("sockopt").getString("dialerProxy"));
    }

    @Test
    public void shadowsocksFragmentAndNoMultiplex() throws Exception {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.SHADOWSOCKS;
        p.server = "ss.example.com";
        p.port = 8388;
        p.method = "aes-256-gcm";
        p.password = "secret";
        p.xrayMux = true;
        p.xrayMuxConcurrency = "4";
        p.xrayFragment = true;
        JSONObject root = new JSONObject(XrayConfigBuilder.build(p));
        JSONArray outbounds = root.getJSONArray("outbounds");
        JSONObject ss = outbounds.getJSONObject(0);
        assertEquals("shadowsocks", ss.getString("protocol"));
        // SS no longer multiplexes in Xray-core v26.12.22: no mux/multiplex emitted.
        assertFalse(ss.getJSONObject("settings").has("mux"));
        assertFalse(ss.getJSONObject("settings").has("multiplex"));
        assertFalse(ss.getJSONObject("settings").has("servers"));
        assertEquals("fragment-out", ss.getJSONObject("streamSettings").getJSONObject("sockopt").getString("dialerProxy"));
        boolean hasFragment = false;
        for (int i = 0; i < outbounds.length(); i++) {
            if ("fragment-out".equals(outbounds.getJSONObject(i).optString("tag"))) hasFragment = true;
        }
        assertTrue(hasFragment);
    }

    @Test
    public void advancedFieldsRoundTripJson() {
        Profile p = vlessTls();
        p.xrayAllowInsecure = true;
        p.xrayMux = true;
        p.xrayMuxConcurrency = "12";
        p.xrayFragment = true;
        p.xrayFragmentPackets = "1-3";
        p.xrayFragmentLength = "150-250";
        p.xrayFragmentInterval = "5-15";
        Profile q = Profile.fromJson(p.toJson());
        assertTrue(q.xrayAllowInsecure);
        assertTrue(q.xrayMux);
        assertEquals("12", q.xrayMuxConcurrency);
        assertTrue(q.xrayFragment);
        assertEquals("1-3", q.xrayFragmentPackets);
        assertEquals("150-250", q.xrayFragmentLength);
        assertEquals("5-15", q.xrayFragmentInterval);
    }
}
