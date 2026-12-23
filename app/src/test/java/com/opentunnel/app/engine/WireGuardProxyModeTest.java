package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.opentunnel.app.model.Profile;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

/**
 * 0.5.5: WireGuard Proxy mode through Xray-core's built-in userspace "wireguard" outbound.
 */
public class WireGuardProxyModeTest {

    private static Profile wgProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.WIREGUARD;
        p.name = "WG Node";
        p.privateKey = "cHJpdmF0ZS1rZXktYmFzZTY0";
        p.publicKey = "cHVibGljLWtleS1iYXNlNjQ=";
        p.presharedKey = "cHNrLWJhc2U2NA==";
        p.address = "10.66.0.2/32, fd00:66::2/128";
        p.endpoint = "wg.example.com:51820";
        p.server = "wg.example.com";
        p.port = 51820;
        p.allowedIps = "0.0.0.0/0, ::/0";
        p.keepalive = "25";
        p.wgMtu = "1380";
        p.dnsOverride = "9.9.9.9, 1.1.1.1";
        return p;
    }

    private static JSONObject settings(JSONObject root) throws Exception {
        JSONArray outbounds = root.getJSONArray("outbounds");
        JSONObject out = outbounds.getJSONObject(0);
        assertEquals(XrayConfigBuilder.PROXY_TAG, out.getString("tag"));
        assertEquals("wireguard", out.getString("protocol"));
        return out.getJSONObject("settings");
    }

    @Test
    public void wireGuardProxyModeBuildsSocksHttpInboundsAndWireguardOutbound() throws Exception {
        Profile p = wgProfile();
        JSONObject root = new JSONObject(XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true));

        // inbounds: socks 10808 + http 10809, no tun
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

        // outbounds: wireguard + direct + block + dns-out
        JSONArray outbounds = root.getJSONArray("outbounds");
        JSONObject out = outbounds.getJSONObject(0);
        assertEquals(XrayConfigBuilder.PROXY_TAG, out.getString("tag"));
        assertEquals("wireguard", out.getString("protocol"));
        boolean hasDirect = false, hasBlock = false, hasDnsOut = false;
        for (int i = 0; i < outbounds.length(); i++) {
            String tag = outbounds.getJSONObject(i).optString("tag");
            if (XrayConfigBuilder.DIRECT_TAG.equals(tag)) hasDirect = true;
            if (XrayConfigBuilder.BLOCK_TAG.equals(tag)) hasBlock = true;
            if (XrayConfigBuilder.DNS_OUT_TAG.equals(tag)) hasDnsOut = true;
        }
        assertTrue(hasDirect && hasBlock && hasDnsOut);

        JSONObject settings = out.getJSONObject("settings");
        assertEquals("cHJpdmF0ZS1rZXktYmFzZTY0", settings.getString("secretKey"));
        assertEquals(1380, settings.getInt("mtu"));
        assertTrue(settings.getBoolean("noKernelTun"));

        // IPv4 + IPv6 addresses
        JSONArray address = settings.getJSONArray("address");
        assertEquals(2, address.length());
        assertEquals("10.66.0.2/32", address.getString(0));
        assertEquals("fd00:66::2/128", address.getString(1));

        // peer: publicKey, preSharedKey, endpoint, keepAlive, allowedIPs
        JSONArray peers = settings.getJSONArray("peers");
        assertEquals(1, peers.length());
        JSONObject peer = peers.getJSONObject(0);
        assertEquals("cHVibGljLWtleS1iYXNlNjQ=", peer.getString("publicKey"));
        assertEquals("cHNrLWJhc2U2NA==", peer.getString("preSharedKey"));
        assertEquals("wg.example.com:51820", peer.getString("endpoint"));
        assertEquals(25, peer.getInt("keepAlive"));
        JSONArray allowed = peer.getJSONArray("allowedIPs");
        assertEquals(2, allowed.length());
        assertEquals("0.0.0.0/0", allowed.getString(0));
        assertEquals("::/0", allowed.getString(1));

        // remoteDNS from profile DNS (IP literals only)
        JSONArray remoteDns = settings.getJSONArray("remoteDNS");
        assertEquals(2, remoteDns.length());
        assertEquals("9.9.9.9", remoteDns.getString(0));
        assertEquals("1.1.1.1", remoteDns.getString(1));

        // routing: dns-out rule for both proxy inbounds, DNS-server-IP direct rule, LAN direct rule
        JSONArray rules = root.getJSONObject("routing").getJSONArray("rules");
        JSONObject dnsRule = rules.getJSONObject(0);
        assertEquals(XrayConfigBuilder.DNS_OUT_TAG, dnsRule.getString("outboundTag"));
        assertEquals("53", dnsRule.getString("port"));
        JSONArray inboundTags = dnsRule.getJSONArray("inboundTag");
        assertEquals(2, inboundTags.length());
        assertEquals(XrayConfigBuilder.SOCKS_TAG, inboundTags.getString(0));
        assertEquals(XrayConfigBuilder.HTTP_TAG, inboundTags.getString(1));

        JSONObject dnsDirect = rules.getJSONObject(1);
        assertEquals(XrayConfigBuilder.DIRECT_TAG, dnsDirect.getString("outboundTag"));
        assertEquals("9.9.9.9", dnsDirect.getJSONArray("ip").getString(0));
        assertEquals("1.1.1.1", dnsDirect.getJSONArray("ip").getString(1));

        JSONObject lanDirect = rules.getJSONObject(2);
        assertEquals(XrayConfigBuilder.DIRECT_TAG, lanDirect.getString("outboundTag"));
        assertEquals("geoip:private", lanDirect.getJSONArray("ip").getString(0));

        assertTrue(root.has("stats"));
        assertTrue(root.getJSONObject("policy").getJSONObject("system").getBoolean("statsOutboundUplink"));
    }

    @Test
    public void pskAndKeepAliveAreOptional() throws Exception {
        Profile p = wgProfile();
        p.presharedKey = "";
        p.keepalive = "0";
        JSONObject settings = settings(new JSONObject(XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true)));
        JSONObject peer = settings.getJSONArray("peers").getJSONObject(0);
        assertFalse(peer.has("preSharedKey"));
        assertFalse(peer.has("keepAlive"));
        // reserved absent when not configured
        assertFalse(settings.has("reserved"));
    }

    @Test
    public void reservedBytesAndInvalidReserved() throws Exception {
        Profile p = wgProfile();
        p.wgReserved = "1, 2, 3";
        JSONObject settings = settings(new JSONObject(XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true)));
        JSONArray reserved = settings.getJSONArray("reserved");
        assertEquals(3, reserved.length());
        assertEquals(1, reserved.getInt(0));
        assertEquals(2, reserved.getInt(1));
        assertEquals(3, reserved.getInt(2));

        assertEquals(9, XrayConfigBuilder.parseWireGuardReserved("[7, 8, 9]")[2]);
        assertNull(XrayConfigBuilder.parseWireGuardReserved(""));
        try {
            XrayConfigBuilder.parseWireGuardReserved("1,2");
            fail("expected 3-byte reserved validation");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("3"));
        }
        try {
            XrayConfigBuilder.parseWireGuardReserved("1,2,300");
            fail("expected byte range validation");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("255"));
        }
    }

    @Test
    public void endpointParsingVariants() throws Exception {
        Profile p = wgProfile();
        p.endpoint = "wg.example.com";
        assertEquals("wg.example.com:51820", XrayConfigBuilder.resolveWireGuardEndpoint(p));
        // endpoint hostname without port uses profile.port when set
        p.port = 443;
        assertEquals("wg.example.com:443", XrayConfigBuilder.resolveWireGuardEndpoint(p));
        // endpoint with explicit port wins over a stale profile.port
        p.endpoint = "wg.example.com:51820";
        p.port = 9999;
        assertEquals("wg.example.com:51820", XrayConfigBuilder.resolveWireGuardEndpoint(p));
        // IPv6 bracketed endpoint stays as-is
        p.endpoint = "[2001:db8::1]:51820";
        assertEquals("[2001:db8::1]:51820", XrayConfigBuilder.resolveWireGuardEndpoint(p));
        // bare IPv6 literal gets bracketed
        p.endpoint = "2001:db8::1";
        p.port = 51820;
        assertEquals("[2001:db8::1]:51820", XrayConfigBuilder.resolveWireGuardEndpoint(p));
        // endpoint empty -> built from server + port (default 51820)
        p.endpoint = "";
        p.server = "wg2.example.com";
        p.port = 0;
        assertEquals("wg2.example.com:51820", XrayConfigBuilder.resolveWireGuardEndpoint(p));
        p.server = "2001:db8::9";
        p.port = 51821;
        assertEquals("[2001:db8::9]:51821", XrayConfigBuilder.resolveWireGuardEndpoint(p));
        // the resolved endpoint lands in the outbound peer
        p.endpoint = "";
        p.server = "wg2.example.com";
        p.port = 51820;
        JSONObject settings = settings(new JSONObject(XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true)));
        assertEquals("wg2.example.com:51820",
                settings.getJSONArray("peers").getJSONObject(0).getString("endpoint"));
    }

    @Test
    public void remoteDnsStaysAbsentWhenNoIpLiteralDnsIsConfigured() throws Exception {
        Profile p = wgProfile();
        p.dnsOverride = "";
        JSONObject settings = settings(new JSONObject(XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true)));
        // Default DNS is DoH https://1.1.1.1/dns-query -> its IP literal host seeds remoteDNS
        JSONArray defaultDns = settings.getJSONArray("remoteDNS");
        assertEquals(1, defaultDns.length());
        assertEquals("1.1.1.1", defaultDns.getString(0));
        // global DNS override wins and is applied to remoteDNS
        p.dnsOverride = "1.0.0.1";
        JSONObject overridden = settings(new JSONObject(
                XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true, "https://dns.example/dns-query")));
        assertFalse("DoH URL must not be sent as remoteDNS", overridden.has("remoteDNS"));
        JSONObject ipOverride = settings(new JSONObject(
                XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true, "8.8.8.8, 8.8.4.4")));
        assertEquals("8.8.8.8", ipOverride.getJSONArray("remoteDNS").getString(0));
        assertEquals("8.8.4.4", ipOverride.getJSONArray("remoteDNS").getString(1));
    }

    @Test
    public void missingRequiredWireGuardFieldsAreRejected() throws Exception {
        Profile p = wgProfile();
        p.privateKey = "";
        try {
            XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true);
            fail("expected PrivateKey error");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("PrivateKey"));
        }
        p = wgProfile();
        p.publicKey = "  ";
        try {
            XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true);
            fail("expected Peer PublicKey error");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("PublicKey"));
        }
        p = wgProfile();
        p.address = "";
        try {
            XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true);
            fail("expected Address error");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("Address"));
        }
        p = wgProfile();
        p.endpoint = "";
        p.server = "";
        try {
            XrayConfigBuilder.buildProxyMode(p, 10808, 10809, true);
            fail("expected Endpoint error");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("Endpoint"));
        }
    }

    @Test
    public void wireGuardProxyModeStillRejectsInvalidPortsAndListenAllInterfaces() throws Exception {
        Profile p = wgProfile();
        try {
            XrayConfigBuilder.buildProxyMode(p, 0, 10809, true);
            fail("expected invalid SOCKS port");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("SOCKS5"));
        }
        JSONObject root = new JSONObject(XrayConfigBuilder.buildProxyMode(p, 2080, 2081, false));
        JSONArray inbounds = root.getJSONArray("inbounds");
        assertEquals("0.0.0.0", inbounds.getJSONObject(0).getString("listen"));
        assertEquals("0.0.0.0", inbounds.getJSONObject(1).getString("listen"));
        assertNotNull(root.getJSONObject("routing"));
    }

    @Test
    public void wgReservedRoundTripsThroughProfileJson() {
        Profile p = wgProfile();
        p.wgReserved = "4,5,6";
        Profile copy = Profile.fromJson(p.toJson());
        assertEquals("4,5,6", copy.wgReserved);
    }
}
