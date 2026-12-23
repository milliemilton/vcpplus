package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;
import com.tim.vpnprotocols.sstp.config.SstpConfiguration;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

import java.util.Arrays;
import java.util.List;

public class GlobalDnsOverrideTest {

    private static Profile xrayProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.XRAY;
        p.name = "X";
        p.server = "example.com";
        p.port = 443;
        p.xrayType = "vless";
        p.uuid = "11111111-2222-3333-4444-555555555555";
        p.dnsOverride = "1.1.1.2";
        return p;
    }

    private static Profile wgProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.WIREGUARD;
        p.name = "WG";
        p.privateKey = "PRIV=";
        p.publicKey = "PUB=";
        p.address = "10.0.0.2/32";
        p.endpoint = "wg.example.com:51820";
        p.server = "wg.example.com";
        p.port = 51820;
        p.dnsOverride = "1.1.1.2";
        return p;
    }

    private static Profile openVpnProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.name = "OV";
        p.server = "vpn.example.com";
        p.port = 1194;
        return p;
    }

    private static Profile sstpProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.SSTP;
        p.name = "S";
        p.server = "sstp.example.com";
        p.port = 443;
        p.username = "alice";
        p.password = "pw";
        p.dnsOverride = "1.1.1.2";
        return p;
    }

    private static Profile ikev2Profile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.IKEV2;
        p.name = "I";
        p.server = "ikev2.example.com";
        p.username = "alice";
        p.password = "pw";
        p.dnsOverride = "1.1.1.2";
        return p;
    }

    @Test
    public void globalSettingsOverrideLogic() {
        GlobalSettings s = new GlobalSettings();
        assertNull(s.globalDnsOverride());
        s.applyGlobalDns = true;
        assertNull(s.globalDnsOverride()); // enabled but empty -> fall back to profile DNS
        s.globalDnsPrimary = " 9.9.9.9 , 1.0.0.1 ";
        s.globalDnsSecondary = "8.8.8.8";
        assertEquals("9.9.9.9,1.0.0.1,8.8.8.8", s.globalDnsOverride());
        assertEquals(Arrays.asList("9.9.9.9", "1.0.0.1", "8.8.8.8"), s.globalDnsServers());
        s.applyGlobalDns = false;
        assertNull(s.globalDnsOverride());
    }

    @Test
    public void resolveHelpersPreferGlobalThenProfileThenFallback() {
        GlobalSettings g = new GlobalSettings();
        g.applyGlobalDns = true;
        g.globalDnsPrimary = "9.9.9.9";
        Profile p = xrayProfile();

        assertEquals(Arrays.asList("9.9.9.9"), GlobalSettings.resolveDnsServers(p, g, "https://1.1.1.1/dns-query"));
        assertEquals("9.9.9.9", GlobalSettings.resolveDnsCsv(p, g, null));
        assertEquals("9.9.9.9", GlobalSettings.resolveFirstIp(p, g, "1.1.1.1"));

        g.applyGlobalDns = false;
        assertEquals(Arrays.asList("1.1.1.2"), GlobalSettings.resolveDnsServers(p, g, "https://1.1.1.1/dns-query"));
        // DoH URLs are skipped for pure-IP helper
        p.dnsOverride = "https://dns.google/dns-query";
        assertEquals("1.1.2.2", GlobalSettings.resolveFirstIp(p, g, "1.1.2.2"));
        assertEquals(Arrays.asList("1.1.2.2"), GlobalSettings.resolveDnsIps(p, g, "1.1.2.2"));
    }

    @Test
    public void xrayConfigBuilderUsesGlobalDnsOverride() throws Exception {
        Profile p = xrayProfile();
        JSONObject own = new JSONObject(XrayConfigBuilder.build(p));
        JSONArray ownServers = own.getJSONObject("dns").getJSONArray("servers");
        assertEquals("1.1.1.2", ownServers.getString(0));

        JSONObject global = new JSONObject(XrayConfigBuilder.build(p, "9.9.9.9, 8.8.8.8"));
        JSONArray servers = global.getJSONObject("dns").getJSONArray("servers");
        assertEquals(2, servers.length());
        assertEquals("9.9.9.9", servers.getString(0));
        assertEquals("8.8.8.8", servers.getString(1));

        // empty override keeps per-profile DNS
        JSONObject empty = new JSONObject(XrayConfigBuilder.build(p, ""));
        assertEquals("1.1.1.2", empty.getJSONObject("dns").getJSONArray("servers").getString(0));
    }

    @Test
    public void xrayRawJsonRespectsGlobalDnsOverride() throws Exception {
        Profile p = new Profile();
        p.xrayJson = "{\"outbounds\":[{\"tag\":\"o\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"raw.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]}}],\"dns\":{\"servers\":[\"1.1.1.1\"]}}";
        JSONObject root = new JSONObject(XrayConfigBuilder.build(p, "9.9.9.9"));
        JSONArray servers = root.getJSONObject("dns").getJSONArray("servers");
        assertEquals(1, servers.length());
        assertEquals("9.9.9.9", servers.getString(0));
    }

    @Test
    public void wireGuardConfigUsesGlobalDnsOverride() {
        Profile p = wgProfile();
        String own = WireGuardEngine.buildConfigText(p, "com.opentunnel.app", null);
        assertTrue(own.contains("DNS = 1.1.1.2\n"));

        String global = WireGuardEngine.buildConfigText(p, "com.opentunnel.app", "9.9.9.9, 8.8.8.8");
        assertTrue(global.contains("DNS = 9.9.9.9,8.8.8.8\n"));
        assertFalse(global.contains("DNS = 1.1.1.2\n"));
    }

    @Test
    public void sstpConfigBuilderUsesGlobalDnsOverride() {
        Profile p = sstpProfile();
        assertEquals("1.1.1.2", SstpConfigBuilder.customDns(p));
        assertEquals("9.9.9.9", SstpConfigBuilder.customDns(p, "9.9.9.9, 8.8.8.8"));

        SstpConfiguration own = SstpConfigBuilder.toConfiguration(p, "com.opentunnel.app");
        assertTrue(own.getUseCustomDnsServer());
        assertEquals("1.1.1.2", own.getCustomDnsServer());

        SstpConfiguration global = SstpConfigBuilder.toConfiguration(p, "com.opentunnel.app", "9.9.9.9");
        assertTrue(global.getUseCustomDnsServer());
        assertEquals("9.9.9.9", global.getCustomDnsServer());
    }

    @Test
    public void openVpnConfigAppendsDhcpOptionForGlobalDns() {
        Profile p = openVpnProfile();
        String own = OpenVpnConfigBuilder.buildConfigText(p);
        assertFalse(own.contains("dhcp-option DNS"));

        String global = OpenVpnConfigBuilder.buildConfigText(p, "9.9.9.9, https://dns.google/dns-query, 8.8.8.8");
        assertTrue(global.contains("dhcp-option DNS 9.9.9.9\n"));
        assertTrue(global.contains("dhcp-option DNS 8.8.8.8"));
        assertFalse(global.contains("dhcp-option DNS https"));

        // Also appended to raw configs
        p.rawConfig = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\n";
        String rawGlobal = OpenVpnConfigBuilder.buildConfigText(p, "9.9.9.9");
        assertTrue(rawGlobal.contains("remote vpn.example.com 1194"));
        assertTrue(rawGlobal.contains("dhcp-option DNS 9.9.9.9"));
    }

    @Test
    public void ikev2ConfigCarriesGlobalDnsOverride() {
        Profile p = ikev2Profile();
        assertEquals("1.1.1.2", Ikev2Config.from(p).dnsServers);
        assertEquals("9.9.9.9,8.8.8.8", Ikev2Config.from(p, "9.9.9.9, 8.8.8.8").dnsServers);
    }
}
