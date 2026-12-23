package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

public class SshTunnelTest {

    private static Profile sshProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.SSH;
        p.name = "DE ssh box";
        p.server = "ssh.example.com";
        p.port = 22;
        p.username = "alice";
        p.password = "secret";
        return p;
    }

    @Test
    public void validateRequiresHostUserAndAuth() {
        Profile p = sshProfile();
        assertNull(p.validate());

        p.server = "";
        assertNotNull(p.validate());
        p.server = "ssh.example.com";

        p.username = "";
        assertNotNull(p.validate());
        p.username = "alice";

        p.password = "";
        assertNotNull(p.validate()); // no password and no key

        p.sshPrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----";
        assertNull(p.validate()); // key satisfies auth

        p.sshKeepalive = "abc";
        assertNotNull(p.validate());
        p.sshKeepalive = "30";
        p.sshSocksPort = "70000";
        assertNotNull(p.validate());
        p.sshSocksPort = "1080";
        assertNull(p.validate());
    }

    @Test
    public void defaultPortIs22AndJsonRoundTripPreservesFields() {
        Profile p = sshProfile();
        p.port = 0;
        assertEquals(22, p.portOrZero());

        p.port = 2222;
        p.sshPrivateKey = "KEY-PEM";
        p.sshKeyPassphrase = "pw";
        p.sshKeepalive = "45";
        p.sshSocksPort = "1085";
        Profile q = Profile.fromJson(p.toJson());
        assertEquals(Profile.Protocol.SSH, q.protocol);
        assertEquals(2222, q.port);
        assertEquals("KEY-PEM", q.sshPrivateKey);
        assertEquals("pw", q.sshKeyPassphrase);
        assertEquals("45", q.sshKeepalive);
        assertEquals("1085", q.sshSocksPort);
        assertEquals("alice", q.username);
    }

    @Test
    public void helperParsing() {
        assertEquals(0, SshTunnelManager.parseSocksPort(null));
        assertEquals(0, SshTunnelManager.parseSocksPort(""));
        assertEquals(0, SshTunnelManager.parseSocksPort("0"));
        assertEquals(0, SshTunnelManager.parseSocksPort("nope"));
        assertEquals(0, SshTunnelManager.parseSocksPort("99999"));
        assertEquals(1080, SshTunnelManager.parseSocksPort("1080"));

        Profile p = sshProfile();
        p.sshKeepalive = "60";
        assertEquals(60, SshTunnelManager.keepaliveSeconds(p));
        p.sshKeepalive = "-5";
        assertEquals(0, SshTunnelManager.keepaliveSeconds(p)); // clamped
        p.sshKeepalive = "";
        assertEquals(30, SshTunnelManager.keepaliveSeconds(p)); // default

        assertFalse(SshTunnelManager.usesPrivateKey(p));
        p.sshPrivateKey = "pem";
        assertTrue(SshTunnelManager.usesPrivateKey(p));

        assertEquals("socks5://127.0.0.1:1080", SshTunnelManager.proxyUrl(1080));
        p.port = 0;
        assertEquals(22, SshTunnelManager.sshPort(p));
        p.port = 2200;
        assertEquals(2200, SshTunnelManager.sshPort(p));

        p.proxyMode = "NONE";
        assertFalse(SshTunnelManager.proxyChainEnabled(p));
        p.proxyMode = "SOCKS";
        p.proxyAddress = "10.0.0.1";
        p.proxyPort = "1080";
        assertTrue(SshTunnelManager.proxyChainEnabled(p));
        p.proxyPort = "0";
        assertFalse(SshTunnelManager.proxyChainEnabled(p));

        assertTrue(SshTunnelManager.describe(p).contains("alice@ssh.example.com:2200"));
    }

    @Test
    public void xraySshVpnConfigChainsTunToLocalSocksOutbound() throws Exception {
        Profile p = sshProfile();
        p.effectiveMtu(); // no-op; ensure default works
        String json = XrayConfigBuilder.buildSshVpn(p, 39001, null);
        JSONObject root = new JSONObject(json);

        JSONArray inbounds = root.getJSONArray("inbounds");
        assertEquals("tun", inbounds.getJSONObject(0).getString("protocol"));

        JSONArray outbounds = root.getJSONArray("outbounds");
        JSONObject proxy = outbounds.getJSONObject(0);
        assertEquals("proxy", proxy.getString("tag"));
        assertEquals("socks", proxy.getString("protocol"));
        JSONObject server = proxy.getJSONObject("settings");
        assertFalse(server.has("servers"));
        assertEquals("127.0.0.1", server.getString("address"));
        assertEquals(39001, server.getInt("port"));

        assertTrue(root.has("stats"));
        JSONArray rules = root.getJSONObject("routing").getJSONArray("rules");
        assertEquals("dns-out", rules.getJSONObject(0).getString("outboundTag"));
        boolean sshDirect = false;
        for (int i = 0; i < rules.length(); i++) {
            JSONObject r = rules.getJSONObject(i);
            if ("direct".equals(r.optString("outboundTag"))) {
                JSONArray domains = r.optJSONArray("domain");
                if (domains != null) {
                    for (int j = 0; j < domains.length(); j++) {
                        if ("ssh.example.com".equals(domains.getString(j))) sshDirect = true;
                    }
                }
            }
        }
        assertTrue("SSH server host must be routed direct", sshDirect);

        // IP literal server ends up in the direct rule ip array
        Profile ip = sshProfile();
        ip.server = "203.0.113.9";
        JSONObject root2 = new JSONObject(XrayConfigBuilder.buildSshVpn(ip, 39002, "9.9.9.9"));
        JSONArray rules2 = root2.getJSONObject("routing").getJSONArray("rules");
        boolean foundIp = false;
        for (int i = 0; i < rules2.length(); i++) {
            JSONArray ips = rules2.getJSONObject(i).optJSONArray("ip");
            if (ips != null) {
                for (int j = 0; j < ips.length(); j++) {
                    if ("203.0.113.9".equals(ips.getString(j))) foundIp = true;
                }
            }
        }
        assertTrue(foundIp);
        assertEquals("9.9.9.9", root2.getJSONObject("dns").getJSONArray("servers").getString(0));
    }

    @Test(expected = IllegalArgumentException.class)
    public void xraySshVpnRejectsInvalidSocksPort() throws Exception {
        XrayConfigBuilder.buildSshVpn(sshProfile(), 0, null);
    }

    @Test
    public void sshProtocolEnumMetadata() {
        assertEquals("SSH", Profile.Protocol.fromKey("ssh").title);
        assertEquals("TCP", Profile.Protocol.SSH.transport);
        assertEquals(Profile.Protocol.SSH, Profile.Protocol.fromKey("SSH"));
    }
}
