package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

/**
 * 0.5.5: OpenVPN host/port must stay synced with the first `remote` line of the raw .ovpn
 * (including remotes placed in <connection> blocks), fixing stale ru2:1210 vs uk2:80 headers.
 */
public class OpenVpnRemoteSyncTest {

    private static final String RAW_CONNECTION_BLOCK =
            "client\n"
            + "dev tun\n"
            + "<connection>\n"
            + "remote uk2-auto-udp-obf.dns2use.com 80 udp\n"
            + "</connection>\n"
            + "remote ru2-auto-udp-obf.dns2use.com 1210 udp\n";

    private static Profile staleProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.name = "NL";
        p.server = "ru2-auto-udp-obf.dns2use.com";
        p.port = 1210;
        p.rawConfig = RAW_CONNECTION_BLOCK;
        return p;
    }

    @Test
    public void firstRemoteParsesRemoteInsideConnectionBlock() {
        String[] r = OpenVpnConfigRewriter.firstRemote(RAW_CONNECTION_BLOCK);
        assertNotNull(r);
        assertEquals("uk2-auto-udp-obf.dns2use.com", r[0]);
        assertEquals("80", r[1]);
    }

    @Test
    public void firstRemoteHandlesInlineConnectionTag() {
        String raw = "<connection> remote uk2-auto-udp-obf.dns2use.com 80 udp\n</connection>\n";
        String[] r = OpenVpnConfigRewriter.firstRemote(raw);
        assertNotNull(r);
        assertEquals("uk2-auto-udp-obf.dns2use.com", r[0]);
        assertEquals("80", r[1]);
        // same shape must win in the config summary log too
        String summary = OpenVpnXorEngine.summarize(raw);
        assertTrue(summary, summary.contains("remote=uk2-auto-udp-obf.dns2use.com:80"));
    }

    @Test
    public void firstRemoteSkipsCommentsAndRemotesWithoutPort() {
        String raw = "# remote commented.example 1\n; remote commented2.example 2\nremote vpn.example.com\n";
        String[] r = OpenVpnConfigRewriter.firstRemote(raw);
        assertNotNull(r);
        assertEquals("vpn.example.com", r[0]);
        assertEquals("", r[1]);
        assertNull(OpenVpnConfigRewriter.firstRemote("# only comments\nclient\n"));
        assertNull(OpenVpnConfigRewriter.firstRemote(null));
    }

    @Test
    public void syncRemoteFieldsUpdatesStaleServerAndPort() {
        Profile p = staleProfile();
        assertTrue(OpenVpnConfigRewriter.syncRemoteFields(p));
        assertEquals("uk2-auto-udp-obf.dns2use.com", p.server);
        assertEquals(80, p.port);
        // already synced -> no further change
        assertFalse(OpenVpnConfigRewriter.syncRemoteFields(p));
    }

    @Test
    public void syncRemoteFieldsUsesDefaultPort1194WhenRemoteHasNoPort() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.server = "old.example";
        p.port = 1210;
        p.rawConfig = "client\nremote new.example\n";
        assertTrue(OpenVpnConfigRewriter.syncRemoteFields(p));
        assertEquals("new.example", p.server);
        assertEquals(1194, p.port);
    }

    @Test
    public void syncRemoteFieldsLeavesFieldsAloneWithoutRemoteOrRawConfig() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.server = "entered.example";
        p.port = 1195;
        p.rawConfig = "";
        assertFalse(OpenVpnConfigRewriter.syncRemoteFields(p));
        assertEquals("entered.example", p.server);
        assertEquals(1195, p.port);
        p.rawConfig = "client\ndev tun\n";
        assertFalse(OpenVpnConfigRewriter.syncRemoteFields(p));
        assertEquals("entered.example", p.server);
        assertEquals(1195, p.port);
    }

    @Test
    public void subtitleAndHostPortUseRawRemoteNotStaleFields() {
        Profile p = staleProfile();
        assertEquals("uk2-auto-udp-obf.dns2use.com:80", p.hostPort());
        String sub = p.subtitle();
        assertTrue(sub, sub.contains("OpenVPN · uk2-auto-udp-obf.dns2use.com:80 UDP"));
        assertEquals("uk2-auto-udp-obf.dns2use.com", OpenVpnConfigBuilder.remoteHost(p));
        assertEquals(80, OpenVpnConfigBuilder.remotePort(p));
    }

    @Test
    public void pasteImportParsesRemoteFromInlineConnectionTag() {
        Profile p = com.opentunnel.app.parsing.Parsers.autoDetect(
                "client\ndev tun\n<connection> remote uk2-auto-udp-obf.dns2use.com 80 udp\n</connection>\n", null);
        assertEquals(Profile.Protocol.OPENVPN, p.protocol);
        assertEquals("uk2-auto-udp-obf.dns2use.com", p.server);
        assertEquals(80, p.port);
    }

    @Test
    public void summarizeReportsFirstRemoteFromRawConfig() {
        String summary = OpenVpnXorEngine.summarize(RAW_CONNECTION_BLOCK);
        assertTrue(summary, summary.contains("remote=uk2-auto-udp-obf.dns2use.com:80"));
        assertFalse(summary, summary.contains("ru2-auto-udp-obf.dns2use.com"));
    }
}
