package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** 0.5.7: XOR tunnel-up-no-data + IKEv2 silent-bounce pure decision logic. */
public class XorIkev2DataPlaneTest {

    private static Profile ovpnRaw(String raw) {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.server = "vpn.example.com";
        p.port = 1194;
        p.rawConfig = raw;
        return p;
    }

    // ---- route normalisation ----

    @Test
    public void routeHostBitsNormalisedV4() {
        assertEquals("10.8.0.0/24", OpenVpnXorEngine.normalizeRoute4("10.8.0.2", 24));
        assertEquals("0.0.0.0/1", OpenVpnXorEngine.normalizeRoute4("0.0.0.1", 1));
        assertEquals("128.0.0.0/1", OpenVpnXorEngine.normalizeRoute4("200.1.2.3", 1));
        assertEquals("192.168.1.5/32", OpenVpnXorEngine.normalizeRoute4("192.168.1.5", 32));
        assertNull(OpenVpnXorEngine.normalizeRoute4("999.1.1.1", 24));
        assertNull(OpenVpnXorEngine.normalizeRoute4("10.0.0.1", 33));
    }

    @Test
    public void routeHostBitsNormalisedV6() {
        assertEquals("2001:db8::/32", OpenVpnXorEngine.normalizeRoute6("2001:db8:1:2::1", 32));
        assertEquals("::/0", OpenVpnXorEngine.normalizeRoute6("2001:db8::1", 0));
        assertEquals("8000::/1", OpenVpnXorEngine.normalizeRoute6("ffff::1", 1));
        assertEquals("fd00::1/128", OpenVpnXorEngine.normalizeRoute6("fd00::1", 128));
        assertNull(OpenVpnXorEngine.normalizeRoute6("not-an-ip", 64));
        assertNull(OpenVpnXorEngine.normalizeRoute6("2001:db8::1", 129));
    }

    // ---- default-route decision ----

    @Test
    public void defaultRouteAddedWhenOnlyTunnelSubnetPushed() {
        List<String> routes = Arrays.asList("10.8.0.0/24");
        assertTrue(OpenVpnXorEngine.shouldAddDefaultRoute4(
                routes, new OpenVpnXorEngine.ConfigIntent(), false));
        assertTrue(OpenVpnXorEngine.shouldAddDefaultRoute4(
                Collections.<String>emptyList(), null, false));
    }

    @Test
    public void defaultRouteNotAddedWhenCovered() {
        assertFalse(OpenVpnXorEngine.shouldAddDefaultRoute4(
                Arrays.asList("0.0.0.0/0"), null, false));
        assertFalse(OpenVpnXorEngine.shouldAddDefaultRoute4(
                Arrays.asList("0.0.0.0/1", "128.0.0.0/1", "10.8.0.0/24"), null, false));
        // Only one half is not coverage.
        assertTrue(OpenVpnXorEngine.shouldAddDefaultRoute4(
                Arrays.asList("0.0.0.0/1"), null, false));
    }

    @Test
    public void defaultRouteRespectsExplicitSplitTunnel() {
        OpenVpnXorEngine.ConfigIntent nopull =
                OpenVpnXorEngine.configIntent("client\nroute-nopull\n");
        assertTrue(nopull.routeNopull);
        assertFalse(OpenVpnXorEngine.shouldAddDefaultRoute4(
                Arrays.asList("10.8.0.0/24"), nopull, false));

        OpenVpnXorEngine.ConfigIntent pullFilter = OpenVpnXorEngine.configIntent(
                "client\npull-filter ignore \"redirect-gateway\"\n");
        assertTrue(pullFilter.pullFilterIgnoresRedirect);
        assertFalse(OpenVpnXorEngine.shouldAddDefaultRoute4(
                Arrays.asList("10.8.0.0/24"), pullFilter, false));

        assertFalse(OpenVpnXorEngine.shouldAddDefaultRoute4(
                Arrays.asList("10.8.0.0/24"), new OpenVpnXorEngine.ConfigIntent(), true));
    }

    // ---- DNS fallback ----

    @Test
    public void dnsFallbackOnlyWhenNoneAdded() {
        assertTrue(OpenVpnXorEngine.dnsFallback(1, "9.9.9.9").isEmpty());
        assertEquals(Arrays.asList("1.1.1.1", "8.8.8.8"),
                OpenVpnXorEngine.dnsFallback(0, null));
        assertEquals(Arrays.asList("9.9.9.9", "1.1.1.1"),
                OpenVpnXorEngine.dnsFallback(0, "9.9.9.9"));
        assertEquals(Arrays.asList("1.1.1.1", "8.8.8.8"),
                OpenVpnXorEngine.dnsFallback(0, "1.1.1.1"));
        // DoH URLs are not Builder DNS servers.
        assertEquals(Arrays.asList("1.1.1.1", "8.8.8.8"),
                OpenVpnXorEngine.dnsFallback(0, "https://dns.example/dns-query"));
    }

    // ---- scramble strip regex ----

    @Test
    public void scrambleStripCoversTabBareAndIndented() {
        String cfg = "client\nscramble reverse\n\tscramble\txormask pw\n  scramble\n"
                + "scramblefoo bar\nremote vpn.example.com 1194\n";
        String out = OpenVpnConfigRewriter.removeScrambleDirectives(cfg);
        assertFalse(out.contains("scramble reverse"));
        assertFalse(out.contains("xormask"));
        assertTrue(out.contains("scramblefoo bar")); // not a scramble directive
        assertTrue(out.contains("remote vpn.example.com 1194"));
        assertTrue(OpenVpnConfigRewriter.isScrambleLine("  SCRAMBLE obfuscate x"));
        assertFalse(OpenVpnConfigRewriter.isScrambleLine("# scramble reverse"));
    }

    // ---- config placement: tail + dhcp-option before <connection> ----

    private static final String RAW_WITH_BLOCKS =
            "client\ndev tun\nproto udp\nverb 1\n"
                    + "<connection>\nremote a.example.com 1194\n</connection>\n"
                    + "<connection>\nremote b.example.com 1194\n</connection>\n"
                    + "<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n";

    @Test
    public void configTailBeforeFirstConnectionBlock() {
        Profile p = ovpnRaw(RAW_WITH_BLOCKS);
        p.username = "u";
        p.password = "pw";
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app",
                "9.9.9.9", "/data/cache/mgmt.sock", 0);
        int firstConn = cfg.indexOf("<connection>");
        assertTrue(firstConn > 0);
        for (String directive : new String[]{"management /data/cache/mgmt.sock unix",
                "management-client", "management-hold", "management-query-passwords",
                "auth-user-pass", "dhcp-option DNS 9.9.9.9", "verb 4", "mssfix 1360"}) {
            int at = cfg.indexOf(directive);
            assertTrue(directive + " missing", at >= 0);
            assertTrue(directive + " must be before first <connection>", at < firstConn);
        }
        // verb raised to >= 4 (raw had verb 1, which must not survive)
        assertFalse(cfg.contains("verb 1"));
        assertTrue(OpenVpnXorEngine.configuredVerb(cfg) >= 4);
    }

    @Test
    public void tunMtuAtGlobalPointAndMssfixNotDuplicated() {
        Profile p = ovpnRaw(RAW_WITH_BLOCKS + "mssfix 1400\n");
        p.mtuOverride = "1400";
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app",
                null, "/tmp/m.sock", 0);
        int firstConn = cfg.indexOf("<connection>");
        int mtuAt = cfg.indexOf("tun-mtu 1400");
        assertTrue(mtuAt >= 0 && mtuAt < firstConn);
        assertTrue(cfg.contains("mssfix 1400"));
        assertFalse(cfg.contains("mssfix 1360"));
    }

    @Test
    public void dhcpOptionGlobalPointInBuilder() {
        String out = OpenVpnConfigBuilder.applyGlobalDns(RAW_WITH_BLOCKS, "9.9.9.9, 8.8.8.8");
        int firstConn = out.indexOf("<connection>");
        assertTrue(out.indexOf("dhcp-option DNS 9.9.9.9") < firstConn);
        assertTrue(out.indexOf("dhcp-option DNS 8.8.8.8") < firstConn);
    }

    @Test
    public void pushReplyRedactsAuthToken() {
        String line = "PUSH_REPLY,route 10.8.0.0 255.255.255.0,auth-token SECRETVALUE,ping 10";
        String out = OpenVpnXorEngine.redactPushReply(line);
        assertFalse(out.contains("SECRETVALUE"));
        assertTrue(out.contains("auth-token <redacted>"));
    }

    // ---- IKEv2 generation guard / grace ----

    @Test
    public void generationGuardInvalidatesOlderAttempts() {
        ConnectAttemptGuard g = new ConnectAttemptGuard();
        long first = g.begin();
        assertTrue(g.isCurrent(first));
        long second = g.begin();
        assertFalse(g.isCurrent(first));
        assertTrue(g.isCurrent(second));
        g.invalidate();
        assertFalse(g.isCurrent(second));
    }

    @Test
    public void staleDisconnectedIgnoredUntilFreshConnecting() {
        // Before Charon started: stale.
        assertEquals(ConnectAttemptGuard.DisconnectedDecision.IGNORE_STALE,
                ConnectAttemptGuard.onDisconnected(false, false, false, -1));
        // Charon started but no fresh CONNECTING yet: still stale.
        assertEquals(ConnectAttemptGuard.DisconnectedDecision.IGNORE_STALE,
                ConnectAttemptGuard.onDisconnected(true, false, false, -1));
        assertTrue(ConnectAttemptGuard.isStaleState("DISCONNECTED", true, false));
        assertTrue(ConnectAttemptGuard.isStaleState("CONNECTED", false, false));
        assertFalse(ConnectAttemptGuard.isStaleState("CONNECTING", false, false));
    }

    @Test
    public void disconnectedAfterConnectingGetsGraceThenFails() {
        assertEquals(ConnectAttemptGuard.DisconnectedDecision.GRACE,
                ConnectAttemptGuard.onDisconnected(true, true, false, -1));
        assertEquals(ConnectAttemptGuard.DisconnectedDecision.GRACE,
                ConnectAttemptGuard.onDisconnected(true, true, false, 7000));
        assertEquals(ConnectAttemptGuard.DisconnectedDecision.FAIL,
                ConnectAttemptGuard.onDisconnected(true, true, false, 8000));
        assertEquals(ConnectAttemptGuard.DisconnectedDecision.TUNNEL_DOWN,
                ConnectAttemptGuard.onDisconnected(true, true, true, -1));
    }

    // ---- 0.6.0: clean IKEv2 rewrite, AIDL state mapping ----

    @Test
    public void strongSwanStateMapsToEngineState() {
        assertEquals(com.tim.basevpn.state.ConnectionState.CONNECTING,
                org.strongswan.android.logic.VpnStateService.mapState(
                        org.strongswan.android.logic.VpnStateService.State.CONNECTING,
                        org.strongswan.android.logic.VpnStateService.ErrorState.NO_ERROR));
        assertEquals(com.tim.basevpn.state.ConnectionState.CONNECTED,
                org.strongswan.android.logic.VpnStateService.mapState(
                        org.strongswan.android.logic.VpnStateService.State.CONNECTED,
                        org.strongswan.android.logic.VpnStateService.ErrorState.NO_ERROR));
        assertEquals(com.tim.basevpn.state.ConnectionState.DISCONNECTED,
                org.strongswan.android.logic.VpnStateService.mapState(
                        org.strongswan.android.logic.VpnStateService.State.DISABLED,
                        org.strongswan.android.logic.VpnStateService.ErrorState.NO_ERROR));
        // Any error before CONNECTED surfaces as DISCONNECTED so the engine fails
        // the attempt instead of hanging with the VPN key up.
        assertEquals(com.tim.basevpn.state.ConnectionState.DISCONNECTED,
                org.strongswan.android.logic.VpnStateService.mapState(
                        org.strongswan.android.logic.VpnStateService.State.CONNECTING,
                        org.strongswan.android.logic.VpnStateService.ErrorState.AUTH_FAILED));
    }
}
