package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.io.File;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Proxy-mode bridge helper: READY parsing, CLI args, descriptor file, IP/DNS sanitation. */
public class Socks2TunBridgeTest {

    @Test
    public void parseReadyFullLine() {
        Socks2TunBridge.Ready r = Socks2TunBridge.parseReady(
                "READY socks=127.0.0.1:10808 http=127.0.0.1:10809 mtu=1400 ips=10.8.0.2,fd00::2 dns=10.8.0.1,1.1.1.1 framing=packet");
        assertEquals("127.0.0.1:10808", r.socksAddr);
        assertEquals("127.0.0.1:10809", r.httpAddr);
        assertEquals("socks5://127.0.0.1:10808", r.socksUrl());
        assertEquals("http://127.0.0.1:10809", r.httpUrl());
        assertEquals(1400, r.mtu);
        assertEquals(Arrays.asList("10.8.0.2", "fd00::2"), r.ips);
        assertEquals(Arrays.asList("10.8.0.1", "1.1.1.1"), r.dns);
    }

    @Test
    public void parseReadyOffAndGarbage() {
        Socks2TunBridge.Ready r = Socks2TunBridge.parseReady(
                "READY socks=127.0.0.1:10808 http=off mtu=1280 ips=10.0.0.2 dns=1.1.1.1 framing=packet");
        assertEquals("127.0.0.1:10808", r.socksAddr);
        assertNull(r.httpAddr);
        assertNull(r.httpUrl());
        assertNull(Socks2TunBridge.parseReady("CONTROL_READY path=/tmp/x.sock"));
        assertNull(Socks2TunBridge.parseReady("READY socks=off http=off mtu=1400"));
        assertNull(Socks2TunBridge.parseReady(null));
        assertNull(Socks2TunBridge.parseReady(""));
    }

    @Test
    public void buildArgsUsesNegotiatedValues() {
        Socks2TunBridge.Config cfg = new Socks2TunBridge.Config();
        cfg.tag = "openvpn";
        cfg.addIp("10.8.0.2");
        cfg.addIp("fd00::2/64");
        cfg.addDns("10.8.0.1");
        cfg.mtu = 1400;
        cfg.socksPort = 10808;
        cfg.httpPort = 10809;
        List<String> args = Socks2TunBridge.buildArgs(cfg, "/data/cache/s2t.sock");
        assertEquals(Arrays.asList(
                "--ip", "10.8.0.2",
                "--ip", "fd00::2",
                "--dns", "10.8.0.1",
                "--mtu", "1400",
                "--socks-port", "10808",
                "--http-port", "10809",
                "--control-sock", "/data/cache/s2t.sock",
                "--exit-on-stdin-eof"), args);
    }

    @Test
    public void buildArgsFallbackDnsAndSanitation() {
        Socks2TunBridge.Config cfg = new Socks2TunBridge.Config();
        cfg.addIp("10.0.0.2");
        cfg.mtu = 0; // -> default
        cfg.socksPort = -1; // -> default
        cfg.httpPort = 70000; // -> default
        List<String> args = Socks2TunBridge.buildArgs(cfg, "/tmp/c.sock");
        assertTrue(args.contains(Socks2TunBridge.FALLBACK_DNS));
        assertEquals("1400", args.get(args.indexOf("--mtu") + 1));
        assertEquals("10808", args.get(args.indexOf("--socks-port") + 1));
        assertEquals("10809", args.get(args.indexOf("--http-port") + 1));
    }

    @Test
    public void usableIpsDropsLinkLocalAndGarbage() {
        // SSTP negotiates fe80::/64 for IPv6: unusable as a netstack source.
        assertEquals(Collections.singletonList("10.1.2.3"),
                Socks2TunBridge.usableIps(Arrays.asList("10.1.2.3", "fe80::1", "169.254.1.1", "junk", null, "")));
        assertEquals(Arrays.asList("10.0.0.2", "fd00::2"),
                Socks2TunBridge.usableIps(Arrays.asList("10.0.0.2/32", "fd00::2/64", "10.0.0.2")));
        assertTrue(Socks2TunBridge.usableIps(null).isEmpty());
        assertTrue(Socks2TunBridge.isLinkLocal("fe80::abcd"));
        assertTrue(Socks2TunBridge.isLinkLocal("febf::1"));
        assertFalse(Socks2TunBridge.isLinkLocal("fec0::1"));
        assertFalse(Socks2TunBridge.isLinkLocal("fd00::1"));
        assertFalse(Socks2TunBridge.isLinkLocal("10.0.0.1"));
    }

    @Test
    public void configFiltersNonIpDns() {
        Socks2TunBridge.Config cfg = new Socks2TunBridge.Config();
        cfg.addDns("https://dns.example/dns-query");
        cfg.addDns("1.1.1.1");
        cfg.addDns("1.1.1.1");
        cfg.addDns((String) null);
        assertEquals(Collections.singletonList("1.1.1.1"), cfg.dns);
        assertEquals(Collections.singletonList("8.8.8.8"),
                Socks2TunBridge.effectiveDns(Collections.singletonList("8.8.8.8")));
        assertEquals(Collections.singletonList(Socks2TunBridge.FALLBACK_DNS),
                Socks2TunBridge.effectiveDns(Collections.emptyList()));
    }

    @Test
    public void descriptorRoundTrip() throws Exception {
        Socks2TunBridge.Descriptor d = new Socks2TunBridge.Descriptor(true, 10808, 10809, false);
        Socks2TunBridge.Descriptor parsed = Socks2TunBridge.Descriptor.parse(d.serialize());
        assertTrue(parsed.proxy);
        assertEquals(10808, parsed.socksPort);
        assertEquals(10809, parsed.httpPort);
        assertFalse(parsed.localhostOnly);

        File tmp = Files.createTempFile("proxy-descriptor", ".txt").toFile();
        try {
            d.writeTo(tmp);
            Socks2TunBridge.Descriptor read = Socks2TunBridge.Descriptor.readFrom(tmp);
            assertTrue(read.proxy);
            assertEquals(10808, read.socksPort);
            assertFalse(read.localhostOnly);
        } finally {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }
    }

    @Test
    public void descriptorDefaultsAndTolerance() {
        // Missing/garbled descriptor = VPN mode (never proxy by accident).
        assertFalse(Socks2TunBridge.Descriptor.parse(null).proxy);
        assertFalse(Socks2TunBridge.Descriptor.parse("").proxy);
        assertFalse(Socks2TunBridge.Descriptor.parse("garbage\nproxy=maybe\n").proxy);
        assertFalse(Socks2TunBridge.Descriptor.readFrom(new File("/nonexistent/proxy.txt")).proxy);
        Socks2TunBridge.Descriptor d = Socks2TunBridge.Descriptor.parse(
                "proxy=1\nsocksPort=bad\nhttpPort=99999\nunknown=x\nlocalhostOnly=0\n");
        assertTrue(d.proxy);
        assertEquals(10808, d.socksPort);
        assertEquals(10809, d.httpPort);
        assertFalse(d.localhostOnly);
    }

    @Test
    public void descriptorToConfig() {
        Socks2TunBridge.Config cfg = new Socks2TunBridge.Descriptor(true, 11080, 11081, true)
                .toConfig("ikev2");
        assertEquals("ikev2", cfg.tag);
        assertEquals(11080, cfg.socksPort);
        assertEquals(11081, cfg.httpPort);
        assertTrue(cfg.localhostOnly);
    }

    @Test
    public void sanitizeHelpers() {
        assertEquals("openvpn", Socks2TunBridge.sanitizeTag("OpenVPN!"));
        assertEquals("proxy", Socks2TunBridge.sanitizeTag(null));
        assertEquals("proxy", Socks2TunBridge.sanitizeTag("!!!"));
        assertEquals(576, Socks2TunBridge.sanitizeMtu(100));
        assertEquals(9000, Socks2TunBridge.sanitizeMtu(65535));
        assertEquals(1400, Socks2TunBridge.sanitizeMtu(-5));
        assertTrue(Socks2TunBridge.isIpLiteral("192.168.1.1"));
        assertTrue(Socks2TunBridge.isIpLiteral("2001:db8::1"));
        assertFalse(Socks2TunBridge.isIpLiteral("example.com"));
        assertFalse(Socks2TunBridge.isIpLiteral("999.1.1.1"));
    }

    @Test
    public void awgConfigStatsParsing() {
        String cfg = "private_key=abc\npublic_key=def\n"
                + "rx_bytes=12345\ntx_bytes=6789\nlast_handshake_time_sec=1\n"
                + "public_key=ghi\nrx_bytes=100\ntx_bytes=200\n";
        long[] stats = AmneziaWgEngine.parseAwgConfigStats(cfg);
        assertEquals(12445L, stats[0]);
        assertEquals(6989L, stats[1]);
        assertEquals(0L, AmneziaWgEngine.parseAwgConfigStats(null)[0]);
        assertEquals(0L, AmneziaWgEngine.parseAwgConfigStats("rx_bytes=NaN\n")[0]);
    }
}
