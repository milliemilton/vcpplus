package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

public class OpenVpnAdvancedTest {

    private static int count(String s, String needle) {
        int n = 0, i = 0;
        while ((i = s.indexOf(needle, i)) >= 0) {
            n++;
            i += needle.length();
        }
        return n;
    }

    private static final String REALISTIC_CONNECTIONS =
            "client\n" +
            "dev tun\n" +
            "proto udp\n" +
            "remote uk2-auto.example.com 80\n" +
            "<connection>\n" +
            "remote ru1-auto.example.com 1210 udp\n" +
            "proto udp\n" +
            "</connection>\n" +
            "<connection>\n" +
            "remote ru2-auto.example.com 1210 udp\n" +
            "proto udp\n" +
            "</connection>\n" +
            "key-direction 1\n" +
            "tls-auth ta.key 1\n" +
            "scramble reverse oldpass\n";

    @Test
    public void udpTcpRewriteGlobalAndRemoteThirdTokenAndConnectionBlocks() {
        String tcp = OpenVpnConfigRewriter.rewriteProto(REALISTIC_CONNECTIONS, "tcp");
        assertEquals(3, count(tcp, "proto tcp-client"));
        assertFalse(tcp.contains("proto udp"));
        assertTrue(tcp.contains("remote uk2-auto.example.com 80\n"));
        assertTrue(tcp.contains("remote ru1-auto.example.com 1210 tcp-client"));
        assertTrue(tcp.contains("remote ru2-auto.example.com 1210 tcp-client"));
        // round-trip back to UDP
        String udp = OpenVpnConfigRewriter.rewriteProto(tcp, "udp");
        assertEquals(3, count(udp, "proto udp"));
        assertFalse(udp.contains("tcp-client"));
        assertTrue(udp.contains("remote ru1-auto.example.com 1210 udp"));
    }

    @Test
    public void protoInjectedWhenConfigHasNoProtoLine() {
        String raw = "client\ndev tun\nremote host.example.com 1194\n";
        String tcp = OpenVpnConfigRewriter.rewriteProto(raw, "tcp");
        assertTrue(tcp.contains("proto tcp-client"));
        assertEquals("udp", OpenVpnConfigRewriter.protoFromRaw("client\nremote h 1194 udp\n"));
        assertEquals("tcp", OpenVpnConfigRewriter.protoFromRaw("client\nremote h 1194 tcp-client\n"));
    }

    @Test
    public void explicitProfileTransportWinsOverRawConfig() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.server = "host.example.com";
        p.port = 1194;
        p.rawConfig = "client\ndev tun\nproto udp\nremote host.example.com 1194\n";
        assertEquals("udp", OpenVpnConfigRewriter.effectiveProto(p));
        p.ovpnProto = "tcp";
        assertEquals("tcp", OpenVpnConfigRewriter.effectiveProto(p));
        assertEquals("tcp", OpenVpnConfigBuilder.transport(p));
        OpenVpnConfigRewriter.applyTransport(p);
        assertEquals("tcp", p.ovpnProto);
        assertTrue(p.rawConfig.contains("proto tcp-client"));
        assertFalse(p.rawConfig.contains("proto udp"));
    }

    @Test
    public void scramblePlacedBeforeAndInsideEveryConnectionBlockAndTrailingAuthHoisted() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.name = "RU";
        p.server = "uk2-auto.example.com";
        p.port = 80;
        p.rawConfig = REALISTIC_CONNECTIONS;
        p.ovpnObfsMode = "XOR";
        p.ovpnScrambleMethod = "xormask";
        p.ovpnObfsPassword = "secret";

        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 0);

        // global scramble before the first <connection>
        int firstConn = cfg.indexOf("<connection>");
        int globalScramble = cfg.indexOf("scramble xormask \"secret\"");
        assertTrue(globalScramble >= 0);
        assertTrue("global scramble must be before first <connection>", globalScramble < firstConn);

        // one scramble inside every connection block
        assertEquals(2, OpenVpnXorEngine.scrambleApplicationCount(cfg));
        assertEquals(3, count(cfg, "scramble xormask \"secret\""));
        int block1Start = cfg.indexOf("<connection>");
        int block1End = cfg.indexOf("</connection>", block1Start);
        assertTrue(cfg.substring(block1Start, block1End).contains("scramble xormask \"secret\""));
        int block2Start = cfg.indexOf("<connection>", block1End);
        int block2End = cfg.indexOf("</connection>", block2Start);
        assertTrue(cfg.substring(block2Start, block2End).contains("scramble xormask \"secret\""));

        // old scramble removed entirely
        assertFalse(cfg.contains("scramble reverse oldpass"));

        // trailing key-direction / tls-auth hoisted before the first connection block
        int kd = cfg.indexOf("key-direction 1");
        int ta = cfg.indexOf("tls-auth ta.key 1");
        assertTrue(kd >= 0 && kd < firstConn);
        assertTrue(ta >= 0 && ta < firstConn);
    }

    @Test
    public void obfs4StripsConnectionBlocksAndUsesGlobalRelay() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.server = "uk2-auto.example.com";
        p.port = 80;
        p.rawConfig = REALISTIC_CONNECTIONS;
        p.ovpnObfsMode = "OBFS4";
        p.ovpnObfsRemote = "203.0.113.5";
        p.ovpnObfsPort = "443";
        p.ovpnObfsCert = "CERT==";
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 4567);
        assertFalse(cfg.contains("<connection>"));
        assertTrue(cfg.contains("remote 127.0.0.1 4567"));
        assertTrue(cfg.contains("proto tcp-client"));
        assertFalse(cfg.contains("remote ru1-auto.example.com"));
    }

    @Test
    public void transportSwitchRewritesConnectionBlocksAtConnectTime() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.server = "uk2-auto.example.com";
        p.port = 80;
        p.rawConfig = REALISTIC_CONNECTIONS;
        p.ovpnProto = "tcp";
        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 0);
        assertFalse(cfg.contains("proto udp"));
        assertEquals(3, count(cfg, "proto tcp-client"));
        assertTrue(cfg.contains("remote ru1-auto.example.com 1210 tcp-client"));
        assertTrue(cfg.contains("remote ru2-auto.example.com 1210 tcp-client"));
    }

    @Test
    public void advancedDirectivesInjectedAndOverridden() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.server = "vpn.example.com";
        p.port = 1194;
        p.rawConfig = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\ncipher old-cipher\nauth SHA1\n";
        p.ovpnCipher = "AES-256-GCM";
        p.ovpnAuth = "SHA512";
        p.ovpnTlsMin = "1.2";
        p.ovpnCompress = "lz4-v2";
        p.ovpnMssfix = "1350";
        p.ovpnPing = "10";
        p.ovpnPingRestart = "60";
        p.ovpnRemoteCertTls = true;
        p.ovpnRedirectGateway = true;
        p.ovpnBlockIpv6 = true;
        p.ovpnCustomDirectives = "route-nopull\n# custom line";

        String cfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 0);
        assertTrue(cfg.contains("data-ciphers AES-256-GCM"));
        assertTrue(cfg.contains("auth SHA512"));
        assertTrue(cfg.contains("tls-version-min 1.2"));
        assertTrue(cfg.contains("compress lz4-v2"));
        assertTrue(cfg.contains("mssfix 1350"));
        assertTrue(cfg.contains("ping 10"));
        assertTrue(cfg.contains("ping-restart 60"));
        assertTrue(cfg.contains("remote-cert-tls server"));
        assertTrue(cfg.contains("redirect-gateway def1"));
        assertTrue(cfg.contains("block-ipv6"));
        assertTrue(cfg.contains("route-nopull"));
        assertFalse(cfg.contains("cipher old-cipher"));
        assertFalse(cfg.contains("auth SHA1"));
    }

    @Test
    public void compressionModesAndCbcCipher() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.server = "vpn.example.com";
        p.port = 1194;
        p.rawConfig = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\n";
        p.ovpnCompress = "none";
        assertTrue(OpenVpnConfigRewriter.applyAdvancedDirectives(p.rawConfig, p).contains("allow-compression no"));
        p.ovpnCompress = "lzo";
        assertTrue(OpenVpnConfigRewriter.applyAdvancedDirectives(p.rawConfig, p).contains("comp-lzo"));
        p.ovpnCompress = "";
        p.ovpnCipher = "AES-256-CBC";
        String cfg = OpenVpnConfigRewriter.applyAdvancedDirectives(p.rawConfig, p);
        assertTrue(cfg.contains("data-ciphers AES-256-CBC"));
        assertTrue(cfg.contains("cipher AES-256-CBC"));
    }

    @Test
    public void advancedDirectivesPlacedBeforeConnectionBlocks() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.ovpnCipher = "CHACHA20-POLY1305";
        p.ovpnBlockIpv6 = true;
        String cfg = OpenVpnConfigRewriter.applyAdvancedDirectives(REALISTIC_CONNECTIONS, p);
        int firstConn = cfg.indexOf("<connection>");
        int cipher = cfg.indexOf("data-ciphers CHACHA20-POLY1305");
        int v6 = cfg.indexOf("block-ipv6");
        assertTrue(cipher >= 0 && cipher < firstConn);
        assertTrue(v6 >= 0 && v6 < firstConn);
    }

    @Test
    public void obfs3AndObfs4AndTransportJsonRoundTrip() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.name = "Obfs";
        p.server = "vpn.example.com";
        p.port = 443;
        p.ovpnProto = "tcp";
        p.ovpnObfsMode = "OBFS3";
        p.ovpnObfsRemote = "203.0.113.5";
        p.ovpnObfsPort = "8443";
        p.ovpnObfsCert = "CERT/XYZ==";
        p.ovpnObfsIatMode = "2";
        p.ovpnCipher = "AES-128-GCM";
        p.ovpnAuth = "SHA256";
        p.ovpnTlsMin = "1.3";
        p.ovpnCompress = "lzo";
        p.ovpnMssfix = "1400";
        p.ovpnPing = "15";
        p.ovpnPingRestart = "90";
        p.ovpnRemoteCertTls = true;
        p.ovpnRedirectGateway = true;
        p.ovpnBlockIpv6 = true;
        p.ovpnCustomDirectives = "verb 4";

        Profile q = Profile.fromJson(p.toJson());
        assertEquals("tcp", q.ovpnProto);
        assertEquals("OBFS3", q.ovpnObfsMode);
        assertEquals("203.0.113.5", q.ovpnObfsRemote);
        assertEquals("8443", q.ovpnObfsPort);
        assertEquals("CERT/XYZ==", q.ovpnObfsCert);
        assertEquals("2", q.ovpnObfsIatMode);
        assertEquals("AES-128-GCM", q.ovpnCipher);
        assertEquals("SHA256", q.ovpnAuth);
        assertEquals("1.3", q.ovpnTlsMin);
        assertEquals("lzo", q.ovpnCompress);
        assertEquals("1400", q.ovpnMssfix);
        assertEquals("15", q.ovpnPing);
        assertEquals("90", q.ovpnPingRestart);
        assertTrue(q.ovpnRemoteCertTls);
        assertTrue(q.ovpnRedirectGateway);
        assertTrue(q.ovpnBlockIpv6);
        assertEquals("verb 4", q.ovpnCustomDirectives);

        q.ovpnObfsMode = "OBFS4";
        Profile r = Profile.fromJson(q.toJson());
        assertEquals("OBFS4", r.ovpnObfsMode);
    }

    @Test
    public void realisticLogShapeCrlfMultiConnectionGetsScrambleAndHoisting() {
        // Reproduces the exact shape of the user's real-device log
        // (Pasted text-43fa0a8641e845bea12485dfe6bfc2fa.txt): CRLF file, several
        // <connection> blocks carrying `remote host port proto`, trailing key-direction /
        // tls-auth / inline <tls-auth> and a raw `scramble obfuscate oldpass` at the end.
        StringBuilder raw = new StringBuilder();
        raw.append("client\r\n");
        raw.append("dev tun\r\n");
        raw.append("proto udp\r\n");
        raw.append("remote uk2-auto-udp-obf.dns2use.com 80\r\n");
        raw.append("resolv-retry infinite\r\n");
        raw.append("nobind\r\n");
        raw.append("persist-key\r\n");
        raw.append("persist-tun\r\n");
        raw.append("<connection>\r\n");
        raw.append("remote uk2-auto-udp-obf.dns2use.com 80 udp\r\n");
        raw.append("proto udp\r\n");
        raw.append("</connection>\r\n");
        raw.append("<connection>\r\n");
        raw.append("remote ru1-auto-udp-obf.dns2use.com 1210 udp\r\n");
        raw.append("proto udp\r\n");
        raw.append("</connection>\r\n");
        raw.append("<connection>\r\n");
        raw.append("remote ru2-auto-udp-obf.dns2use.com 1210 udp\r\n");
        raw.append("proto udp\r\n");
        raw.append("</connection>\r\n");
        raw.append("<ca>\r\n-----BEGIN CERTIFICATE-----\r\nMIIB\r\n-----END CERTIFICATE-----\r\n</ca>\r\n");
        raw.append("<cert>\r\n-----BEGIN CERTIFICATE-----\r\nMIIB\r\n-----END CERTIFICATE-----\r\n</cert>\r\n");
        raw.append("<key>\r\n-----BEGIN PRIVATE KEY-----\r\nMIIB\r\n-----END PRIVATE KEY-----\r\n</key>\r\n");
        raw.append("key-direction 1\r\n");
        raw.append("tls-auth ta.key 1\r\n");
        raw.append("<tls-auth>\r\n");
        raw.append("MIIBTAKEYBLOB\r\n");
        raw.append("</tls-auth>\r\n");
        raw.append("scramble obfuscate oldpass\r\n");

        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.name = "uk2-auto-udp-obf";
        p.server = "uk2-auto-udp-obf.dns2use.com";
        p.port = 80;
        p.rawConfig = raw.toString();
        p.ovpnObfsMode = "XOR";
        p.ovpnScrambleMethod = "obfuscate";
        p.ovpnObfsPassword = "newsecret";

        // --- UDP stays UDP, scramble placed globally AND inside every block ---
        String udpCfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 0);
        assertFalse("no CR left in generated config", udpCfg.contains("\r"));
        String[] lines = udpCfg.split("\n");
        int firstConn = -1;
        for (int i = 0; i < lines.length; i++) {
            if (lines[i].trim().equalsIgnoreCase("<connection>")) {
                firstConn = i;
                break;
            }
        }
        assertTrue("config keeps connection blocks", firstConn > 0);
        // global scramble BEFORE first <connection>
        int globalScramble = -1;
        for (int i = 0; i < firstConn; i++) {
            if (lines[i].trim().equals("scramble obfuscate \"newsecret\"")) globalScramble = i;
        }
        assertTrue("global scramble must be placed before the first <connection>", globalScramble >= 0);
        // key-direction and tls-auth before first <connection>
        int kd = -1, ta = -1;
        for (int i = 0; i < firstConn; i++) {
            String t = lines[i].trim();
            if (t.equals("key-direction 1")) kd = i;
            if (t.equals("tls-auth ta.key 1")) ta = i;
        }
        assertTrue("key-direction hoisted before first connection", kd >= 0);
        assertTrue("tls-auth hoisted before first connection", ta >= 0);
        // old scramble removed, exactly 1 global + 3 inside blocks = 4
        assertFalse(udpCfg.contains("oldpass"));
        assertEquals(4, count(udpCfg, "scramble obfuscate \"newsecret\""));
        assertEquals(3, OpenVpnXorEngine.scrambleApplicationCount(udpCfg));
        // each block contains scramble and still has proto udp / remote ... udp
        int blocks = 0;
        for (int i = firstConn; i < lines.length; i++) {
            String t = lines[i].trim();
            if (t.equals("<connection>")) {
                blocks++;
                assertTrue("scramble must be inside every <connection> block",
                        i + 1 < lines.length && lines[i + 1].trim().equals("scramble obfuscate \"newsecret\""));
            }
        }
        assertEquals(3, blocks);
        assertEquals(4, count(udpCfg, "proto udp"));
        assertTrue(udpCfg.contains("remote ru2-auto-udp-obf.dns2use.com 1210 udp"));

        // placement diagnostic is secret-free and reports no orphaned options
        String place = OpenVpnXorEngine.describePlacement(udpCfg);
        assertTrue(place, place.contains("blocks=3"));
        assertTrue(place, place.contains("insideBlocks=3/3"));
        assertTrue(place, place.contains("orphanedAfterFirstBlock=0"));
        assertFalse("diagnostic must not leak the scramble password", place.contains("newsecret"));

        // --- switch to TCP: every global + block proto AND remote third token rewritten ---
        p.ovpnProto = "tcp";
        String tcpCfg = OpenVpnXorEngine.buildConfigText(p, "com.opentunnel.app", null, "/tmp/m.sock", 0);
        assertFalse(tcpCfg.contains("proto udp"));
        assertEquals(4, count(tcpCfg, "proto tcp-client"));
        assertTrue(tcpCfg.contains("remote uk2-auto-udp-obf.dns2use.com 80 tcp-client"));
        assertTrue(tcpCfg.contains("remote ru1-auto-udp-obf.dns2use.com 1210 tcp-client"));
        assertTrue(tcpCfg.contains("remote ru2-auto-udp-obf.dns2use.com 1210 tcp-client"));
        String placeTcp = OpenVpnXorEngine.describePlacement(tcpCfg);
        assertTrue(placeTcp, placeTcp.contains("orphanedAfterFirstBlock=0"));
        assertFalse(placeTcp, placeTcp.contains("proto=udp"));
    }

    @Test
    public void tolerantConnectionTagMatching() {
        assertTrue(OpenVpnConfigRewriter.isConnectionOpen("<connection>"));
        assertTrue(OpenVpnConfigRewriter.isConnectionOpen("  <CONNECTION>  "));
        assertTrue(OpenVpnConfigRewriter.isConnectionOpen("<connection >"));
        assertFalse(OpenVpnConfigRewriter.isConnectionOpen("</connection>"));
        assertTrue(OpenVpnConfigRewriter.isConnectionClose(" </Connection>"));
    }
}
