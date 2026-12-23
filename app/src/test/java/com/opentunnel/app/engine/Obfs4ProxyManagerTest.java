package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

public class Obfs4ProxyManagerTest {

    private static Profile obfs4Profile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENVPN;
        p.server = "vpn.example.com";
        p.port = 1194;
        p.ovpnObfsMode = "OBFS4";
        p.ovpnObfsRemote = "203.0.113.5";
        p.ovpnObfsPort = "443";
        p.ovpnObfsCert = "AAA/BBB+CCC==";
        p.ovpnObfsIatMode = "1";
        return p;
    }

    @Test
    public void parsesCmethodLine() {
        Obfs4ProxyManager.Cmethod cm = Obfs4ProxyManager.parseCmethod("CMETHOD obfs4 socks5 127.0.0.1:38251");
        assertNotNull(cm);
        assertEquals("obfs4", cm.transport);
        assertEquals("socks5", cm.protocol);
        assertEquals("127.0.0.1", cm.host);
        assertEquals(38251, cm.port);

        Obfs4ProxyManager.Cmethod o3 = Obfs4ProxyManager.parseCmethod("  CMETHOD obfs3 socks5 127.0.0.1:4059  ");
        assertNotNull(o3);
        assertEquals("obfs3", o3.transport);
        assertEquals(4059, o3.port);
    }

    @Test
    public void ignoresNonCmethodLines() {
        assertNull(Obfs4ProxyManager.parseCmethod("CMETHODS DONE"));
        assertNull(Obfs4ProxyManager.parseCmethod("VERSION 1"));
        assertNull(Obfs4ProxyManager.parseCmethod("CMETHOD obfs4 socks5 not-a-port"));
        assertNull(Obfs4ProxyManager.parseCmethod("CMETHOD"));
        assertNull(Obfs4ProxyManager.parseCmethod(null));
        assertTrue(Obfs4ProxyManager.isCmethodsDone("CMETHODS DONE"));
        assertTrue(Obfs4ProxyManager.isCmethodsDone("CMETHODS DONE\r\n"));
        assertFalse(Obfs4ProxyManager.isCmethodsDone("CMETHOD obfs4 socks5 127.0.0.1:1"));
    }

    @Test
    public void formatsRfc1929UsernameWithEscapedPtArgs() {
        Profile p = obfs4Profile();
        String user = Obfs4ProxyManager.buildPtUsername(p);
        // '=' inside the cert value is escaped per goptlib arg spec
        assertEquals("cert=AAA/BBB+CCC\\=\\=;iat-mode=1", user);
        assertEquals("obfs4", Obfs4ProxyManager.transportFor(p));
    }

    @Test
    public void obfs3AndEmptyArgs() {
        Profile p = obfs4Profile();
        p.ovpnObfsMode = "OBFS3";
        assertEquals("obfs3", Obfs4ProxyManager.transportFor(p));
        assertEquals("", Obfs4ProxyManager.buildPtUsername(p));

        p.ovpnObfsMode = "NONE";
        assertNull(Obfs4ProxyManager.transportFor(p));
        assertEquals("", Obfs4ProxyManager.buildPtUsername(p));
    }

    @Test
    public void escapesBackslashSemicolonAndEquals() {
        assertEquals("a\\\\b\\;c\\=d", Obfs4ProxyManager.escapePtValue("a\\b;c=d"));
        Profile p = obfs4Profile();
        p.ovpnObfsCert = "A;B=C";
        assertEquals("cert=A\\;B\\=C;iat-mode=1", Obfs4ProxyManager.buildPtUsername(p));
        p.ovpnObfsCert = "";
        p.ovpnObfsIatMode = "";
        assertEquals("iat-mode=0", Obfs4ProxyManager.buildPtUsername(p));
    }
}
