package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

public class Ikev2ConfigTest {

    @Test
    public void gatewayNormalisation() {
        assertEquals("vpn.example.com", Ikev2Config.gatewayFrom("vpn.example.com"));
        assertEquals("vpn.example.com", Ikev2Config.gatewayFrom("ikev2://vpn.example.com:500/"));
        assertEquals("vpn.example.com", Ikev2Config.gatewayFrom("  vpn.example.com:4500 "));
        assertEquals("fd00::1", Ikev2Config.gatewayFrom("[fd00::1]:500"));
        assertEquals("", Ikev2Config.gatewayFrom(null));
        // Mixed-case hostnames (as some providers hand out) normalise to lowercase:
        // the gateway doubles as the default remote ID checked against the cert SAN.
        assertEquals("de2-auto-ikev.example.com", Ikev2Config.gatewayFrom("DE2-Auto-IKEV.Example.COM:500"));
    }

    @Test
    public void profileMapsToIkev2Config() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.IKEV2;
        p.name = "Home";
        p.server = "ikev2.example.org";
        p.username = "alice";
        p.password = "s3cret";

        Ikev2Config cfg = Ikev2Config.from(p);
        assertEquals("Home", cfg.name);
        assertEquals("ikev2.example.org", cfg.gateway);
        assertEquals("alice", cfg.username);
        assertEquals("s3cret", cfg.password);
        assertEquals("f000aa01-0451-4000-b000-000000000000", cfg.uuid().toString());
        assertEquals(Ikev2Config.PROFILE_UUID, cfg.uuid().toString());
    }

    @Test
    public void gatewayFallsBackToNotesLine() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.IKEV2;
        p.server = "";
        p.rawConfig = "server = gateway.example.net:500\n";
        p.username = "bob";
        p.password = "pw";
        Ikev2Config cfg = Ikev2Config.from(p);
        assertEquals("gateway.example.net", cfg.gateway);
    }

    @Test
    public void profileValidationRequiresServerUsernamePassword() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.IKEV2;
        assertNotNull(p.validate());
        p.server = "vpn.example.com";
        assertNotNull(p.validate());
        p.username = "alice";
        assertNotNull(p.validate());
        p.password = "secret";
        assertEquals(null, p.validate());
    }
}
