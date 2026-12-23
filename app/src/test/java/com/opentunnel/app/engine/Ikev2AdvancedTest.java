package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import com.opentunnel.app.model.Profile;

import org.junit.Test;

public class Ikev2AdvancedTest {

    @Test
    public void advancedFieldsMapIntoConfigAndRoundTrip() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.IKEV2;
        p.name = "Home";
        p.server = "ikev2.example.org";
        p.username = "alice";
        p.password = "s3cret";
        p.ikev2LocalId = "alice@example.org";
        p.ikev2RemoteId = "vpn.example.org";
        p.ikev2ExcludedSubnets = "192.168.0.0/16, 10.0.0.0/8";
        p.ikev2Mtu = "1400";

        Ikev2Config cfg = Ikev2Config.from(p);
        assertEquals("alice@example.org", cfg.localId);
        assertEquals("vpn.example.org", cfg.remoteId);
        assertEquals("192.168.0.0/16, 10.0.0.0/8", cfg.excludedSubnets);
        assertEquals(Integer.valueOf(1400), cfg.mtuOrNull());

        Profile q = Profile.fromJson(p.toJson());
        assertEquals("alice@example.org", q.ikev2LocalId);
        assertEquals("vpn.example.org", q.ikev2RemoteId);
        assertEquals("192.168.0.0/16, 10.0.0.0/8", q.ikev2ExcludedSubnets);
        assertEquals("1400", q.ikev2Mtu);
    }

    @Test
    public void invalidMtuIgnored() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.IKEV2;
        p.server = "ikev2.example.org";
        p.username = "alice";
        p.password = "pw";
        p.ikev2Mtu = "100";
        assertNull(Ikev2Config.from(p).mtuOrNull());
        p.ikev2Mtu = "abc";
        assertNull(Ikev2Config.from(p).mtuOrNull());
        p.ikev2Mtu = "";
        assertNull(Ikev2Config.from(p).mtuOrNull());
    }
}
