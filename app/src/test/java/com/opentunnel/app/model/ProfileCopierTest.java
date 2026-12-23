package com.opentunnel.app.model;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class ProfileCopierTest {

    private static Profile source() {
        Profile p = new Profile();
        p.name = "Frankfurt VLESS";
        p.group = "Source Group";
        p.protocol = Profile.Protocol.XRAY;
        p.server = "example.com";
        p.port = 443;
        p.uuid = "uuid-1";
        p.favorite = true;
        p.usageRx = 100;
        p.usageTx = 200;
        p.usageMs = 300;
        return p;
    }

    @Test
    public void copyGetsCopySuffixAndNewId() {
        Profile src = source();
        Profile copy = ProfileCopier.copy(src, "");
        assertEquals("Frankfurt VLESS (copy)", copy.name);
        assertNotEquals(src.id, copy.id);
        assertFalse(copy.favorite);
        assertEquals(0L, copy.usageRx);
        assertEquals(0L, copy.usageTx);
        assertEquals(0L, copy.usageMs);
        assertTrue(copy.toJson().toString().contains("Frankfurt VLESS (copy)"));
    }

    @Test
    public void copyKeepsProtocolSettingsAndAppliesSelectedGroup() {
        Profile src = source();
        src.method = "aes-256-gcm";
        src.password = "pw";
        Profile copy = ProfileCopier.copy(src, "Work");
        assertEquals("Work", copy.group);
        assertEquals(Profile.Protocol.XRAY, copy.protocol);
        assertEquals("example.com", copy.server);
        assertEquals(443, copy.port);
        assertEquals("uuid-1", copy.uuid);
        assertEquals("pw", copy.password);
        // source untouched
        assertEquals("Source Group", src.group);
        assertEquals("Frankfurt VLESS", src.name);
        assertTrue(src.favorite);
        assertEquals(100L, src.usageRx);
    }

    @Test
    public void copyWithoutGroupKeepsSourceGroup() {
        Profile src = source();
        Profile copy = ProfileCopier.copy(src, "   ");
        assertEquals("Source Group", copy.group);
    }

    @Test
    public void copyNameHandlesBlankAndCopySuffix() {
        assertEquals("(unnamed) (copy)", ProfileCopier.copyName(""));
        assertEquals("Node (copy)", ProfileCopier.copyName("Node"));
    }
}
