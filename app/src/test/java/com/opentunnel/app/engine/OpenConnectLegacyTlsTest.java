package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.data.BackupCodec;
import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;

import org.junit.Test;

import java.util.Collections;

public class OpenConnectLegacyTlsTest {

    private static Profile ocProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENCONNECT;
        p.name = "Old ASA";
        p.server = "vpn.example.com";
        p.port = 443;
        p.username = "alice";
        p.password = "pw";
        return p;
    }

    @Test
    public void legacyFlagDefaultsFalseAndRoundTrips() throws Exception {
        Profile p = ocProfile();
        assertFalse(p.openConnectLegacyTls);
        Profile q = Profile.fromJson(p.toJson());
        assertFalse(q.openConnectLegacyTls);

        p.openConnectLegacyTls = true;
        assertTrue(Profile.fromJson(p.toJson()).openConnectLegacyTls);
        assertTrue(p.toJson().getBoolean("openConnectLegacyTls"));
    }

    @Test
    public void legacyPlanMapsToRealWrapperCalls() {
        Profile p = ocProfile();
        OpenConnectConfig.LegacyTlsPlan off = OpenConnectConfig.legacyTlsPlan(p);
        assertFalse(off.allowInsecureCrypto);
        assertFalse(off.disablePfs);
        assertEquals("", off.logLine);

        p.openConnectLegacyTls = true;
        OpenConnectConfig.LegacyTlsPlan on = OpenConnectConfig.legacyTlsPlan(p);
        assertTrue(on.allowInsecureCrypto);
        assertTrue(on.disablePfs);
        assertNotNull(on.logLine);
        assertTrue(on.logLine.contains("setAllowInsecureCrypto(true)"));
        assertNotNull(OpenConnectConfig.legacyTlsPlan(null));
        assertFalse(OpenConnectConfig.legacyTlsPlan(null).allowInsecureCrypto);
    }

    @Test
    public void backupRoundTripKeepsLegacyFlag() {
        Profile p = ocProfile();
        p.openConnectLegacyTls = true;
        String json = BackupCodec.exportBackup(Collections.singletonList(p), new GlobalSettings(), 1L);
        BackupCodec.BackupData data = BackupCodec.parse(json);
        assertEquals(1, data.profiles.size());
        assertTrue(data.profiles.get(0).openConnectLegacyTls);
    }
}
