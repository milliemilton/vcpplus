package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.data.BackupCodec;
import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;

import org.json.JSONObject;
import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;

public class GlobalSplitTunnelTest {

    private static Profile profile(String splitMode, String... apps) {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.WIREGUARD;
        p.name = "WG";
        p.privateKey = "PRIV=";
        p.publicKey = "PUB=";
        p.address = "10.0.0.2/32";
        p.endpoint = "wg.example.com:51820";
        p.server = "wg.example.com";
        p.port = 51820;
        p.splitMode = splitMode;
        p.splitApps = new java.util.ArrayList<>(Arrays.asList(apps));
        return p;
    }

    private static GlobalSettings global(boolean apply, String mode, String... apps) {
        GlobalSettings s = new GlobalSettings();
        s.applyGlobalSplitTunnel = apply;
        s.globalSplitMode = mode;
        s.globalSplitApps = new java.util.ArrayList<>(Arrays.asList(apps));
        return s;
    }

    @Test
    public void defaultsAndModeNormalization() {
        GlobalSettings s = new GlobalSettings();
        assertFalse(s.applyGlobalSplitTunnel);
        assertEquals("OFF", s.globalSplitMode);
        assertTrue(s.globalSplitApps.isEmpty());
        assertFalse(s.isGlobalSplitActive());

        assertEquals("ALLOW", GlobalSettings.normalizeSplitMode(" allow "));
        assertEquals("DISALLOW", GlobalSettings.normalizeSplitMode("DENYLIST"));
        assertEquals("OFF", GlobalSettings.normalizeSplitMode("nonsense"));
        assertEquals("OFF", GlobalSettings.normalizeSplitMode(null));
    }

    @Test
    public void overrideLogicAcrossModes() {
        Profile p = profile("ALLOW", "com.a");
        GlobalSettings off = global(false, "DISALLOW", "com.b");
        assertEquals("ALLOW", GlobalSettings.effectiveSplitMode(p, off));
        assertEquals(Collections.singletonList("com.a"), GlobalSettings.effectiveSplitApps(p, off));
        assertFalse(off.isGlobalSplitActive());

        GlobalSettings gAllow = global(true, "ALLOW", "com.b", "com.c");
        assertTrue(gAllow.isGlobalSplitActive());
        assertEquals("ALLOW", GlobalSettings.effectiveSplitMode(p, gAllow));
        assertEquals(Arrays.asList("com.b", "com.c"), GlobalSettings.effectiveSplitApps(p, gAllow));
        assertEquals("ALLOW", gAllow.effectiveSplitMode(p));
        assertEquals(Arrays.asList("com.b", "com.c"), gAllow.effectiveSplitApps(p));

        GlobalSettings gDisallow = global(true, "DISALLOW", "com.x");
        assertEquals("DISALLOW", GlobalSettings.effectiveSplitMode(p, gDisallow));
        assertEquals(Collections.singletonList("com.x"), GlobalSettings.effectiveSplitApps(p, gDisallow));

        // Enabled but mode OFF -> no override
        GlobalSettings gModeOff = global(true, "OFF", "com.x");
        assertFalse(gModeOff.isGlobalSplitActive());
        assertEquals("ALLOW", GlobalSettings.effectiveSplitMode(p, gModeOff));
        assertEquals(Collections.singletonList("com.a"), GlobalSettings.effectiveSplitApps(p, gModeOff));

        // Profile with split OFF, global ALLOW applies
        Profile pOff = profile("OFF");
        assertEquals("ALLOW", GlobalSettings.effectiveSplitMode(pOff, gAllow));
        assertEquals(Arrays.asList("com.b", "com.c"), GlobalSettings.effectiveSplitApps(pOff, gAllow));

        // null settings falls back to profile
        assertEquals("ALLOW", GlobalSettings.effectiveSplitMode(p, null));
        assertEquals(Collections.singletonList("com.a"), GlobalSettings.effectiveSplitApps(p, null));
    }

    @Test
    public void wireGuardAndAmneziaUseGlobalOverride() {
        Profile p = profile("OFF");
        GlobalSettings gAllow = global(true, "ALLOW", "com.browser", "com.chat");
        String wgAllow = WireGuardEngine.buildConfigText(p, "com.opentunnel.app", null, gAllow);
        assertTrue(wgAllow.contains("IncludedApplications = com.browser, com.chat"));

        GlobalSettings gDisallow = global(true, "DISALLOW", "com.bank");
        String wgDis = WireGuardEngine.buildConfigText(p, "com.opentunnel.app", null, gDisallow);
        assertTrue(wgDis.contains("ExcludedApplications = com.opentunnel.app, com.bank"));

        // No override keeps the old behaviour
        String wgOff = WireGuardEngine.buildConfigText(p, "com.opentunnel.app", null, global(false, "ALLOW", "com.browser"));
        assertTrue(wgOff.contains("ExcludedApplications = com.opentunnel.app"));
        assertFalse(wgOff.contains("com.browser"));

        Profile awg = profile("OFF");
        awg.protocol = Profile.Protocol.AMNEZIAWG;
        awg.jc = "4";
        awg.jmin = "40";
        awg.jmax = "70";
        String awgAllow = AmneziaWgEngine.buildConfigText(awg, "com.opentunnel.app", null, gAllow);
        assertTrue(awgAllow.contains("IncludedApplications = com.browser, com.chat"));
        String awgDis = AmneziaWgEngine.buildConfigText(awg, "com.opentunnel.app", null, gDisallow);
        assertTrue(awgDis.contains("ExcludedApplications = com.opentunnel.app, com.bank"));
    }

    @Test
    public void sstpHonoursAllowListAndHonestlyDropsDisallow() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.SSTP;
        p.name = "S";
        p.server = "sstp.example.com";
        p.port = 443;
        p.username = "u";
        p.password = "p";
        p.splitMode = "ALLOW";
        p.splitApps = new java.util.ArrayList<>(Collections.singletonList("com.own"));

        GlobalSettings gAllow = global(true, "ALLOW", "com.browser", "com.opentunnel.app");
        assertEquals(Collections.singletonList("com.browser"),
                SstpConfigBuilder.allowedApplications(p, "com.opentunnel.app", gAllow));

        GlobalSettings gDisallow = global(true, "DISALLOW", "com.bank");
        assertTrue(SstpConfigBuilder.allowedApplications(p, "com.opentunnel.app", gDisallow).isEmpty());

        // Profile-level still works when no override
        assertEquals(Collections.singletonList("com.own"),
                SstpConfigBuilder.allowedApplications(p, "com.opentunnel.app", null));
    }

    @Test
    public void jsonAndBackupRoundTrip() {
        GlobalSettings g = global(true, "allOW", " com.b ", "com.c");
        g.lastProfileId = "p-123";
        JSONObject o = g.toJson();
        GlobalSettings back = GlobalSettings.fromJson(o);
        assertTrue(back.applyGlobalSplitTunnel);
        assertEquals("ALLOW", back.globalSplitMode);
        assertEquals(Arrays.asList("com.b", "com.c"), back.globalSplitApps);
        assertEquals("p-123", back.lastProfileId);

        String backup = BackupCodec.exportBackup(Collections.<Profile>emptyList(), g, 42L);
        BackupCodec.BackupData data = BackupCodec.parse(backup);
        assertTrue(data.hasSettings);
        assertTrue(data.settings.applyGlobalSplitTunnel);
        assertEquals("ALLOW", data.settings.globalSplitMode);
        assertEquals(Arrays.asList("com.b", "com.c"), data.settings.globalSplitApps);
    }
}
