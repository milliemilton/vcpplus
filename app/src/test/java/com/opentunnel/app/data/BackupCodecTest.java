package com.opentunnel.app.data;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class BackupCodecTest {

    private static Profile xrayProfile(String id, String name) {
        Profile p = new Profile();
        p.id = id;
        p.name = name;
        p.protocol = Profile.Protocol.XRAY;
        p.group = "Work";
        p.favorite = true;
        p.server = "node.example.com";
        p.port = 443;
        p.xrayType = "vless";
        p.uuid = "11111111-2222-3333-4444-555555555555";
        p.network = "ws";
        p.security = "tls";
        p.sni = "cdn.example.com";
        p.wsPath = "/ws";
        p.usageRx = 123456;
        p.usageTx = 654321;
        p.usageMs = 90000;
        p.splitMode = "ALLOW";
        p.splitApps = Arrays.asList("com.example.browser", "com.example.chat");
        return p;
    }

    private static Profile openVpnProfile(String id, String name) {
        Profile p = new Profile();
        p.id = id;
        p.name = name;
        p.protocol = Profile.Protocol.OPENVPN;
        p.server = "vpn.example.org";
        p.port = 1194;
        p.username = "alice";
        p.password = "s3cret";
        p.rawConfig = "client\ndev tun\nremote vpn.example.org 1194\n";
        p.ovpnObfsMode = "XOR";
        p.ovpnScrambleMethod = "xormask";
        p.ovpnObfsPassword = "scramblepw";
        p.ovpnObfsRemote = "203.0.113.5";
        p.ovpnObfsPort = "443";
        p.ovpnObfsCert = "CERTDATA";
        p.ovpnObfsIatMode = "1";
        return p;
    }

    private static Profile ikev2CertProfile(String id) {
        Profile p = new Profile();
        p.id = id;
        p.name = "Office IKEv2";
        p.protocol = Profile.Protocol.IKEV2;
        p.server = "ikev2.example.org";
        p.ikev2AuthMode = "CERT";
        p.ikev2CaCert = "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----";
        p.ikev2ClientCert = "UEsDBBQAAAAIAA==";
        p.ikev2ClientCertPass = "p12pass";
        p.ikev2ClientCertAlias = "office-client";
        return p;
    }

    private static GlobalSettings settings() {
        GlobalSettings s = new GlobalSettings();
        s.defaultMtu = "1400";
        s.defaultDns = "9.9.9.9";
        s.globalDnsPrimary = "1.1.1.1";
        s.globalDnsSecondary = "8.8.8.8";
        s.applyGlobalDns = true;
        s.connectionMode = GlobalSettings.MODE_PROXY;
        s.proxySocksPort = 10808;
        s.proxyHttpPort = 10809;
        s.proxyLocalhostOnly = false;
        return s;
    }

    @Test
    public void fullBackupRoundTripPreservesProfilesAndSettings() {
        List<Profile> profiles = Arrays.asList(
                xrayProfile("id-xray", "Frankfurt"),
                openVpnProfile("id-ovpn", "Office VPN"),
                ikev2CertProfile("id-ike"));

        String json = BackupCodec.exportBackup(profiles, settings(), 1700000000000L);
        assertTrue(json.contains("\"format\": \"opentunnel-backup\""));
        assertTrue(json.contains("\"settings\""));

        BackupCodec.BackupData data = BackupCodec.parse(json);
        assertFalse(data.legacy);
        assertTrue(data.hasSettings);
        assertNotNull(data.settings);
        assertEquals(3, data.profiles.size());

        assertEquals("1400", data.settings.defaultMtu);
        assertEquals("9.9.9.9", data.settings.defaultDns);
        assertEquals("1.1.1.1", data.settings.globalDnsPrimary);
        assertEquals("8.8.8.8", data.settings.globalDnsSecondary);
        assertTrue(data.settings.applyGlobalDns);
        assertEquals(GlobalSettings.MODE_PROXY, data.settings.connectionMode);
        assertEquals(10808, data.settings.proxySocksPort);
        assertEquals(10809, data.settings.proxyHttpPort);
        assertFalse(data.settings.proxyLocalhostOnly);

        Profile x = data.profiles.get(0);
        assertEquals("id-xray", x.id);
        assertEquals("Frankfurt", x.name);
        assertEquals("Work", x.group);
        assertTrue(x.favorite);
        assertEquals("11111111-2222-3333-4444-555555555555", x.uuid);
        assertEquals(123456, x.usageRx);
        assertEquals(90000, x.usageMs);
        assertEquals(Arrays.asList("com.example.browser", "com.example.chat"), x.splitApps);

        Profile o = data.profiles.get(1);
        assertEquals("alice", o.username);
        assertEquals("s3cret", o.password);
        assertEquals("XOR", o.ovpnObfsMode);
        assertEquals("xormask", o.ovpnScrambleMethod);
        assertEquals("scramblepw", o.ovpnObfsPassword);
        assertEquals("203.0.113.5", o.ovpnObfsRemote);
        assertEquals("443", o.ovpnObfsPort);
        assertEquals("CERTDATA", o.ovpnObfsCert);
        assertEquals("1", o.ovpnObfsIatMode);

        Profile k = data.profiles.get(2);
        assertEquals("CERT", k.ikev2AuthMode);
        assertEquals(p_ikeCa(), k.ikev2CaCert);
        assertEquals("UEsDBBQAAAAIAA==", k.ikev2ClientCert);
        assertEquals("p12pass", k.ikev2ClientCertPass);
        assertEquals("office-client", k.ikev2ClientCertAlias);
    }

    private static String p_ikeCa() {
        return "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----";
    }

    @Test
    public void mergeAddsNewAndSkipsDuplicateIds() {
        List<Profile> existing = new ArrayList<>();
        Profile a = xrayProfile("same-id", "Existing A");
        existing.add(a);

        Profile dup = xrayProfile("same-id", "Incoming A");
        Profile fresh = openVpnProfile("new-id", "New B");
        List<Profile> incoming = Arrays.asList(dup, fresh);
        String json = BackupCodec.exportBackup(incoming, settings(), 1L);

        BackupCodec.BackupData data = BackupCodec.parse(json);
        BackupCodec.RestoreResult result = BackupCodec.merge(existing, data);

        assertEquals(2, result.profiles.size());
        assertEquals(1, result.added);
        assertEquals(1, result.skipped);
        assertEquals(0, result.replaced);
        assertEquals("Existing A", result.profiles.get(0).name);
        assertEquals("New B", result.profiles.get(1).name);
        assertNotNull(result.settings);
        assertEquals(GlobalSettings.MODE_PROXY, result.settings.connectionMode);
    }

    @Test
    public void replaceAllDiscardsExistingProfiles() {
        List<Profile> existing = new ArrayList<>();
        existing.add(xrayProfile("old-1", "Old 1"));
        existing.add(xrayProfile("old-2", "Old 2"));

        List<Profile> incoming = Arrays.asList(
                openVpnProfile("new-1", "New 1"),
                ikev2CertProfile("new-2"));
        String json = BackupCodec.exportBackup(incoming, settings(), 1L);

        BackupCodec.RestoreResult result = BackupCodec.replace(existing, BackupCodec.parse(json));
        assertEquals(2, result.profiles.size());
        assertEquals(2, result.added);
        assertEquals(0, result.skipped);
        assertEquals(2, result.replaced);
        assertEquals("new-1", result.profiles.get(0).id);
        assertEquals("new-2", result.profiles.get(1).id);
        assertNotNull(result.settings);
    }

    @Test
    public void legacyProfileOnlyObjectIsExplainedAndRestorable() {
        Profile p = xrayProfile("legacy-1", "Legacy Node");
        String legacy = BackupCodec.exportProfilesOnly(Arrays.asList(p));
        // Same shape as the 0.1.0/0.2.0 Export Profiles JSON
        assertTrue(legacy.contains("\"format\": \"opentunnel-profiles\""));

        BackupCodec.BackupData data = BackupCodec.parse(legacy);
        assertTrue(data.legacy);
        assertFalse(data.hasSettings);
        assertNull(data.settings);
        assertEquals(1, data.profiles.size());
        assertEquals("Legacy Node", data.profiles.get(0).name);
        assertEquals("11111111-2222-3333-4444-555555555555", data.profiles.get(0).uuid);

        BackupCodec.RestoreResult merge = BackupCodec.merge(new ArrayList<Profile>(), data);
        assertEquals(1, merge.added);
        assertNull(merge.settings);

        BackupCodec.RestoreResult replace = BackupCodec.replace(new ArrayList<Profile>(), data);
        assertEquals(1, replace.profiles.size());
        assertNull(replace.settings);
    }

    @Test
    public void legacyPlainArrayAndSingleProfileAreSupported() throws Exception {
        Profile p = xrayProfile("arr-1", "Array Node");
        String arrayJson = "[" + p.toJson().toString() + "]";
        BackupCodec.BackupData arr = BackupCodec.parse(arrayJson);
        assertTrue(arr.legacy);
        assertEquals(1, arr.profiles.size());
        assertEquals("Array Node", arr.profiles.get(0).name);

        String singleJson = p.toJson().toString();
        BackupCodec.BackupData single = BackupCodec.parse(singleJson);
        assertTrue(single.legacy);
        assertEquals(1, single.profiles.size());
        assertEquals("arr-1", single.profiles.get(0).id);
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsGarbageBackup() {
        BackupCodec.parse("{\"hello\":\"world\"}");
    }

    @Test
    public void settingsJsonRoundTrip() {
        GlobalSettings original = settings();
        GlobalSettings copy = GlobalSettings.fromJson(original.toJson());
        assertEquals(original.defaultMtu, copy.defaultMtu);
        assertEquals(original.defaultDns, copy.defaultDns);
        assertEquals(original.globalDnsPrimary, copy.globalDnsPrimary);
        assertEquals(original.globalDnsSecondary, copy.globalDnsSecondary);
        assertEquals(original.applyGlobalDns, copy.applyGlobalDns);
        assertEquals(original.connectionMode, copy.connectionMode);
        assertEquals(original.proxySocksPort, copy.proxySocksPort);
        assertEquals(original.proxyHttpPort, copy.proxyHttpPort);
        assertEquals(original.proxyLocalhostOnly, copy.proxyLocalhostOnly);
    }
}
