package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.opentunnel.app.model.Profile;

import org.infradead.libopenconnect.LibOpenConnect;
import org.junit.Test;

import java.util.Properties;

public class OpenConnectSshAdvancedTest {

    @Test
    public void openConnectProtocolFlavourNormalisation() {
        assertEquals("anyconnect", OpenConnectConfig.normalizeProtocolFlavor(null));
        assertEquals("anyconnect", OpenConnectConfig.normalizeProtocolFlavor(""));
        assertEquals("anyconnect", OpenConnectConfig.normalizeProtocolFlavor("Cisco AnyConnect"));
        assertEquals("gp", OpenConnectConfig.normalizeProtocolFlavor("GlobalProtect"));
        assertEquals("pulse", OpenConnectConfig.normalizeProtocolFlavor("Pulse Secure"));
        assertEquals("f5", OpenConnectConfig.normalizeProtocolFlavor("F5 BIG-IP"));
        assertEquals("fortinet", OpenConnectConfig.normalizeProtocolFlavor("Fortinet"));
        assertEquals("array", OpenConnectConfig.normalizeProtocolFlavor("Array Networks"));
        assertEquals("nc", OpenConnectConfig.normalizeProtocolFlavor("Network Connect"));
        assertEquals("anyconnect", OpenConnectConfig.normalizeProtocolFlavor("bogus"));
    }

    @Test
    public void openConnectCertPinNormalisationAndMatch() {
        String hex = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12";
        String colon = "AB:12:CD:34:EF:56:AB:12:CD:34:EF:56:AB:12:CD:34:EF:56:AB:12:CD:34:EF:56:AB:12:CD:34:EF:56:AB:12";
        assertEquals(hex, OpenConnectConfig.normalizeCertPin(colon));
        assertTrue(OpenConnectConfig.certPinMatches(colon, colon));
        assertTrue(OpenConnectConfig.certPinMatches(hex, colon.toUpperCase()));
        assertFalse(OpenConnectConfig.certPinMatches(hex, "00:00:00"));
        assertFalse(OpenConnectConfig.certPinMatches("", colon));
    }

    @Test
    public void openConnectAuthGroupFieldUsedWhenGroupEmpty() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENCONNECT;
        p.username = "alice";
        p.password = "pw";
        p.ocAuthGroup = "CorpVPN";

        LibOpenConnect.AuthForm form = new LibOpenConnect.AuthForm();
        LibOpenConnect.FormOpt ag = new LibOpenConnect.FormOpt();
        ag.type = LibOpenConnect.OC_FORM_OPT_SELECT;
        ag.name = "group_list";
        LibOpenConnect.FormChoice c0 = new LibOpenConnect.FormChoice();
        c0.name = "Default";
        c0.label = "Default";
        LibOpenConnect.FormChoice c1 = new LibOpenConnect.FormChoice();
        c1.name = "CorpVPN";
        c1.label = "CorpVPN";
        ag.choices.add(c0);
        ag.choices.add(c1);
        form.authgroupOpt = ag;
        form.authgroupSelection = 0;
        form.opts.add(ag);
        LibOpenConnect.FormOpt pass = new LibOpenConnect.FormOpt();
        pass.type = LibOpenConnect.OC_FORM_OPT_PASSWORD;
        pass.name = "password";
        form.opts.add(pass);

        int r = OpenConnectConfig.fillAuthForm(form, p);
        assertEquals(LibOpenConnect.OC_FORM_RESULT_NEWGROUP, r);
        assertEquals("CorpVPN", ag.value);
    }

    @Test
    public void openConnectAdvancedFieldsRoundTrip() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENCONNECT;
        p.ocProtocol = "gp";
        p.ocAuthGroup = "Engineering";
        p.ocUserAgent = "MyUA/1.0";
        p.ocCertPin = "AA:BB:CC";
        p.sstpIgnoreCert = true;
        Profile q = Profile.fromJson(p.toJson());
        assertEquals("gp", q.ocProtocol);
        assertEquals("Engineering", q.ocAuthGroup);
        assertEquals("MyUA/1.0", q.ocUserAgent);
        assertEquals("AA:BB:CC", q.ocCertPin);
        assertTrue(q.sstpIgnoreCert);
    }

    @Test
    public void sshCompressionSetsJSchConfigKeys() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.SSH;
        p.sshCompression = false;
        Properties cfg = SshTunnelManager.applyAdvancedSessionConfig(p, new Properties());
        assertFalse(cfg.containsKey("compression.s2c"));

        p.sshCompression = true;
        cfg = SshTunnelManager.applyAdvancedSessionConfig(p, new Properties());
        assertEquals("zlib,none", cfg.getProperty("compression.s2c"));
        assertEquals("zlib,none", cfg.getProperty("compression.c2s"));
        assertTrue(SshTunnelManager.compressionEnabled(p));
    }

    @Test
    public void sshHostKeyPinAcceptsHexAndBase64Sha256() {
        // HostKey.getKey() is base64 of the SSH wire key blob; "AAAAB3NzaC1yc2E=" decodes to known bytes.
        String b64Key = "AAAAB3NzaC1yc2EAAAADAQABAAAAgQ==";
        String hex = SshTunnelManager.hostKeySha256Hex(b64Key);
        assertEquals(64, hex.length());
        assertTrue(SshTunnelManager.hostKeyMatchesPin(hex, b64Key));
        assertTrue(SshTunnelManager.hostKeyMatchesPin(hex.toUpperCase(), b64Key));
        // colon separated hex
        StringBuilder colon = new StringBuilder();
        for (int i = 0; i < hex.length(); i += 2) {
            if (colon.length() > 0) colon.append(':');
            colon.append(hex, i, i + 2);
        }
        assertTrue(SshTunnelManager.hostKeyMatchesPin(colon.toString(), b64Key));
        String wrong = "0000000000000000000000000000000000000000000000000000000000000000";
        assertFalse(SshTunnelManager.hostKeyMatchesPin(wrong, b64Key));
        // empty pin = accept
        assertTrue(SshTunnelManager.hostKeyMatchesPin("", b64Key));
    }
}
