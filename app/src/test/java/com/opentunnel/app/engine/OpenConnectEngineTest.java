package com.opentunnel.app.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

import com.opentunnel.app.engine.OpenConnectConfig;
import com.opentunnel.app.model.Profile;

import org.infradead.libopenconnect.LibOpenConnect;
import org.junit.Test;

public class OpenConnectEngineTest {

    private static Profile ocProfile() {
        Profile p = new Profile();
        p.protocol = Profile.Protocol.OPENCONNECT;
        p.name = "Corp";
        p.server = "vpn.example.com";
        p.port = 443;
        p.username = "alice";
        p.password = "s3cret";
        return p;
    }

    @Test
    public void buildServerUrlHandlesHostsPortsAndFullUrls() {
        Profile p = ocProfile();
        assertEquals("https://vpn.example.com:443", OpenConnectConfig.buildServerUrl(p));

        p.port = 0;
        assertEquals("https://vpn.example.com", OpenConnectConfig.buildServerUrl(p));

        p.server = "https://gw.example.org/group";
        p.port = 443;
        assertEquals("https://gw.example.org/group", OpenConnectConfig.buildServerUrl(p));

        p.server = "gw.example.org:8443";
        p.port = 8080;
        assertEquals("https://gw.example.org:8443", OpenConnectConfig.buildServerUrl(p));

        p.server = "";
        assertEquals("", OpenConnectConfig.buildServerUrl(p));
    }

    @Test
    public void fillsUsernameAndPasswordFields() {
        LibOpenConnect.AuthForm form = new LibOpenConnect.AuthForm();
        LibOpenConnect.FormOpt user = new LibOpenConnect.FormOpt();
        user.type = LibOpenConnect.OC_FORM_OPT_TEXT;
        user.name = "username";
        user.label = "Username";
        form.opts.add(user);

        LibOpenConnect.FormOpt pass = new LibOpenConnect.FormOpt();
        pass.type = LibOpenConnect.OC_FORM_OPT_PASSWORD;
        pass.name = "password";
        pass.label = "Password";
        form.opts.add(pass);

        int r = OpenConnectConfig.fillAuthForm(form, ocProfile());
        assertEquals(LibOpenConnect.OC_FORM_RESULT_OK, r);
        assertEquals("alice", user.value);
        assertEquals("s3cret", pass.value);
    }

    @Test
    public void missingPasswordReturnsCancelledInsteadOfInventingOne() {
        Profile p = ocProfile();
        p.password = "";
        LibOpenConnect.AuthForm form = new LibOpenConnect.AuthForm();
        LibOpenConnect.FormOpt user = new LibOpenConnect.FormOpt();
        user.type = LibOpenConnect.OC_FORM_OPT_TEXT;
        user.name = "username";
        form.opts.add(user);
        LibOpenConnect.FormOpt pass = new LibOpenConnect.FormOpt();
        pass.type = LibOpenConnect.OC_FORM_OPT_PASSWORD;
        pass.name = "password";
        form.opts.add(pass);

        int r = OpenConnectConfig.fillAuthForm(form, p);
        assertEquals(LibOpenConnect.OC_FORM_RESULT_CANCELLED, r);
        assertEquals("alice", user.value);
    }

    @Test
    public void authgroupMatchesProfileGroupAndRequestsNewGroup() {
        Profile p = ocProfile();
        p.group = "Engineering";
        LibOpenConnect.AuthForm form = new LibOpenConnect.AuthForm();
        LibOpenConnect.FormOpt ag = new LibOpenConnect.FormOpt();
        ag.type = LibOpenConnect.OC_FORM_OPT_SELECT;
        ag.name = "group_list";
        LibOpenConnect.FormChoice c0 = new LibOpenConnect.FormChoice();
        c0.name = "Default";
        c0.label = "Default";
        LibOpenConnect.FormChoice c1 = new LibOpenConnect.FormChoice();
        c1.name = "Engineering";
        c1.label = "Engineering";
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
        assertEquals("Engineering", ag.value);

        // Already on the requested group -> OK, no NEWGROUP loop
        form.authgroupSelection = 1;
        int r2 = OpenConnectConfig.fillAuthForm(form, p);
        assertEquals(LibOpenConnect.OC_FORM_RESULT_OK, r2);
    }

    @Test
    public void ignoresFieldsFlaggedIgnore() {
        LibOpenConnect.AuthForm form = new LibOpenConnect.AuthForm();
        LibOpenConnect.FormOpt ignored = new LibOpenConnect.FormOpt();
        ignored.type = LibOpenConnect.OC_FORM_OPT_TEXT;
        ignored.name = "banner_text";
        ignored.flags = LibOpenConnect.OC_FORM_OPT_IGNORE;
        form.opts.add(ignored);

        int r = OpenConnectConfig.fillAuthForm(form, ocProfile());
        assertEquals(LibOpenConnect.OC_FORM_RESULT_OK, r);
        assertEquals(null, ignored.value);
    }

    @Test
    public void emptyFormIsOkAndNullFormCancelled() {
        LibOpenConnect.AuthForm form = new LibOpenConnect.AuthForm();
        assertEquals(LibOpenConnect.OC_FORM_RESULT_OK, OpenConnectConfig.fillAuthForm(form, ocProfile()));
        assertEquals(LibOpenConnect.OC_FORM_RESULT_CANCELLED, OpenConnectConfig.fillAuthForm(null, ocProfile()));
        assertNotNull(form);
    }

    @Test
    public void netUtilsPrefixConversion() {
        assertEquals(24, NetUtils.ipv4PrefixFromMask("255.255.255.0"));
        assertEquals(32, NetUtils.ipv4PrefixFromMask("255.255.255.255"));
        assertEquals(0, NetUtils.ipv4PrefixFromMask("0.0.0.0"));
        assertEquals(8, NetUtils.ipv4PrefixFromMask("255.0.0.0"));
        assertEquals(-1, NetUtils.ipv4PrefixFromMask("255.0.255.0"));
        assertEquals(-1, NetUtils.ipv4PrefixFromMask("not-a-mask"));
        assertEquals("10.8.0.0", NetUtils.normalizeIpv4Network("10.8.0.2", 24));
        assertEquals("10.8.0.2", NetUtils.normalizeIpv4Network("10.8.0.2", 32));
        assertEquals("203.0.113.5", NetUtils.splitHostPort("203.0.113.5:443")[0]);
        assertEquals("443", NetUtils.splitHostPort("203.0.113.5:443")[1]);
        assertEquals("fd00::1", NetUtils.splitHostPort("[fd00::1]:8443")[0]);
        assertEquals("8443", NetUtils.splitHostPort("[fd00::1]:8443")[1]);
    }
}
