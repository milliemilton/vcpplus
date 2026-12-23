package com.opentunnel.app.ui;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.security.KeyChain;
import android.security.KeyChainAliasCallback;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.RadioGroup;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import com.opentunnel.app.R;
import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.engine.OpenConnectConfig;
import com.opentunnel.app.engine.OpenVpnConfigRewriter;
import com.opentunnel.app.engine.OpenVpnObfs;
import com.opentunnel.app.model.Profile;
import com.opentunnel.app.parsing.WgConfParser;
import com.opentunnel.app.parsing.XrayUriParser;
import com.opentunnel.app.parsing.XrayUriParser;
import com.opentunnel.app.util.EdgeToEdgeHelper;
import com.opentunnel.app.util.Prefs;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.Principal;

public class ProfileEditorActivity extends AppCompatActivity {

    public static final String EXTRA_PROFILE_ID = "profileId";
    public static final String EXTRA_PROFILE_JSON = "profileJson";
    public static final String EXTRA_PROTOCOL = "protocol";

    private static final int REQ_PICK_IKEV2_CA = 9401;
    private static final int REQ_PICK_IKEV2_P12 = 9402;
    private static final int REQ_KC_INSTALL = 9403;
    private static final int REQ_PICK_SSH_KEY = 9404;

    private ProfileStore store;
    private Profile profile;
    private boolean isNewDraft = false;

    // Common
    private TextView tvProtocol;
    private EditText etName, etGroup, etServer, etPort;

    // Xray
    private View sectionXray;
    private EditText etXrayUri, etUuid, etPassword, etMethod, etAlterId, etFlow;
    private EditText etSni, etWsHost, etWsPath, etGrpc, etXhttpMode, etFp, etPbk, etSid, etSpx, etAlpn, etXrayJson;
    private RadioGroup rgXtype, rgNetwork, rgSecurity;

    // WG / AWG
    private View sectionWg, sectionAwg;
    private EditText etPrivateKey, etPublicKey, etPresharedKey, etAddress, etEndpoint, etAllowedIps, etKeepalive, etWgMtu, etListenPort, etWgReserved;
    private EditText etJc, etJmin, etJmax, etS1, etS2, etH1, etH2, etH3, etH4;

    // Phase 2 / SSTP
    private View sectionPhase2, sectionSstp, rowUsername, rowPassword;
    private TextView tvRawLabel;
    private EditText etUsername, etPhase2Password, etRawConfig;
    private CheckBox cbSstpIgnoreCert;
    private EditText etSstpCa, etSstpPpp, etSstpTls, etSstpSni;
    private TextView tvAdvSstp;
    private View panelAdvSstp;

    // OpenVPN obfuscation / transport / advanced
    private View sectionOvpnMain, sectionOvpnObfs, panelOvpnXor, panelOvpnObfs, panelOvpnObfs4Extra;
    private RadioGroup rgOvpnObfs, rgOvpnScramble, rgOvpnProto;
    private EditText etOvpnObfsPassword, etOvpnObfsRemote, etOvpnObfsPort, etOvpnObfsIat, etOvpnObfsCert;
    private TextView tvOvpnObfsNote, tvAdvOvpn, tvOvpnCipher, tvOvpnAuth, tvOvpnTlsMin, tvOvpnCompress;
    private View panelAdvOvpn;
    private EditText etOvpnMssfix, etOvpnPing, etOvpnPingRestart, etOvpnCustom;
    private CheckBox cbOvpnRemoteCert, cbOvpnRedirect, cbOvpnBlockIpv6;
    private String ovpnCipher = "", ovpnAuth = "", ovpnTlsMin = "", ovpnCompress = "";
    private static final String KEEP = "<keep config>";
    private static final String[] OVPN_CIPHERS = {KEEP, "AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305", "AES-256-CBC", "AES-128-CBC"};
    private static final String[] OVPN_AUTHS = {KEEP, "SHA256", "SHA512", "SHA1"};
    private static final String[] OVPN_TLSMIN = {KEEP, "1.3", "1.2", "1.0"};
    private static final String[] OVPN_COMPRESS = {KEEP, "None", "lz4-v2", "lzo"};

    // Xray / Shadowsocks advanced
    private TextView tvAdvXray, tvAdvSs;
    private View panelAdvXray, panelAdvSs;
    private CheckBox cbXrayAllowInsecure, cbXrayMux, cbXrayFragment;
    private EditText etXrayMuxConcurrency, etXrayFragmentPackets, etXrayFragmentLength, etXrayFragmentInterval;
    private CheckBox cbSsMux, cbSsFragment;
    private EditText etSsMuxConcurrency, etSsFragmentPackets, etSsFragmentLength, etSsFragmentInterval;

    // OpenConnect advanced
    private View sectionOpenConnectAdv, panelAdvOpenConnect;
    private TextView tvAdvOpenConnect, tvOcProtocol;
    private EditText etOcAuthGroup, etOcUserAgent, etOcCertPin;
    private CheckBox cbOcIgnoreCert, cbOcXmlPost;
    private String ocProtocol = "anyconnect";
    private static final String[] OC_PROTOCOLS = {"anyconnect", "nc", "gp", "pulse", "f5", "fortinet", "array"};

    // IKEv2 advanced
    private View sectionIkev2Adv, panelAdvIkev2;
    private TextView tvAdvIkev2;
    private EditText etIkev2LocalId, etIkev2RemoteId, etIkev2ExcludedSubnets, etIkev2Mtu;
    private EditText etIkev2Port, etIkev2IkeProposal, etIkev2EspProposal; 

    // SSH advanced
    private TextView tvAdvSsh;
    private View panelAdvSsh;
    private CheckBox cbSshCompression;
    private EditText etSshHostKeyPin; 

    // Shadowsocks
    private View sectionSs;
    private TextView tvSsMethod;
    private EditText etSsPassword, etSsPlugin, etSsPluginOpts;
    private CheckBox cbSsShowPassword;
    private String ssMethod = "aes-256-gcm";
    private static final String[] SS_CIPHERS = {
            "2022-blake3-aes-256-gcm", "2022-blake3-aes-128-gcm", "2022-blake3-chacha20-poly1305",
            "aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305"
    };

    // SSH tunnel
    private View sectionSsh;
    private EditText etSshPrivateKey, etSshKeyPassphrase, etSshKeepalive, etSshSocksPort;
    private View btnAwgRandomize;

    // OpenConnect legacy TLS
    private View sectionOpenConnectExtra;
    private CheckBox cbOpenConnectLegacyTls;

    // IKEv2 certificate auth
    private View sectionIkev2Cert, panelIkev2Cert;
    private RadioGroup rgIkev2Auth;
    private EditText etIkev2Ca, etIkev2ClientPass, etIkev2ClientAlias;
    private TextView tvIkev2ClientCertInfo;
    private String ikev2ClientCertB64 = "";
    private String ikev2ClientCertName = "";

    // Common options
    private CheckBox cbSetMtu, cbSetRetry, cbObfuscation, cbRetryError, cbAutoReconnect;
    private EditText etTunnelMtu, etRetrySeconds, etProxyAddress, etProxyPort, etDns;
    private RadioGroup rgProxy;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        com.opentunnel.app.util.ThemeManager.applyTheme(this);
        super.onCreate(savedInstanceState);
        EdgeToEdgeHelper.enable(this);
        setContentView(R.layout.activity_profile_editor);
        store = ProfileStore.get(this);

        View root = findViewById(R.id.editor_root);
        EdgeToEdgeHelper.Padding rootPad = new EdgeToEdgeHelper.Padding(root,
                EdgeToEdgeHelper.EDGE_LEFT | EdgeToEdgeHelper.EDGE_RIGHT | EdgeToEdgeHelper.EDGE_BOTTOM, true);
        EdgeToEdgeHelper.Toolbar toolbar = new EdgeToEdgeHelper.Toolbar(findViewById(R.id.editor_toolbar), false);
        EdgeToEdgeHelper.listen(root, (top, bottom, left, right, imeBottom) -> {
            rootPad.apply(top, bottom, left, right, imeBottom);
            toolbar.apply(top, left, right);
        });

        profile = loadProfile();
        if (profile == null) {
            finish();
            return;
        }
        bindViews();
        applySections();
        populateFields();
        setupListeners();
        setupSsListeners();
    }

    private Profile loadProfile() {
        String id = getIntent().getStringExtra(EXTRA_PROFILE_ID);
        if (id != null) {
            Profile p = store.get(id);
            if (p != null) return p;
            return null;
        }
        String json = getIntent().getStringExtra(EXTRA_PROFILE_JSON);
        if (json != null && !json.isEmpty()) {
            isNewDraft = true;
            try {
                return Profile.fromJson(new org.json.JSONObject(json));
            } catch (Exception e) {
                Toast.makeText(this, "Invalid profile data", Toast.LENGTH_SHORT).show();
                return null;
            }
        }
        String protoName = getIntent().getStringExtra(EXTRA_PROTOCOL);
        if (protoName != null) {
            isNewDraft = true;
            Profile p = new Profile();
            p.protocol = Profile.Protocol.fromKey(protoName);
            p.tunnelMtu = Prefs.defaultMtu(this);
            p.wgMtu = Prefs.defaultMtu(this);
            return p;
        }
        return null;
    }

    private void bindViews() {
        tvProtocol = findViewById(R.id.tv_protocol);
        etName = findViewById(R.id.et_name);
        etGroup = findViewById(R.id.et_group);
        etServer = findViewById(R.id.et_server);
        etPort = findViewById(R.id.et_port);

        sectionSs = findViewById(R.id.section_ss);
        tvSsMethod = findViewById(R.id.tv_ss_method);
        etSsPassword = findViewById(R.id.et_ss_password);
        etSsPlugin = findViewById(R.id.et_ss_plugin);
        etSsPluginOpts = findViewById(R.id.et_ss_plugin_opts);
        cbSsShowPassword = findViewById(R.id.cb_ss_show_password);

        sectionXray = findViewById(R.id.section_xray);
        etXrayUri = findViewById(R.id.et_xray_uri);
        rgXtype = findViewById(R.id.rg_xtype);
        etUuid = findViewById(R.id.et_uuid);
        etPassword = findViewById(R.id.et_password);
        etMethod = findViewById(R.id.et_method);
        etAlterId = findViewById(R.id.et_alter_id);
        etFlow = findViewById(R.id.et_flow);
        rgNetwork = findViewById(R.id.rg_network);
        rgSecurity = findViewById(R.id.rg_security);
        etSni = findViewById(R.id.et_sni);
        etWsHost = findViewById(R.id.et_ws_host);
        etWsPath = findViewById(R.id.et_ws_path);
        etGrpc = findViewById(R.id.et_grpc);
        etXhttpMode = findViewById(R.id.et_xhttp_mode);
        etFp = findViewById(R.id.et_fp);
        etPbk = findViewById(R.id.et_pbk);
        etSid = findViewById(R.id.et_sid);
        etSpx = findViewById(R.id.et_spx);
        etAlpn = findViewById(R.id.et_alpn);
        etXrayJson = findViewById(R.id.et_xray_json);

        sectionWg = findViewById(R.id.section_wg);
        etPrivateKey = findViewById(R.id.et_private_key);
        etPublicKey = findViewById(R.id.et_public_key);
        etPresharedKey = findViewById(R.id.et_preshared_key);
        etAddress = findViewById(R.id.et_address);
        etEndpoint = findViewById(R.id.et_endpoint);
        etAllowedIps = findViewById(R.id.et_allowed_ips);
        etKeepalive = findViewById(R.id.et_keepalive);
        etWgMtu = findViewById(R.id.et_wg_mtu);
        etListenPort = findViewById(R.id.et_listen_port);
        etWgReserved = findViewById(R.id.et_wg_reserved);
        btnAwgRandomize = findViewById(R.id.btn_awg_randomize);

        sectionAwg = findViewById(R.id.section_awg_params);
        etJc = findViewById(R.id.et_jc);
        etJmin = findViewById(R.id.et_jmin);
        etJmax = findViewById(R.id.et_jmax);
        etS1 = findViewById(R.id.et_s1);
        etS2 = findViewById(R.id.et_s2);
        etH1 = findViewById(R.id.et_h1);
        etH2 = findViewById(R.id.et_h2);
        etH3 = findViewById(R.id.et_h3);
        etH4 = findViewById(R.id.et_h4);

        sectionPhase2 = findViewById(R.id.section_phase2);
        rowUsername = findViewById(R.id.row_username);
        rowPassword = findViewById(R.id.row_password);
        tvRawLabel = findViewById(R.id.tv_raw_label);
        etUsername = findViewById(R.id.et_username);
        etPhase2Password = findViewById(R.id.et_phase2_password);
        etRawConfig = findViewById(R.id.et_raw_config);
        sectionSstp = findViewById(R.id.section_sstp);
        cbSstpIgnoreCert = findViewById(R.id.cb_sstp_ignore_cert);
        etSstpCa = findViewById(R.id.et_sstp_ca);
        etSstpPpp = findViewById(R.id.et_sstp_ppp);
        etSstpTls = findViewById(R.id.et_sstp_tls);
        etSstpSni = findViewById(R.id.et_sstp_sni);
        tvAdvSstp = findViewById(R.id.tv_adv_sstp);
        panelAdvSstp = findViewById(R.id.panel_adv_sstp);

        sectionOvpnMain = findViewById(R.id.section_ovpn_main);
        rgOvpnProto = findViewById(R.id.rg_ovpn_proto);
        tvAdvOvpn = findViewById(R.id.tv_adv_ovpn);
        panelAdvOvpn = findViewById(R.id.panel_adv_ovpn);
        tvOvpnCipher = findViewById(R.id.tv_ovpn_cipher);
        tvOvpnAuth = findViewById(R.id.tv_ovpn_auth);
        tvOvpnTlsMin = findViewById(R.id.tv_ovpn_tlsmin);
        tvOvpnCompress = findViewById(R.id.tv_ovpn_compress);
        etOvpnMssfix = findViewById(R.id.et_ovpn_mssfix);
        etOvpnPing = findViewById(R.id.et_ovpn_ping);
        etOvpnPingRestart = findViewById(R.id.et_ovpn_ping_restart);
        etOvpnCustom = findViewById(R.id.et_ovpn_custom);
        cbOvpnRemoteCert = findViewById(R.id.cb_ovpn_remote_cert);
        cbOvpnRedirect = findViewById(R.id.cb_ovpn_redirect);
        cbOvpnBlockIpv6 = findViewById(R.id.cb_ovpn_block_ipv6);

        sectionOvpnObfs = findViewById(R.id.section_ovpn_obfs);
        panelOvpnXor = findViewById(R.id.panel_ovpn_xor);
        panelOvpnObfs = findViewById(R.id.panel_ovpn_obfs);
        panelOvpnObfs4Extra = findViewById(R.id.panel_ovpn_obfs4_extra);
        tvOvpnObfsNote = findViewById(R.id.tv_ovpn_obfs_note);
        rgOvpnObfs = findViewById(R.id.rg_ovpn_obfs);
        rgOvpnScramble = findViewById(R.id.rg_ovpn_scramble);
        etOvpnObfsPassword = findViewById(R.id.et_ovpn_obfs_password);
        etOvpnObfsRemote = findViewById(R.id.et_ovpn_obfs_remote);
        etOvpnObfsPort = findViewById(R.id.et_ovpn_obfs_port);
        etOvpnObfsIat = findViewById(R.id.et_ovpn_obfs_iat);
        etOvpnObfsCert = findViewById(R.id.et_ovpn_obfs_cert);

        tvAdvXray = findViewById(R.id.tv_adv_xray);
        panelAdvXray = findViewById(R.id.panel_adv_xray);
        cbXrayAllowInsecure = findViewById(R.id.cb_xray_allow_insecure);
        cbXrayMux = findViewById(R.id.cb_xray_mux);
        etXrayMuxConcurrency = findViewById(R.id.et_xray_mux_concurrency);
        cbXrayFragment = findViewById(R.id.cb_xray_fragment);
        etXrayFragmentPackets = findViewById(R.id.et_xray_fragment_packets);
        etXrayFragmentLength = findViewById(R.id.et_xray_fragment_length);
        etXrayFragmentInterval = findViewById(R.id.et_xray_fragment_interval);

        tvAdvSs = findViewById(R.id.tv_adv_ss);
        panelAdvSs = findViewById(R.id.panel_adv_ss);
        cbSsMux = findViewById(R.id.cb_ss_mux);
        etSsMuxConcurrency = findViewById(R.id.et_ss_mux_concurrency);
        cbSsFragment = findViewById(R.id.cb_ss_fragment);
        etSsFragmentPackets = findViewById(R.id.et_ss_fragment_packets);
        etSsFragmentLength = findViewById(R.id.et_ss_fragment_length);
        etSsFragmentInterval = findViewById(R.id.et_ss_fragment_interval);

        sectionOpenConnectAdv = findViewById(R.id.section_openconnect_adv);
        tvAdvOpenConnect = findViewById(R.id.tv_adv_openconnect);
        panelAdvOpenConnect = findViewById(R.id.panel_adv_openconnect);
        tvOcProtocol = findViewById(R.id.tv_oc_protocol);
        etOcAuthGroup = findViewById(R.id.et_oc_auth_group);
        etOcUserAgent = findViewById(R.id.et_oc_user_agent);
        etOcCertPin = findViewById(R.id.et_oc_cert_pin);
        cbOcIgnoreCert = findViewById(R.id.cb_oc_ignore_cert);
        cbOcXmlPost = findViewById(R.id.cb_oc_xml_post);

        sectionIkev2Adv = findViewById(R.id.section_ikev2_adv);
        tvAdvIkev2 = findViewById(R.id.tv_adv_ikev2);
        panelAdvIkev2 = findViewById(R.id.panel_adv_ikev2);
        etIkev2LocalId = findViewById(R.id.et_ikev2_local_id);
        etIkev2RemoteId = findViewById(R.id.et_ikev2_remote_id);
        etIkev2ExcludedSubnets = findViewById(R.id.et_ikev2_excluded_subnets);
        etIkev2Mtu = findViewById(R.id.et_ikev2_mtu);
        etIkev2Port = findViewById(R.id.et_ikev2_port);
        etIkev2IkeProposal = findViewById(R.id.et_ikev2_ike_proposal);
        etIkev2EspProposal = findViewById(R.id.et_ikev2_esp_proposal);

        tvAdvSsh = findViewById(R.id.tv_adv_ssh);
        panelAdvSsh = findViewById(R.id.panel_adv_ssh);
        cbSshCompression = findViewById(R.id.cb_ssh_compression);
        etSshHostKeyPin = findViewById(R.id.et_ssh_host_key_pin);

        sectionSsh = findViewById(R.id.section_ssh);
        etSshPrivateKey = findViewById(R.id.et_ssh_private_key);
        etSshKeyPassphrase = findViewById(R.id.et_ssh_key_passphrase);
        etSshKeepalive = findViewById(R.id.et_ssh_keepalive);
        etSshSocksPort = findViewById(R.id.et_ssh_socks_port);

        sectionOpenConnectExtra = findViewById(R.id.section_openconnect_extra);
        cbOpenConnectLegacyTls = findViewById(R.id.cb_openconnect_legacy_tls);

        sectionIkev2Cert = findViewById(R.id.section_ikev2_cert);
        panelIkev2Cert = findViewById(R.id.panel_ikev2_cert);
        rgIkev2Auth = findViewById(R.id.rg_ikev2_auth);
        etIkev2Ca = findViewById(R.id.et_ikev2_ca);
        etIkev2ClientPass = findViewById(R.id.et_ikev2_client_pass);
        etIkev2ClientAlias = findViewById(R.id.et_ikev2_client_alias);
        tvIkev2ClientCertInfo = findViewById(R.id.tv_ikev2_client_cert_info);

        cbSetMtu = findViewById(R.id.cb_set_mtu);
        etTunnelMtu = findViewById(R.id.et_tunnel_mtu);
        cbSetRetry = findViewById(R.id.cb_set_retry);
        etRetrySeconds = findViewById(R.id.et_retry_seconds);
        cbObfuscation = findViewById(R.id.cb_obfuscation);
        cbRetryError = findViewById(R.id.cb_retry_error);
        rgProxy = findViewById(R.id.rg_proxy);
        etProxyAddress = findViewById(R.id.et_proxy_address);
        etProxyPort = findViewById(R.id.et_proxy_port);
        cbAutoReconnect = findViewById(R.id.cb_auto_reconnect);
        etDns = findViewById(R.id.et_dns);
    }

    private void applySections() {
        Profile.Protocol proto = profile.protocol;
        tvProtocol.setText(proto.title.toUpperCase() + " PROFILE");

        sectionXray.setVisibility(proto == Profile.Protocol.XRAY ? View.VISIBLE : View.GONE);
        sectionSs.setVisibility(proto == Profile.Protocol.SHADOWSOCKS ? View.VISIBLE : View.GONE);
        sectionWg.setVisibility((proto == Profile.Protocol.WIREGUARD || proto == Profile.Protocol.AMNEZIAWG) ? View.VISIBLE : View.GONE);
        sectionAwg.setVisibility(proto == Profile.Protocol.AMNEZIAWG ? View.VISIBLE : View.GONE);
        sectionPhase2.setVisibility(proto != Profile.Protocol.XRAY && proto != Profile.Protocol.WIREGUARD
                && proto != Profile.Protocol.AMNEZIAWG && proto != Profile.Protocol.SHADOWSOCKS ? View.VISIBLE : View.GONE);

        boolean showCreds = proto == Profile.Protocol.OPENCONNECT || proto == Profile.Protocol.IKEV2
                || proto == Profile.Protocol.SSTP || proto == Profile.Protocol.OPENVPN
                || proto == Profile.Protocol.SSH;
        if (proto == Profile.Protocol.IKEV2 && profile.isIkev2CertMode()) {
            showCreds = false; // Certificate / EAP-TLS uses certs instead of username/password
        }
        rowUsername.setVisibility(showCreds ? View.VISIBLE : View.GONE);
        rowPassword.setVisibility(showCreds ? View.VISIBLE : View.GONE);
        sectionSstp.setVisibility(proto == Profile.Protocol.SSTP ? View.VISIBLE : View.GONE);

        sectionSsh.setVisibility(proto == Profile.Protocol.SSH ? View.VISIBLE : View.GONE);
        sectionOpenConnectExtra.setVisibility(proto == Profile.Protocol.OPENCONNECT ? View.VISIBLE : View.GONE);
        sectionOvpnMain.setVisibility(proto == Profile.Protocol.OPENVPN ? View.VISIBLE : View.GONE);
        sectionOvpnObfs.setVisibility(proto == Profile.Protocol.OPENVPN ? View.VISIBLE : View.GONE);
        sectionOpenConnectAdv.setVisibility(proto == Profile.Protocol.OPENCONNECT ? View.VISIBLE : View.GONE);
        sectionIkev2Adv.setVisibility(proto == Profile.Protocol.IKEV2 ? View.VISIBLE : View.GONE);
        sectionIkev2Cert.setVisibility(proto == Profile.Protocol.IKEV2 ? View.VISIBLE : View.GONE);
        // Make the button-only OpenConnect info visible with its advanced section
        sectionOpenConnectExtra.setVisibility(proto == Profile.Protocol.OPENCONNECT ? View.VISIBLE : View.GONE);
        updateOvpnObfsPanels();
        updateIkev2CertPanel();

        boolean showRaw = proto == Profile.Protocol.OPENVPN || proto == Profile.Protocol.IKEV2;
        tvRawLabel.setVisibility(showRaw ? View.VISIBLE : View.GONE);
        etRawConfig.setVisibility(showRaw ? View.VISIBLE : View.GONE);
        if (proto == Profile.Protocol.OPENVPN) tvRawLabel.setText("OpenVPN config (.ovpn content)");
        else if (proto == Profile.Protocol.IKEV2) tvRawLabel.setText("IKEv2 config / notes (optional)");
    }

    private static String s(String v) {
        return v == null ? "" : v;
    }

    private void populateFields() {
        etName.setText(s(profile.name));
        etGroup.setText(s(profile.group));
        etServer.setText(s(profile.server));
        etPort.setText(profile.port > 0 ? String.valueOf(profile.port) : "");

        // Shadowsocks
        ssMethod = s(profile.method).trim().isEmpty() ? "aes-256-gcm" : profile.method.trim();
        tvSsMethod.setText(ssMethod);
        etSsPassword.setText(s(profile.password));
        etSsPlugin.setText(s(profile.ssPlugin));
        etSsPluginOpts.setText(s(profile.ssPluginOpts));

        // Xray
        etXrayUri.setText(s(profile.xrayUri));
        checkRadio(rgXtype, "vmess".equalsIgnoreCase(profile.xrayType) ? R.id.rb_vmess
                : "trojan".equalsIgnoreCase(profile.xrayType) ? R.id.rb_trojan
                : "ss".equalsIgnoreCase(profile.xrayType) ? R.id.rb_ss : R.id.rb_vless);
        etUuid.setText(s(profile.uuid));
        etPassword.setText(s(profile.password));
        etMethod.setText(s(profile.method));
        etAlterId.setText(s(profile.alterId));
        etFlow.setText(s(profile.flow));
        String net = s(profile.network).toLowerCase();
        checkRadio(rgNetwork, "ws".equals(net) ? R.id.rb_net_ws : "grpc".equals(net) ? R.id.rb_net_grpc
                : "xhttp".equals(net) ? R.id.rb_net_xhttp : "kcp".equals(net) ? R.id.rb_net_kcp : "h2".equals(net) ? R.id.rb_net_h2 : R.id.rb_net_tcp);
        String sec = s(profile.security).toLowerCase();
        checkRadio(rgSecurity, "tls".equals(sec) ? R.id.rb_sec_tls : "reality".equals(sec) ? R.id.rb_sec_reality : R.id.rb_sec_none);
        etSni.setText(s(profile.sni));
        etWsHost.setText(s(profile.wsHost));
        etWsPath.setText(s(profile.wsPath));
        etGrpc.setText(s(profile.grpcServiceName));
        etXhttpMode.setText(s(profile.xhttpMode));
        etFp.setText(s(profile.fingerprint));
        etPbk.setText(s(profile.realityPublicKey));
        etSid.setText(s(profile.realityShortId));
        etSpx.setText(s(profile.spiderX));
        etAlpn.setText(s(profile.alpn));
        etXrayJson.setText(s(profile.xrayJson));

        // WG / AWG
        etPrivateKey.setText(s(profile.privateKey));
        etPublicKey.setText(s(profile.publicKey));
        etPresharedKey.setText(s(profile.presharedKey));
        etAddress.setText(s(profile.address));
        etEndpoint.setText(s(profile.endpoint));
        etAllowedIps.setText(s(profile.allowedIps));
        etKeepalive.setText(s(profile.keepalive));
        etWgMtu.setText(s(profile.wgMtu));
        etListenPort.setText(s(profile.listenPort));
        etWgReserved.setText(s(profile.wgReserved));
        etJc.setText(s(profile.jc));
        etJmin.setText(s(profile.jmin));
        etJmax.setText(s(profile.jmax));
        etS1.setText(s(profile.s1));
        etS2.setText(s(profile.s2));
        etH1.setText(s(profile.h1));
        etH2.setText(s(profile.h2));
        etH3.setText(s(profile.h3));
        etH4.setText(s(profile.h4));

        // Phase 2
        etUsername.setText(s(profile.username));
        etPhase2Password.setText(s(profile.password));
        etRawConfig.setText(s(profile.rawConfig));
        cbSstpIgnoreCert.setChecked(profile.sstpIgnoreCert);
        etSstpCa.setText(s(profile.sstpCa));
        etSstpPpp.setText(s(profile.sstpPpp));
        etSstpTls.setText(s(profile.sstpTls));
        etSstpSni.setText(s(profile.sni));

        // OpenVPN obfuscation (parse scramble / obfs metadata from raw config on first load)
        if (profile.protocol == Profile.Protocol.OPENVPN && OpenVpnObfs.mode(profile).equals(OpenVpnObfs.MODE_NONE)
                && profile.rawConfig != null && !profile.rawConfig.isEmpty()) {
            OpenVpnObfs.applyFromConfigText(profile.rawConfig, profile);
        }
        String obfsMode = OpenVpnObfs.mode(profile);
        checkRadio(rgOvpnObfs,
                OpenVpnObfs.MODE_XOR.equals(obfsMode) ? R.id.rb_ovpn_obfs_xor
                        : OpenVpnObfs.MODE_OBFS3.equals(obfsMode) ? R.id.rb_ovpn_obfs_obfs3
                        : OpenVpnObfs.MODE_OBFS4.equals(obfsMode) ? R.id.rb_ovpn_obfs_obfs4
                        : R.id.rb_ovpn_obfs_none);
        String scrMethod = OpenVpnObfs.scrambleMethod(profile);
        checkRadio(rgOvpnScramble,
                OpenVpnObfs.SCRAMBLE_REVERSE.equals(scrMethod) ? R.id.rb_scramble_reverse
                        : OpenVpnObfs.SCRAMBLE_XORMASK.equals(scrMethod) ? R.id.rb_scramble_xormask
                        : OpenVpnObfs.SCRAMBLE_XORPTRPOS.equals(scrMethod) ? R.id.rb_scramble_xorptrpos
                        : R.id.rb_scramble_obfuscate);
        etOvpnObfsPassword.setText(s(profile.ovpnObfsPassword));
        etOvpnObfsRemote.setText(s(profile.ovpnObfsRemote));
        etOvpnObfsPort.setText(s(profile.ovpnObfsPort));
        etOvpnObfsIat.setText(s(profile.ovpnObfsIatMode).isEmpty() ? "0" : profile.ovpnObfsIatMode);
        etOvpnObfsCert.setText(s(profile.ovpnObfsCert));

        // OpenVPN transport (UDP / TCP) + advanced options
        String effProto = OpenVpnConfigRewriter.effectiveProto(profile);
        checkRadio(rgOvpnProto, "tcp".equals(effProto) ? R.id.rb_ovpn_tcp : R.id.rb_ovpn_udp);
        ovpnCipher = s(profile.ovpnCipher);
        ovpnAuth = s(profile.ovpnAuth);
        ovpnTlsMin = s(profile.ovpnTlsMin);
        ovpnCompress = s(profile.ovpnCompress);
        tvOvpnCipher.setText(ovpnCipher.isEmpty() ? KEEP : ovpnCipher);
        tvOvpnAuth.setText(ovpnAuth.isEmpty() ? KEEP : ovpnAuth);
        tvOvpnTlsMin.setText(ovpnTlsMin.isEmpty() ? KEEP : ovpnTlsMin);
        tvOvpnCompress.setText(ovpnCompress.isEmpty() ? KEEP : ("none".equalsIgnoreCase(ovpnCompress) ? "None" : ovpnCompress));
        etOvpnMssfix.setText(s(profile.ovpnMssfix));
        etOvpnPing.setText(s(profile.ovpnPing));
        etOvpnPingRestart.setText(s(profile.ovpnPingRestart));
        cbOvpnRemoteCert.setChecked(profile.ovpnRemoteCertTls);
        cbOvpnRedirect.setChecked(profile.ovpnRedirectGateway);
        cbOvpnBlockIpv6.setChecked(profile.ovpnBlockIpv6);
        etOvpnCustom.setText(s(profile.ovpnCustomDirectives));
        updateOvpnObfsPanels();

        // OpenConnect advanced
        ocProtocol = OpenConnectConfig.normalizeProtocolFlavor(profile.ocProtocol);
        tvOcProtocol.setText(ocProtocol);
        etOcAuthGroup.setText(s(profile.ocAuthGroup));
        etOcUserAgent.setText(s(profile.ocUserAgent));
        etOcCertPin.setText(s(profile.ocCertPin));
        cbOcIgnoreCert.setChecked(profile.sstpIgnoreCert);
        cbOcXmlPost.setChecked(profile.ocXmlPost);

        // Xray / Shadowsocks advanced
        cbXrayAllowInsecure.setChecked(profile.xrayAllowInsecure);
        cbXrayMux.setChecked(profile.xrayMux);
        etXrayMuxConcurrency.setText(s(profile.xrayMuxConcurrency).isEmpty() ? "8" : profile.xrayMuxConcurrency);
        cbXrayFragment.setChecked(profile.xrayFragment);
        etXrayFragmentPackets.setText(s(profile.xrayFragmentPackets).isEmpty() ? "tlshello" : profile.xrayFragmentPackets);
        etXrayFragmentLength.setText(s(profile.xrayFragmentLength).isEmpty() ? "100-200" : profile.xrayFragmentLength);
        etXrayFragmentInterval.setText(s(profile.xrayFragmentInterval).isEmpty() ? "10-20" : profile.xrayFragmentInterval);
        cbSsMux.setChecked(profile.xrayMux);
        etSsMuxConcurrency.setText(s(profile.xrayMuxConcurrency).isEmpty() ? "8" : profile.xrayMuxConcurrency);
        cbSsFragment.setChecked(profile.xrayFragment);
        etSsFragmentPackets.setText(s(profile.xrayFragmentPackets).isEmpty() ? "tlshello" : profile.xrayFragmentPackets);
        etSsFragmentLength.setText(s(profile.xrayFragmentLength).isEmpty() ? "100-200" : profile.xrayFragmentLength);
        etSsFragmentInterval.setText(s(profile.xrayFragmentInterval).isEmpty() ? "10-20" : profile.xrayFragmentInterval);

        // IKEv2 certificate auth + advanced
        checkRadio(rgIkev2Auth, "EAP_TLS".equals(com.opentunnel.app.engine.Ikev2Config.normalizeAuthMode(profile.ikev2AuthMode))
                ? R.id.rb_ikev2_eap_tls
                : profile.isIkev2CertMode() ? R.id.rb_ikev2_cert : R.id.rb_ikev2_eap);
        etIkev2LocalId.setText(s(profile.ikev2LocalId));
        etIkev2RemoteId.setText(s(profile.ikev2RemoteId));
        etIkev2ExcludedSubnets.setText(s(profile.ikev2ExcludedSubnets));
        etIkev2Mtu.setText(s(profile.ikev2Mtu));
        etIkev2Port.setText(s(profile.ikev2Port));
        etIkev2IkeProposal.setText(s(profile.ikev2IkeProposal));
        etIkev2EspProposal.setText(s(profile.ikev2EspProposal));
        etIkev2Ca.setText(s(profile.ikev2CaCert));
        ikev2ClientCertB64 = s(profile.ikev2ClientCert);
        ikev2ClientCertName = "";
        etIkev2ClientPass.setText(s(profile.ikev2ClientCertPass));
        etIkev2ClientAlias.setText(s(profile.ikev2ClientCertAlias));
        updateIkev2CertPanel();
        updateIkev2CertInfo();

        // SSH
        etSshPrivateKey.setText(s(profile.sshPrivateKey));
        etSshKeyPassphrase.setText(s(profile.sshKeyPassphrase));
        etSshKeepalive.setText(s(profile.sshKeepalive).isEmpty() ? "30" : profile.sshKeepalive);
        etSshSocksPort.setText(s(profile.sshSocksPort).isEmpty() ? "0" : profile.sshSocksPort);
        cbSshCompression.setChecked(profile.sshCompression);
        etSshHostKeyPin.setText(s(profile.sshHostKeyPin));
        cbOpenConnectLegacyTls.setChecked(profile.openConnectLegacyTls);

        // Common options
        cbSetMtu.setChecked(profile.setMtu);
        etTunnelMtu.setText(s(profile.tunnelMtu).isEmpty() ? Prefs.defaultMtu(this) : profile.tunnelMtu);
        cbSetRetry.setChecked(profile.setRetry);
        etRetrySeconds.setText(s(profile.retrySeconds));
        cbObfuscation.setChecked(profile.obfuscation);
        cbRetryError.setChecked(profile.retryOnError);
        String pm = s(profile.proxyMode).toUpperCase();
        checkRadio(rgProxy, "HTTP".equals(pm) ? R.id.rb_proxy_http : "SOCKS".equals(pm) ? R.id.rb_proxy_socks : R.id.rb_proxy_none);
        etProxyAddress.setText(s(profile.proxyAddress));
        etProxyPort.setText(s(profile.proxyPort));
        etDns.setText(s(profile.dnsOverride));
        cbAutoReconnect.setChecked(profile.autoReconnect);
    }

    private static void checkRadio(RadioGroup g, int id) {
        g.check(id);
    }

    private static String text(EditText e) {
        return e.getText() == null ? "" : e.getText().toString().trim();
    }

    private void setupSsListeners() {
        View methodBox = findViewById(R.id.ss_method_dropdown);
        if (methodBox != null) {
            methodBox.setOnClickListener(v -> {
                int checked = 0;
                for (int i = 0; i < SS_CIPHERS.length; i++) {
                    if (SS_CIPHERS[i].equalsIgnoreCase(ssMethod)) checked = i;
                }
                new AlertDialog.Builder(this)
                        .setTitle("Shadowsocks cipher")
                        .setSingleChoiceItems(SS_CIPHERS, checked, (d, which) -> {
                            ssMethod = SS_CIPHERS[which];
                            tvSsMethod.setText(ssMethod);
                            d.dismiss();
                        })
                        .setNegativeButton("CANCEL", null)
                        .show();
            });
        }
        if (cbSsShowPassword != null && etSsPassword != null) {
            cbSsShowPassword.setOnCheckedChangeListener((buttonView, isChecked) -> {
                int start = etSsPassword.getSelectionStart();
                etSsPassword.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                        | (isChecked ? android.text.InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                        : android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD)
                        | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
                int len = etSsPassword.getText() == null ? 0 : etSsPassword.getText().length();
                etSsPassword.setSelection(Math.max(0, Math.min(start, len)));
            });
        }
        View pasteBtn = findViewById(R.id.btn_ss_paste_uri);
        if (pasteBtn != null) {
            pasteBtn.setOnClickListener(v -> showSsUriDialog());
        }
    }

    private void showSsUriDialog() {
        final EditText input = new EditText(this);
        input.setBackgroundResource(R.drawable.edit_underline);
        input.setHint("ss://method:password@host:port#name");
        input.setSingleLine(true);
        input.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        input.setHintTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        input.setTextSize(13);
        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        FrameLayout container = new FrameLayout(this);
        container.setPadding(pad, pad / 2, pad, 0);
        container.addView(input);
        new AlertDialog.Builder(this)
                .setTitle("Paste ss:// URI")
                .setView(container)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("FILL", (d, w) -> fillFromSsUri(input.getText().toString()))
                .show();
    }

    private void fillFromSsUri(String uri) {
        try {
            Profile parsed = XrayUriParser.parseShadowsocksProfile(uri);
            etServer.setText(parsed.server);
            etPort.setText(String.valueOf(parsed.port));
            ssMethod = parsed.method == null || parsed.method.trim().isEmpty() ? "aes-256-gcm" : parsed.method.trim();
            tvSsMethod.setText(ssMethod);
            etSsPassword.setText(parsed.password == null ? "" : parsed.password);
            etSsPlugin.setText(parsed.ssPlugin == null ? "" : parsed.ssPlugin);
            etSsPluginOpts.setText(parsed.ssPluginOpts == null ? "" : parsed.ssPluginOpts);
            if (text(etName).isEmpty() && parsed.name != null) etName.setText(parsed.name);
            Toast.makeText(this, "Filled from ss:// link", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(this, e.getMessage() == null ? "Invalid ss:// URI" : e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void setupListeners() {
        findViewById(R.id.btn_editor_back).setOnClickListener(v -> cancel());
        findViewById(R.id.btn_editor_cancel).setOnClickListener(v -> cancel());
        findViewById(R.id.btn_editor_save).setOnClickListener(v -> save());
        findViewById(R.id.btn_parse_uri).setOnClickListener(v -> parseUri());
        findViewById(R.id.btn_import_conf).setOnClickListener(v -> importConfDialog());

        cbSetMtu.setOnCheckedChangeListener((b, checked) -> etTunnelMtu.setEnabled(checked));
        cbSetRetry.setOnCheckedChangeListener((b, checked) -> etRetrySeconds.setEnabled(checked));
        etTunnelMtu.setEnabled(cbSetMtu.isChecked());
        etRetrySeconds.setEnabled(cbSetRetry.isChecked());

        rgOvpnObfs.setOnCheckedChangeListener((g, id) -> updateOvpnObfsPanels());

        // Collapsible Advanced options panels
        bindCollapsible(tvAdvOvpn, panelAdvOvpn);
        bindCollapsible(tvAdvXray, panelAdvXray);
        bindCollapsible(tvAdvSs, panelAdvSs);
        bindCollapsible(tvAdvOpenConnect, panelAdvOpenConnect);
        bindCollapsible(tvAdvIkev2, panelAdvIkev2);
        bindCollapsible(tvAdvSstp, panelAdvSstp);
        bindCollapsible(tvAdvSsh, panelAdvSsh);

        // Dropdown pickers
        View cipherBox = findViewById(R.id.ovpn_cipher_dropdown);
        if (cipherBox != null) cipherBox.setOnClickListener(v -> pickOption("Data cipher", OVPN_CIPHERS,
                ovpnCipher.isEmpty() ? KEEP : ovpnCipher, choice -> {
                    ovpnCipher = KEEP.equals(choice) ? "" : choice;
                    tvOvpnCipher.setText(choice);
                }));
        View authBox = findViewById(R.id.ovpn_auth_dropdown);
        if (authBox != null) authBox.setOnClickListener(v -> pickOption("Auth digest", OVPN_AUTHS,
                ovpnAuth.isEmpty() ? KEEP : ovpnAuth, choice -> {
                    ovpnAuth = KEEP.equals(choice) ? "" : choice;
                    tvOvpnAuth.setText(choice);
                }));
        View tlsBox = findViewById(R.id.ovpn_tlsmin_dropdown);
        if (tlsBox != null) tlsBox.setOnClickListener(v -> pickOption("TLS min version", OVPN_TLSMIN,
                ovpnTlsMin.isEmpty() ? KEEP : ovpnTlsMin, choice -> {
                    ovpnTlsMin = KEEP.equals(choice) ? "" : choice;
                    tvOvpnTlsMin.setText(choice);
                }));
        View compBox = findViewById(R.id.ovpn_compress_dropdown);
        if (compBox != null) compBox.setOnClickListener(v -> pickOption("Compression", OVPN_COMPRESS,
                ovpnCompress.isEmpty() ? KEEP : ("none".equalsIgnoreCase(ovpnCompress) ? "None" : ovpnCompress), choice -> {
                    ovpnCompress = KEEP.equals(choice) ? "" : ("None".equals(choice) ? "none" : choice);
                    tvOvpnCompress.setText(choice);
                }));
        View ocProtoBox = findViewById(R.id.oc_protocol_dropdown);
        if (ocProtoBox != null) ocProtoBox.setOnClickListener(v -> pickOption("OpenConnect protocol flavor", OC_PROTOCOLS,
                ocProtocol, choice -> {
                    ocProtocol = choice;
                    tvOcProtocol.setText(choice);
                }));

        if (btnAwgRandomize != null) {
            btnAwgRandomize.setOnClickListener(v -> {
                etJc.setText("4");
                etJmin.setText("10");
                etJmax.setText("50");
                etS1.setText("20");
                etS2.setText("15");
                etH1.setText("1234567");
                etH2.setText("2345678");
                etH3.setText("3456789");
                etH4.setText("4567890");
                Toast.makeText(this, "Randomized AmneziaWG mimic parameters (Jc/Jmin/Jmax/S1/S2/H1-H4)", Toast.LENGTH_SHORT).show();
            });
        }
        rgIkev2Auth.setOnCheckedChangeListener((g, id) -> {
            updateIkev2CertPanel();
            if (profile != null && profile.protocol == Profile.Protocol.IKEV2) {
                boolean cert = id == R.id.rb_ikev2_cert;
                rowUsername.setVisibility(cert ? View.GONE : View.VISIBLE);
                rowPassword.setVisibility(cert ? View.GONE : View.VISIBLE);
            }
        });
        findViewById(R.id.btn_pick_ssh_key).setOnClickListener(v -> pickFile(REQ_PICK_SSH_KEY));
        findViewById(R.id.btn_pick_ikev2_ca).setOnClickListener(v -> pickFile(REQ_PICK_IKEV2_CA));
        findViewById(R.id.btn_pick_ikev2_p12).setOnClickListener(v -> pickFile(REQ_PICK_IKEV2_P12));
        findViewById(R.id.btn_ikev2_install_p12).setOnClickListener(v -> installP12ToKeyChain());
        findViewById(R.id.btn_ikev2_select_alias).setOnClickListener(v -> selectKeyChainAlias());
        View clearCa = findViewById(R.id.btn_clear_ikev2_ca);
        if (clearCa != null) clearCa.setOnClickListener(v -> {
            etIkev2Ca.setText("");
            Toast.makeText(this, "CA certificate cleared", Toast.LENGTH_SHORT).show();
        });
        View clearP12 = findViewById(R.id.btn_clear_ikev2_p12);
        if (clearP12 != null) clearP12.setOnClickListener(v -> {
            ikev2ClientCertB64 = "";
            ikev2ClientCertName = "";
            updateIkev2CertInfo();
            Toast.makeText(this, "Client certificate cleared", Toast.LENGTH_SHORT).show();
        });
    }

    // ------------------------------------------------------------------
    // OpenVPN obfuscation / IKEv2 certificate helpers
    // ------------------------------------------------------------------

    private void bindCollapsible(TextView toggle, View panel) {
        if (toggle == null || panel == null) return;
        toggle.setOnClickListener(v -> {
            boolean show = panel.getVisibility() != View.VISIBLE;
            panel.setVisibility(show ? View.VISIBLE : View.GONE);
            String text = toggle.getText() == null ? "" : toggle.getText().toString();
            boolean expanded = text.contains("\u25be");
            String base = text.replace("\u25be", "").replace("\u25b8", "").trim();
            toggle.setText((expanded ? "\u25b8 " : "\u25be ") + base);
        });
    }

    private void pickOption(String title, String[] options, String current, java.util.function.Consumer<String> onPick) {
        int checked = 0;
        for (int i = 0; i < options.length; i++) {
            if (options[i].equalsIgnoreCase(current == null ? "" : current)) checked = i;
        }
        new AlertDialog.Builder(this)
                .setTitle(title)
                .setSingleChoiceItems(options, checked, (d, which) -> {
                    onPick.accept(options[which]);
                    d.dismiss();
                })
                .setNegativeButton("CANCEL", null)
                .show();
    }

    private void updateOvpnObfsPanels() {
        if (rgOvpnObfs == null) return;
        int id = rgOvpnObfs.getCheckedRadioButtonId();
        if (id == -1) id = R.id.rb_ovpn_obfs_none;
        boolean xor = id == R.id.rb_ovpn_obfs_xor;
        boolean obfs3 = id == R.id.rb_ovpn_obfs_obfs3;
        boolean obfs4 = id == R.id.rb_ovpn_obfs_obfs4;
        panelOvpnXor.setVisibility(xor ? View.VISIBLE : View.GONE);
        panelOvpnObfs.setVisibility((obfs3 || obfs4) ? View.VISIBLE : View.GONE);
        if (panelOvpnObfs4Extra != null) panelOvpnObfs4Extra.setVisibility(obfs4 ? View.VISIBLE : View.GONE);
        if (tvOvpnObfsNote != null) {
            if (obfs3) {
                tvOvpnObfsNote.setText("Runs over TCP via local obfs4proxy relay \u2014 no cert needed.");
                tvOvpnObfsNote.setVisibility(View.VISIBLE);
            } else if (obfs4) {
                tvOvpnObfsNote.setText("Runs over TCP via local obfs4proxy relay \u2014 cert and iat-mode apply.");
                tvOvpnObfsNote.setVisibility(View.VISIBLE);
            } else if (xor) {
                tvOvpnObfsNote.setText("XOR scramble runs inside the bundled OpenVPN 2.7 binary (libopenvpn-xor.so).");
                tvOvpnObfsNote.setVisibility(View.VISIBLE);
            } else {
                tvOvpnObfsNote.setVisibility(View.GONE);
            }
        }
    }

    private void updateIkev2CertPanel() {
        if (panelIkev2Cert == null || rgIkev2Auth == null) return;
        // Certificates are ALWAYS available for IKEv2: a CA certificate is also valid in
        // EAP (username/password) mode to trust a private CA, and the client certificate
        // controls are needed for Certificate / EAP-TLS. Never hide them behind the radio.
        panelIkev2Cert.setVisibility(View.VISIBLE);
    }

    private void updateIkev2CertInfo() {
        if (tvIkev2ClientCertInfo == null) return;
        if (ikev2ClientCertB64 == null || ikev2ClientCertB64.isEmpty()) {
            tvIkev2ClientCertInfo.setText("No PKCS#12 file loaded");
            return;
        }
        int bytes = 0;
        try {
            bytes = Base64.decode(ikev2ClientCertB64, Base64.DEFAULT).length;
        } catch (Exception ignored) {
        }
        tvIkev2ClientCertInfo.setText("PKCS#12 loaded (" + bytes + " bytes"
                + (ikev2ClientCertName == null || ikev2ClientCertName.isEmpty() ? "" : ", " + ikev2ClientCertName)
                + ") — stored base64 in the profile and backup");
    }

    private void pickFile(int requestCode) {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        try {
            startActivityForResult(i, requestCode);
        } catch (Exception e) {
            Toast.makeText(this, "No file picker available", Toast.LENGTH_SHORT).show();
        }
    }

    private void installP12ToKeyChain() {
        if (ikev2ClientCertB64 == null || ikev2ClientCertB64.isEmpty()) {
            Toast.makeText(this, "Pick a .p12/.pfx file first", Toast.LENGTH_SHORT).show();
            return;
        }
        byte[] p12;
        try {
            p12 = Base64.decode(ikev2ClientCertB64, Base64.DEFAULT);
        } catch (Exception e) {
            Toast.makeText(this, "Stored PKCS#12 data is invalid", Toast.LENGTH_SHORT).show();
            return;
        }
        try {
            Intent install = KeyChain.createInstallIntent();
            install.putExtra(KeyChain.EXTRA_PKCS12, p12);
            String alias = text(etIkev2ClientAlias);
            String name = alias.isEmpty()
                    ? (profile != null && profile.displayName() != null && !profile.displayName().isEmpty()
                    ? profile.displayName() : "VPN Client Pro+ IKEv2")
                    : alias;
            install.putExtra(KeyChain.EXTRA_NAME, name);
            startActivityForResult(install, REQ_KC_INSTALL);
        } catch (Exception e) {
            Toast.makeText(this, "KeyChain installer unavailable: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    @SuppressWarnings("deprecation")
    private void selectKeyChainAlias() {
        try {
            KeyChain.choosePrivateKeyAlias(this, new KeyChainAliasCallback() {
                @Override
                public void alias(final String alias) {
                    runOnUiThread(() -> {
                        if (alias != null && !alias.isEmpty()) {
                            etIkev2ClientAlias.setText(alias);
                            Toast.makeText(ProfileEditorActivity.this, "Selected KeyChain alias: " + alias, Toast.LENGTH_SHORT).show();
                        } else {
                            Toast.makeText(ProfileEditorActivity.this, "No KeyChain certificate selected", Toast.LENGTH_SHORT).show();
                        }
                    });
                }
            }, new String[]{"RSA", "EC"}, new Principal[0], null, -1, null);
        } catch (Exception e) {
            Toast.makeText(this, "KeyChain chooser unavailable: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private byte[] readBytes(Uri uri, int maxBytes) throws Exception {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) throw new java.io.IOException("Cannot open file");
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            int total = 0;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
                total += n;
                if (total > maxBytes) throw new java.io.IOException("File too large");
            }
            return bos.toByteArray();
        }
    }

    private String uriDisplayName(Uri uri) {
        try (android.database.Cursor c = getContentResolver().query(uri,
                new String[]{android.provider.OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                String n = c.getString(0);
                if (n != null && !n.isEmpty()) return n;
            }
        } catch (Exception ignored) {
        }
        String last = uri.getLastPathSegment();
        return last == null ? "" : last;
    }

    private void cancel() {
        finish();
    }

    private void parseUri() {
        String uri = text(etXrayUri);
        if (uri.isEmpty()) {
            Toast.makeText(this, "Paste a share URI first", Toast.LENGTH_SHORT).show();
            return;
        }
        try {
            Profile p = XrayUriParser.parse(uri);
            if (text(etName).isEmpty() && p.name != null && !p.name.isEmpty()) etName.setText(p.name);
            etServer.setText(s(p.server));
            etPort.setText(p.port > 0 ? String.valueOf(p.port) : "");
            checkRadio(rgXtype, "vmess".equals(p.xrayType) ? R.id.rb_vmess : "trojan".equals(p.xrayType) ? R.id.rb_trojan
                    : "ss".equals(p.xrayType) ? R.id.rb_ss : R.id.rb_vless);
            etUuid.setText(s(p.uuid));
            etPassword.setText(s(p.password));
            etMethod.setText(s(p.method));
            etAlterId.setText(s(p.alterId));
            etFlow.setText(s(p.flow));
            String net = s(p.network).toLowerCase();
            checkRadio(rgNetwork, "ws".equals(net) ? R.id.rb_net_ws : "grpc".equals(net) ? R.id.rb_net_grpc
                    : "xhttp".equals(net) ? R.id.rb_net_xhttp : "kcp".equals(net) ? R.id.rb_net_kcp : "h2".equals(net) ? R.id.rb_net_h2 : R.id.rb_net_tcp);
            String sec = s(p.security).toLowerCase();
            checkRadio(rgSecurity, "tls".equals(sec) ? R.id.rb_sec_tls : "reality".equals(sec) ? R.id.rb_sec_reality : R.id.rb_sec_none);
            etSni.setText(s(p.sni));
            etWsHost.setText(s(p.wsHost));
            etWsPath.setText(s(p.wsPath));
            etGrpc.setText(s(p.grpcServiceName));
            etXhttpMode.setText(s(p.xhttpMode));
            etFp.setText(s(p.fingerprint));
            etPbk.setText(s(p.realityPublicKey));
            etSid.setText(s(p.realityShortId));
            etSpx.setText(s(p.spiderX));
            etAlpn.setText(s(p.alpn));
            Toast.makeText(this, "URI parsed — review fields and save", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(this, e.getMessage() == null ? "Invalid URI" : e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void importConfDialog() {
        final EditText input = new EditText(this);
        input.setBackgroundResource(R.drawable.edit_underline);
        input.setGravity(Gravity.TOP);
        input.setMinLines(6);
        input.setHint("[Interface]\nPrivateKey = ...\n[Peer]\nPublicKey = ...\nEndpoint = host:51820\nAllowedIPs = 0.0.0.0/0");
        input.setText(s(profile.rawConfig));
        input.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        input.setHintTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        input.setTextSize(11);
        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);

        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        FrameLayout container = new FrameLayout(this);
        container.setPadding(pad, pad / 2, pad, 0);
        container.addView(input);

        new AlertDialog.Builder(this)
                .setTitle("Paste / import .conf")
                .setView(container)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("APPLY", (d, w) -> {
                    String conf = input.getText().toString();
                    try {
                        Profile p = WgConfParser.parse(conf);
                        if (text(etName).isEmpty() && p.host() != null && !p.host().isEmpty()) etName.setText(p.host());
                        if (p.protocol == Profile.Protocol.AMNEZIAWG && (profile.protocol == Profile.Protocol.WIREGUARD || profile.protocol == Profile.Protocol.AMNEZIAWG)) {
                            profile.protocol = Profile.Protocol.AMNEZIAWG;
                            applySections();
                        }
                        etPrivateKey.setText(s(p.privateKey));
                        etPublicKey.setText(s(p.publicKey));
                        etPresharedKey.setText(s(p.presharedKey));
                        etAddress.setText(s(p.address));
                        etEndpoint.setText(s(p.endpoint));
                        etServer.setText(s(p.server));
                        etPort.setText(p.port > 0 ? String.valueOf(p.port) : "");
                        etAllowedIps.setText(s(p.allowedIps));
                        etKeepalive.setText(s(p.keepalive));
                        etWgMtu.setText(s(p.wgMtu));
                        etWgReserved.setText(s(p.wgReserved));
                        etDns.setText(s(p.dnsOverride));
                        etJc.setText(s(p.jc));
                        etJmin.setText(s(p.jmin));
                        etJmax.setText(s(p.jmax));
                        etS1.setText(s(p.s1));
                        etS2.setText(s(p.s2));
                        etH1.setText(s(p.h1));
                        etH2.setText(s(p.h2));
                        etH3.setText(s(p.h3));
                        etH4.setText(s(p.h4));
                        profile.rawConfig = conf;
                        Toast.makeText(this, "Imported " + p.protocol.title + " config", Toast.LENGTH_SHORT).show();
                    } catch (Exception e) {
                        Toast.makeText(this, e.getMessage() == null ? "Invalid config" : e.getMessage(), Toast.LENGTH_LONG).show();
                    }
                })
                .show();
    }

    private String radioValue(RadioGroup g) {
        int id = g.getCheckedRadioButtonId();
        return id == -1 ? "" : (String) findViewById(id).getTag();
    }

    private void save() {
        Profile p = profile;
        p.name = text(etName);
        p.group = text(etGroup);
        p.server = text(etServer);
        p.port = parseInt(text(etPort), 0);

        // Xray
        p.xrayUri = text(etXrayUri);
        int xtypeId = rgXtype.getCheckedRadioButtonId();
        p.xrayType = xtypeId == R.id.rb_vmess ? "vmess" : xtypeId == R.id.rb_trojan ? "trojan" : xtypeId == R.id.rb_ss ? "ss" : "vless";
        p.uuid = text(etUuid);
        p.method = text(etMethod).isEmpty() ? "aes-256-gcm" : text(etMethod);
        p.alterId = text(etAlterId).isEmpty() ? "0" : text(etAlterId);
        p.flow = text(etFlow);
        int netId = rgNetwork.getCheckedRadioButtonId();
        p.network = netId == R.id.rb_net_ws ? "ws" : netId == R.id.rb_net_grpc ? "grpc" : netId == R.id.rb_net_xhttp ? "xhttp"
                : netId == R.id.rb_net_kcp ? "kcp" : netId == R.id.rb_net_h2 ? "h2" : "tcp";
        // Xray advanced options
        if (p.protocol == Profile.Protocol.XRAY) {
            p.xrayAllowInsecure = cbXrayAllowInsecure.isChecked();
            p.xrayMux = cbXrayMux.isChecked();
            p.xrayMuxConcurrency = text(etXrayMuxConcurrency).isEmpty() ? "8" : text(etXrayMuxConcurrency);
            p.xrayFragment = cbXrayFragment.isChecked();
            p.xrayFragmentPackets = text(etXrayFragmentPackets).isEmpty() ? "tlshello" : text(etXrayFragmentPackets);
            p.xrayFragmentLength = text(etXrayFragmentLength).isEmpty() ? "100-200" : text(etXrayFragmentLength);
            p.xrayFragmentInterval = text(etXrayFragmentInterval).isEmpty() ? "10-20" : text(etXrayFragmentInterval);
        }
        int secId = rgSecurity.getCheckedRadioButtonId();
        p.security = secId == R.id.rb_sec_tls ? "tls" : secId == R.id.rb_sec_reality ? "reality" : "none";
        p.sni = text(etSni);
        p.wsHost = text(etWsHost);
        p.wsPath = text(etWsPath);
        p.grpcServiceName = text(etGrpc);
        p.xhttpMode = text(etXhttpMode).isEmpty() ? "auto" : text(etXhttpMode);
        p.fingerprint = text(etFp);
        p.realityPublicKey = text(etPbk);
        p.realityShortId = text(etSid);
        p.spiderX = text(etSpx);
        p.alpn = text(etAlpn);
        p.xrayJson = etXrayJson.getText() == null ? "" : etXrayJson.getText().toString().trim();

        // WG / AWG
        p.privateKey = text(etPrivateKey);
        p.publicKey = text(etPublicKey);
        p.presharedKey = text(etPresharedKey);
        p.address = text(etAddress);
        p.endpoint = text(etEndpoint);
        p.allowedIps = text(etAllowedIps).isEmpty() ? "0.0.0.0/0, ::/0" : text(etAllowedIps);
        p.keepalive = text(etKeepalive).isEmpty() ? "0" : text(etKeepalive);
        p.wgMtu = text(etWgMtu).isEmpty() ? "1420" : text(etWgMtu);
        p.listenPort = text(etListenPort);
        p.wgReserved = text(etWgReserved);
        p.jc = text(etJc);
        p.jmin = text(etJmin);
        p.jmax = text(etJmax);
        p.s1 = text(etS1);
        p.s2 = text(etS2);
        p.h1 = text(etH1);
        p.h2 = text(etH2);
        p.h3 = text(etH3);
        p.h4 = text(etH4);

        if (p.protocol == Profile.Protocol.WIREGUARD || p.protocol == Profile.Protocol.AMNEZIAWG) {
            // Keep server/port and endpoint in sync.
            if (!p.endpoint.isEmpty()) {
                String ep = p.endpoint;
                int colon = ep.startsWith("[") ? ep.indexOf(':', ep.indexOf(']')) : ep.lastIndexOf(':');
                if (colon > 0) {
                    String host = ep.substring(0, colon);
                    if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
                    p.server = host;
                    p.port = parseInt(ep.substring(colon + 1), p.port);
                } else {
                    p.server = ep;
                }
            } else if (!p.server.isEmpty() && p.port > 0) {
                p.endpoint = p.server + ":" + p.port;
            }
        }

        // Shadowsocks (dedicated protocol on the live Xray core)
        if (p.protocol == Profile.Protocol.SHADOWSOCKS) {
            p.xrayType = "ss";
            p.method = ssMethod == null || ssMethod.trim().isEmpty() ? "aes-256-gcm" : ssMethod.trim();
            p.password = etSsPassword.getText() == null ? "" : etSsPassword.getText().toString();
            p.ssPlugin = text(etSsPlugin);
            p.ssPluginOpts = text(etSsPluginOpts);
            if (p.port <= 0) p.port = 8388;
            // Shadowsocks advanced options (MUX / fragment on the Xray core)
            p.xrayMux = cbSsMux.isChecked();
            p.xrayMuxConcurrency = text(etSsMuxConcurrency).isEmpty() ? "8" : text(etSsMuxConcurrency);
            p.xrayFragment = cbSsFragment.isChecked();
            p.xrayFragmentPackets = text(etSsFragmentPackets).isEmpty() ? "tlshello" : text(etSsFragmentPackets);
            p.xrayFragmentLength = text(etSsFragmentLength).isEmpty() ? "100-200" : text(etSsFragmentLength);
            p.xrayFragmentInterval = text(etSsFragmentInterval).isEmpty() ? "10-20" : text(etSsFragmentInterval);
        }

        // Phase 2 / SSTP — use phase2 password field for those protocols
        if (p.protocol == Profile.Protocol.OPENCONNECT || p.protocol == Profile.Protocol.IKEV2
                || p.protocol == Profile.Protocol.SSTP || p.protocol == Profile.Protocol.OPENVPN
                || p.protocol == Profile.Protocol.SSH) {
            p.username = text(etUsername);
            p.password = etPhase2Password.getText() == null ? "" : etPhase2Password.getText().toString();
        }
        if (p.protocol == Profile.Protocol.SSH) {
            p.sshPrivateKey = etSshPrivateKey.getText() == null ? "" : etSshPrivateKey.getText().toString().trim();
            p.sshKeyPassphrase = etSshKeyPassphrase.getText() == null ? "" : etSshKeyPassphrase.getText().toString();
            p.sshKeepalive = text(etSshKeepalive).isEmpty() ? "30" : text(etSshKeepalive);
            p.sshSocksPort = text(etSshSocksPort).isEmpty() ? "0" : text(etSshSocksPort);
            p.sshCompression = cbSshCompression.isChecked();
            p.sshHostKeyPin = text(etSshHostKeyPin);
            if (p.port <= 0) p.port = 22;
        }
        if (p.protocol == Profile.Protocol.OPENCONNECT) {
            p.openConnectLegacyTls = cbOpenConnectLegacyTls.isChecked();
            p.ocProtocol = OpenConnectConfig.normalizeProtocolFlavor(ocProtocol);
            p.ocAuthGroup = text(etOcAuthGroup);
            p.ocUserAgent = text(etOcUserAgent);
            p.ocCertPin = text(etOcCertPin);
            p.ocXmlPost = cbOcXmlPost.isChecked();
        }
        p.rawConfig = etRawConfig.getText() == null ? "" : etRawConfig.getText().toString().trim();
        p.sstpIgnoreCert = p.protocol == Profile.Protocol.OPENCONNECT ? cbOcIgnoreCert.isChecked() : cbSstpIgnoreCert.isChecked();
        p.sstpCa = etSstpCa.getText() == null ? "" : etSstpCa.getText().toString().trim();
        p.sstpPpp = text(etSstpPpp).isEmpty() ? "mschapv2" : text(etSstpPpp);
        p.sstpTls = text(etSstpTls).isEmpty() ? "tls1_2" : text(etSstpTls);
        if (p.protocol == Profile.Protocol.SSTP) {
            p.sni = text(etSstpSni);
        }

        // OpenVPN obfuscation fields
        if (p.protocol == Profile.Protocol.OPENVPN) {
            int obfsId = rgOvpnObfs.getCheckedRadioButtonId();
            p.ovpnObfsMode = obfsId == R.id.rb_ovpn_obfs_xor ? OpenVpnObfs.MODE_XOR
                    : obfsId == R.id.rb_ovpn_obfs_obfs3 ? OpenVpnObfs.MODE_OBFS3
                    : obfsId == R.id.rb_ovpn_obfs_obfs4 ? OpenVpnObfs.MODE_OBFS4
                    : OpenVpnObfs.MODE_NONE;
            p.ovpnObfsPassword = etOvpnObfsPassword.getText() == null ? "" : etOvpnObfsPassword.getText().toString();
            int scrId = rgOvpnScramble.getCheckedRadioButtonId();
            p.ovpnScrambleMethod = scrId == R.id.rb_scramble_reverse ? OpenVpnObfs.SCRAMBLE_REVERSE
                    : scrId == R.id.rb_scramble_xormask ? OpenVpnObfs.SCRAMBLE_XORMASK
                    : scrId == R.id.rb_scramble_xorptrpos ? OpenVpnObfs.SCRAMBLE_XORPTRPOS
                    : OpenVpnObfs.SCRAMBLE_OBFUSCATE;
            p.ovpnObfsRemote = text(etOvpnObfsRemote);
            p.ovpnObfsPort = text(etOvpnObfsPort);
            p.ovpnObfsCert = text(etOvpnObfsCert);
            String iat = text(etOvpnObfsIat);
            p.ovpnObfsIatMode = iat.isEmpty() ? "0" : iat;

            // OpenVPN transport (UDP / TCP) — rewrite proto lines inside raw .ovpn too
            p.ovpnProto = rgOvpnProto.getCheckedRadioButtonId() == R.id.rb_ovpn_tcp ? "tcp" : "udp";
            if (p.rawConfig != null && !p.rawConfig.isEmpty()) {
                p.rawConfig = OpenVpnConfigRewriter.rewriteProto(p.rawConfig, p.ovpnProto);
            }
            // OpenVPN advanced directives
            p.ovpnCipher = ovpnCipher;
            p.ovpnAuth = ovpnAuth;
            p.ovpnTlsMin = ovpnTlsMin;
            p.ovpnCompress = ovpnCompress;
            p.ovpnMssfix = text(etOvpnMssfix);
            p.ovpnPing = text(etOvpnPing);
            p.ovpnPingRestart = text(etOvpnPingRestart);
            p.ovpnRemoteCertTls = cbOvpnRemoteCert.isChecked();
            p.ovpnRedirectGateway = cbOvpnRedirect.isChecked();
            p.ovpnBlockIpv6 = cbOvpnBlockIpv6.isChecked();
            p.ovpnCustomDirectives = etOvpnCustom.getText() == null ? "" : etOvpnCustom.getText().toString().trim();
            // Keep server/port in sync with the first `remote` line of the raw .ovpn (0.5.5)
            OpenVpnConfigRewriter.syncRemoteFields(p);
        }

        // IKEv2 certificate auth fields
        if (p.protocol == Profile.Protocol.IKEV2) {
            int ikeAuthId = rgIkev2Auth.getCheckedRadioButtonId();
            p.ikev2AuthMode = ikeAuthId == R.id.rb_ikev2_cert ? "CERT"
                    : ikeAuthId == R.id.rb_ikev2_eap_tls ? "EAP_TLS" : "EAP";
            p.ikev2CaCert = etIkev2Ca.getText() == null ? "" : etIkev2Ca.getText().toString().trim();
            p.ikev2ClientCert = ikev2ClientCertB64 == null ? "" : ikev2ClientCertB64;
            p.ikev2ClientCertPass = text(etIkev2ClientPass);
            p.ikev2ClientCertAlias = text(etIkev2ClientAlias);
            p.ikev2LocalId = text(etIkev2LocalId);
            p.ikev2RemoteId = text(etIkev2RemoteId);
            p.ikev2ExcludedSubnets = text(etIkev2ExcludedSubnets);
            p.ikev2Mtu = text(etIkev2Mtu);
            p.ikev2Port = text(etIkev2Port);
            p.ikev2IkeProposal = text(etIkev2IkeProposal);
            p.ikev2EspProposal = text(etIkev2EspProposal);
        }

        // Common options
        p.setMtu = cbSetMtu.isChecked();
        p.tunnelMtu = text(etTunnelMtu).isEmpty() ? "1500" : text(etTunnelMtu);
        p.setRetry = cbSetRetry.isChecked();
        p.retrySeconds = text(etRetrySeconds).isEmpty() ? "10" : text(etRetrySeconds);
        p.obfuscation = cbObfuscation.isChecked();
        p.retryOnError = cbRetryError.isChecked();
        int proxyId = rgProxy.getCheckedRadioButtonId();
        p.proxyMode = proxyId == R.id.rb_proxy_http ? "HTTP" : proxyId == R.id.rb_proxy_socks ? "SOCKS" : "NONE";
        p.proxyAddress = text(etProxyAddress);
        p.proxyPort = text(etProxyPort);
        p.autoReconnect = cbAutoReconnect.isChecked();
        p.dnsOverride = text(etDns);

        // Validate numeric fields
        try {
            int mtu = Integer.parseInt(p.tunnelMtu);
            if (mtu < 576 || mtu > 65535) throw new NumberFormatException();
        } catch (NumberFormatException e) {
            Toast.makeText(this, "Tunnel MTU must be a number between 576 and 65535", Toast.LENGTH_LONG).show();
            return;
        }
        if ("HTTP".equals(p.proxyMode) || "SOCKS".equals(p.proxyMode)) {
            int port = parseInt(p.proxyPort, 0);
            if (p.proxyAddress.isEmpty() || port <= 0) {
                Toast.makeText(this, "Proxy address and port are required when Use proxy is enabled", Toast.LENGTH_LONG).show();
                return;
            }
        }
        String error = p.validate();
        if (error != null) {
            Toast.makeText(this, error, Toast.LENGTH_LONG).show();
            return;
        }
        if (p.name.isEmpty()) p.name = p.host().isEmpty() ? p.protocol.title : p.host();
        store.save(p);
        setResult(RESULT_OK);
        Toast.makeText(this, "Saved: " + p.displayName(), Toast.LENGTH_SHORT).show();
        finish();
    }

    private static int parseInt(String s, int def) {
        try {
            return Integer.parseInt(s);
        } catch (Exception e) {
            return def;
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, @Nullable Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK_SSH_KEY && resultCode == RESULT_OK && data != null && data.getData() != null) {
            try {
                byte[] bytes = readBytes(data.getData(), 256 * 1024);
                String pem = new String(bytes, StandardCharsets.UTF_8).trim();
                etSshPrivateKey.setText(pem);
                Toast.makeText(this, "Private key loaded (" + bytes.length + " bytes)", Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                Toast.makeText(this, "Could not read key file: " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
        } else if (requestCode == REQ_PICK_IKEV2_CA && resultCode == RESULT_OK && data != null && data.getData() != null) {
            try {
                byte[] bytes = readBytes(data.getData(), 512 * 1024);
                String pem = new String(bytes, StandardCharsets.UTF_8).trim();
                etIkev2Ca.setText(pem);
                Toast.makeText(this, "CA certificate loaded (" + bytes.length + " bytes)", Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                Toast.makeText(this, "Could not read CA file: " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
        } else if (requestCode == REQ_PICK_IKEV2_P12 && resultCode == RESULT_OK && data != null && data.getData() != null) {
            try {
                byte[] bytes = readBytes(data.getData(), 2 * 1024 * 1024);
                ikev2ClientCertB64 = Base64.encodeToString(bytes, Base64.NO_WRAP);
                ikev2ClientCertName = uriDisplayName(data.getData());
                updateIkev2CertInfo();
                Toast.makeText(this, "PKCS#12 loaded (" + bytes.length + " bytes)", Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                Toast.makeText(this, "Could not read PKCS#12 file: " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
        } else if (requestCode == REQ_KC_INSTALL) {
            if (resultCode == RESULT_OK) {
                Toast.makeText(this, "Credential installed — tap SELECT INSTALLED KEYCHAIN CERT to fill its alias", Toast.LENGTH_LONG).show();
            } else {
                Toast.makeText(this, "KeyChain install cancelled", Toast.LENGTH_SHORT).show();
            }
        }
    }
}
