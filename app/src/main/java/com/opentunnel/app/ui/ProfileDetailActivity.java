package com.opentunnel.app.ui;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageButton;
import android.widget.PopupMenu;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.SwitchCompat;

import com.opentunnel.app.R;
import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.engine.OpenVpnConfigBuilder;
import com.opentunnel.app.engine.OpenVpnObfs;
import com.opentunnel.app.engine.VpnManager;
import com.opentunnel.app.engine.XrayConfigBuilder;
import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;
import com.opentunnel.app.parsing.WgConfParser;
import com.opentunnel.app.ui.widget.TrafficGraphView;
import com.opentunnel.app.util.CountryFlag;
import com.opentunnel.app.util.EdgeToEdgeHelper;
import com.opentunnel.app.util.Formats;
import com.opentunnel.app.util.Prefs;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class ProfileDetailActivity extends AppCompatActivity implements VpnManager.Listener {

    public static final String EXTRA_PROFILE_ID = "profileId";
    private static final int REQ_EDIT = 9201;

    private String profileId;
    private Profile profile;
    private ProfileStore store;
    private VpnManager vm;

    private TextView tvName;
    private TextView tvStatus;
    private ImageButton btnStar;
    private ImageButton btnConnect;

    private TextView[] tabTexts;
    private View[] tabIndicators;
    private View[] pages;
    private int currentTab = 0;

    private TextView stProxy;
    private TextView stListen;
    private TextView stRemote;
    private TextView stProtocol;
    private TextView stDl;
    private TextView stUl;
    private TrafficGraphView graphDl;
    private TrafficGraphView graphUl;

    private EditText rtDns;
    private EditText rtMtu;
    private SwitchCompat rtBypassLan;
    private RadioGroup rtSplitGroup;
    private TextView rtSplitSummary;
    private EditText rtInclude;
    private EditText rtExclude;

    private TextView logText;
    private ScrollView logScroll;

    private TextView usSessRx;
    private TextView usSessTx;
    private TextView usSessTime;
    private TextView usTotalRx;
    private TextView usTotalTx;
    private TextView usTotalTime;

    // Pending routing edits
    private List<String> pendingSplitApps = new ArrayList<>();

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        com.opentunnel.app.util.ThemeManager.applyTheme(this);
        super.onCreate(savedInstanceState);
        EdgeToEdgeHelper.enable(this);
        setContentView(R.layout.activity_profile_detail);

        View root = findViewById(R.id.detail_root);
        EdgeToEdgeHelper.Padding rootPad = new EdgeToEdgeHelper.Padding(root,
                EdgeToEdgeHelper.EDGE_LEFT | EdgeToEdgeHelper.EDGE_RIGHT | EdgeToEdgeHelper.EDGE_BOTTOM, true);
        EdgeToEdgeHelper.Toolbar toolbar = new EdgeToEdgeHelper.Toolbar(findViewById(R.id.detail_toolbar), false);
        EdgeToEdgeHelper.listen(root, (top, bottom, left, right, imeBottom) -> {
            rootPad.apply(top, bottom, left, right, imeBottom);
            toolbar.apply(top, left, right);
        });

        profileId = getIntent().getStringExtra(EXTRA_PROFILE_ID);
        store = ProfileStore.get(this);
        vm = VpnManager.get(this);
        profile = store.get(profileId);
        if (profile == null) {
            finish();
            return;
        }
        pendingSplitApps = new ArrayList<>(profile.splitApps == null ? new ArrayList<String>() : profile.splitApps);

        bindViews();
        setupTabs();
        setupListeners();
        populateProfile();
        populateRouting();
        selectTab(0);
    }

    private void bindViews() {
        tvName = findViewById(R.id.tv_name);
        tvStatus = findViewById(R.id.tv_status);
        btnStar = findViewById(R.id.btn_star);
        btnConnect = findViewById(R.id.btn_connect);

        tabTexts = new TextView[]{findViewById(R.id.tab_status_text), findViewById(R.id.tab_routing_text),
                findViewById(R.id.tab_log_text), findViewById(R.id.tab_usage_text)};
        tabIndicators = new View[]{findViewById(R.id.ind_status), findViewById(R.id.ind_routing),
                findViewById(R.id.ind_log), findViewById(R.id.ind_usage)};
        pages = new View[]{findViewById(R.id.page_status), findViewById(R.id.page_routing),
                findViewById(R.id.page_log), findViewById(R.id.page_usage)};

        stProxy = findViewById(R.id.st_proxy);
        stListen = findViewById(R.id.st_listen);
        stRemote = findViewById(R.id.st_remote);
        stProtocol = findViewById(R.id.st_protocol);
        stDl = findViewById(R.id.st_dl);
        stUl = findViewById(R.id.st_ul);
        graphDl = findViewById(R.id.graph_dl);
        graphUl = findViewById(R.id.graph_ul);

        rtDns = findViewById(R.id.rt_dns);
        rtMtu = findViewById(R.id.rt_mtu);
        rtBypassLan = findViewById(R.id.rt_bypass_lan);
        rtSplitGroup = findViewById(R.id.rt_split_group);
        rtSplitSummary = findViewById(R.id.rt_split_summary);
        rtInclude = findViewById(R.id.rt_include);
        rtExclude = findViewById(R.id.rt_exclude);

        logText = findViewById(R.id.log_text);
        logScroll = findViewById(R.id.log_scroll);

        usSessRx = findViewById(R.id.us_sess_rx);
        usSessTx = findViewById(R.id.us_sess_tx);
        usSessTime = findViewById(R.id.us_sess_time);
        usTotalRx = findViewById(R.id.us_total_rx);
        usTotalTx = findViewById(R.id.us_total_tx);
        usTotalTime = findViewById(R.id.us_total_time);
    }

    private void setupTabs() {
        int[] ids = {R.id.tab_status, R.id.tab_routing, R.id.tab_log, R.id.tab_usage};
        for (int i = 0; i < ids.length; i++) {
            final int idx = i;
            findViewById(ids[i]).setOnClickListener(v -> selectTab(idx));
        }
    }

    private void selectTab(int index) {
        currentTab = index;
        for (int i = 0; i < 4; i++) {
            pages[i].setVisibility(i == index ? View.VISIBLE : View.GONE);
            tabIndicators[i].setVisibility(i == index ? View.VISIBLE : View.INVISIBLE);
            tabTexts[i].setTextColor(com.opentunnel.app.util.ThemeManager.color(this, i == index ? R.color.accent : R.color.text_secondary));
        }
        if (index == 0) updateStatusPage();
        else if (index == 1) populateRouting();
        else if (index == 2) refreshLogText();
        else refreshUsage();
    }

    private void setupListeners() {
        findViewById(R.id.btn_back).setOnClickListener(v -> finish());
        btnStar.setOnClickListener(v -> {
            profile.favorite = !profile.favorite;
            store.save(profile);
            updateHeader();
        });
        btnConnect.setOnClickListener(v -> {
            if (isThisActive()) vm.disconnect();
            else vm.connect(this, profile.id);
        });
        findViewById(R.id.btn_edit).setOnClickListener(v -> {
            Intent i = new Intent(this, ProfileEditorActivity.class);
            i.putExtra(ProfileEditorActivity.EXTRA_PROFILE_ID, profile.id);
            startActivityForResult(i, REQ_EDIT);
        });
        findViewById(R.id.btn_delete).setOnClickListener(v -> confirmDelete());
        findViewById(R.id.btn_more).setOnClickListener(this::showOverflow);

        // Routing
        rtSplitGroup.setOnCheckedChangeListener((group, checkedId) -> updateSplitSummary());
        findViewById(R.id.rt_split_pick).setOnClickListener(v -> showAppPicker());
        findViewById(R.id.rt_save).setOnClickListener(v -> saveRouting());

        // Log
        findViewById(R.id.log_copy).setOnClickListener(v -> {
            String text = vm.dumpLogs(profile.id);
            if (text.trim().isEmpty()) text = vm.persistedLastConnectLog(profile.id);
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("VPN Client Pro+ log", text));
            Toast.makeText(this, "Log copied", Toast.LENGTH_SHORT).show();
        });
        findViewById(R.id.log_clear).setOnClickListener(v -> {
            vm.clearLogs(profile.id);
            refreshLogText();
        });

        // Usage
        findViewById(R.id.us_reset).setOnClickListener(v -> {
            new AlertDialog.Builder(this)
                    .setTitle("Reset stats")
                    .setMessage("Reset cumulative usage for this profile?")
                    .setNegativeButton("CANCEL", null)
                    .setPositiveButton("RESET", (d, w) -> {
                        store.resetUsage(profile.id);
                        refreshUsage();
                        Toast.makeText(this, "Totals reset", Toast.LENGTH_SHORT).show();
                    })
                    .show();
        });
    }

    private boolean isThisActive() {
        return profile != null && profile.id.equals(vm.getActiveProfileId())
                && (vm.getStatus() == VpnManager.Status.CONNECTED || vm.getStatus() == VpnManager.Status.CONNECTING);
    }

    private void populateProfile() {
        profile = store.get(profileId);
        if (profile == null) {
            finish();
            return;
        }
        updateHeader();
        updateStatusPage();
        refreshUsage();
    }

    private void updateHeader() {
        tvName.setText(CountryFlag.withFlag(profile.displayName()));
        btnStar.setImageResource(profile.favorite ? R.drawable.ic_star_filled : R.drawable.ic_star_outline);

        VpnManager.Status st = vm.getStatus();
        String label;
        if (profile.id.equals(vm.getActiveProfileId())) {
            switch (st) {
                case CONNECTED:
                    label = "/ Connected";
                    break;
                case CONNECTING:
                    label = "/ Connecting";
                    break;
                case ERROR:
                    label = "/ Error";
                    break;
                default:
                    label = "/ Disconnected";
                    break;
            }
        } else {
            label = "/ Disconnected";
        }
        tvStatus.setText(label);
        boolean active = isThisActive();
        btnConnect.setImageResource(active ? R.drawable.ic_stop : R.drawable.ic_play);
    }

    private void updateStatusPage() {
        String proxy = "Proxy: none";
        if (profile.proxyMode != null && !"NONE".equalsIgnoreCase(profile.proxyMode) && profile.proxyAddress != null && !profile.proxyAddress.trim().isEmpty()) {
            proxy = "Proxy: " + profile.proxyMode.toLowerCase() + " " + profile.proxyAddress.trim() + ":" + profile.proxyPort;
        }
        stProxy.setText(proxy);

        // Proxy mode listening addresses (local SOCKS5/HTTP, no TUN)
        if (vm.isProxyModeActive() && profile.id.equals(vm.getActiveProfileId())
                && vm.getProxyListenSocks() != null) {
            stListen.setVisibility(View.VISIBLE);
            stListen.setText(vm.getProxyListenHttp() != null
                    ? "Listening: " + vm.getProxyListenSocks() + " (SOCKS5) · " + vm.getProxyListenHttp() + " (HTTP)"
                    : "Listening: " + vm.getProxyListenSocks() + " (SOCKS5 via SSH tunnel)");
        } else if (profile.id.equals(vm.getActiveProfileId()) && vm.getProxyListenSocks() != null
                && vm.getStatus() == VpnManager.Status.CONNECTED) {
            stListen.setVisibility(View.VISIBLE);
            stListen.setText(vm.getProxyListenHttp() != null
                    ? "Listening: " + vm.getProxyListenSocks() + " (SOCKS5) · " + vm.getProxyListenHttp() + " (HTTP)"
                    : "Listening: " + vm.getProxyListenSocks() + " (SOCKS5 via SSH tunnel)");
        } else if (profile.protocol != Profile.Protocol.SSH
                && Prefs.getSettings(this).isProxyMode()) {
            GlobalSettings gs = Prefs.getSettings(this);
            // Xray-family listeners honour the localhost-only option; the
            // socks2tun bridge (OpenVPN/OpenConnect/IKEv2/SSTP/AmneziaWG)
            // always binds 127.0.0.1 only.
            boolean bridge = profile.protocol == Profile.Protocol.OPENVPN
                    || profile.protocol == Profile.Protocol.OPENCONNECT
                    || profile.protocol == Profile.Protocol.IKEV2
                    || profile.protocol == Profile.Protocol.SSTP
                    || profile.protocol == Profile.Protocol.AMNEZIAWG;
            String host = bridge || gs.proxyLocalhostOnly ? "127.0.0.1" : "0.0.0.0";
            stListen.setVisibility(View.VISIBLE);
            stListen.setText("Proxy mode" + (profile.protocol == Profile.Protocol.WIREGUARD ? " (WireGuard via Xray wireguard outbound)" : bridge ? " (via socks2tun bridge)" : "")
                    + ": socks5://" + host + ":" + gs.proxySocksPort + " · http://" + host + ":" + gs.proxyHttpPort + " (when connected)");
        } else if (profile.protocol == Profile.Protocol.SSH && Prefs.getSettings(this).isProxyMode()) {
            GlobalSettings gs = Prefs.getSettings(this);
            int port = com.opentunnel.app.engine.SshTunnelManager.parseSocksPort(profile.sshSocksPort);
            if (port == 0) port = gs.proxySocksPort;
            stListen.setVisibility(View.VISIBLE);
            stListen.setText("Proxy mode (SSH): socks5://127.0.0.1:" + port + " (when connected)");
        } else {
            stListen.setVisibility(View.GONE);
        }

        stRemote.setText("Remote: " + profile.hostPort());
        String protocolText = profile.protocolLine();
        if (profile.protocol == Profile.Protocol.OPENVPN) {
            protocolText += " · " + com.opentunnel.app.engine.OpenVpnConfigRewriter.effectiveProto(profile).toUpperCase(java.util.Locale.ROOT);
            if (OpenVpnObfs.isEnabled(profile)) {
                protocolText += " · " + OpenVpnObfs.mode(profile) + ("XOR".equals(OpenVpnObfs.mode(profile))
                        ? " (" + OpenVpnObfs.scrambleMethod(profile) + ")" : "");
            }
        }
        if (profile.protocol == Profile.Protocol.IKEV2 && profile.isIkev2CertMode()) {
            protocolText += " · Certificate / EAP-TLS";
        }
        stProtocol.setText("Protocol: " + protocolText);

        long[] dl = vm.getDlRates();
        long[] ul = vm.getUlRates();
        long dlLast = dl.length > 0 ? dl[dl.length - 1] : 0;
        long ulLast = ul.length > 0 ? ul[ul.length - 1] : 0;
        stDl.setText("Download " + Formats.speed(dlLast));
        stUl.setText("Upload " + Formats.speed(ulLast));
        graphDl.setData(dl);
        graphUl.setData(ul);
    }

    private void refreshLogText() {
        List<String> lines = vm.getLogs(profile.id);
        StringBuilder sb = new StringBuilder();
        for (String l : lines) sb.append(l).append('\n');
        if (sb.length() == 0) {
            // No in-memory log (e.g. process restarted after a failed connect):
            // surface the persisted last-connect log/error instead of a blank page.
            String persisted = vm.persistedLastConnectLog(profile.id);
            if (!persisted.isEmpty()) {
                sb.append("--- last connect log (persisted) ---\n").append(persisted);
            }
        }
        logText.setText(sb.toString());
        logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
    }

    /** Full, untruncated error dialog (charon diagnostics do not fit in a toast). */
    private void showErrorDialog(String message) {
        if (isFinishing() || isDestroyed()) return;
        TextView tv = new TextView(this);
        tv.setText(message);
        tv.setTextIsSelectable(true);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        tv.setPadding(pad, pad, pad, pad);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(tv);
        new AlertDialog.Builder(this)
                .setTitle("Connection failed")
                .setView(scroll)
                .setPositiveButton("OK", null)
                .setNeutralButton("COPY LOG", (d, w) -> {
                    String text = vm.dumpLogs(profile.id);
                    if (text.trim().isEmpty()) text = vm.persistedLastConnectLog(profile.id);
                    ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("VPN Client Pro+ log", text));
                    Toast.makeText(this, "Log copied", Toast.LENGTH_SHORT).show();
                })
                .show();
    }

    private void refreshUsage() {
        boolean active = profile.id.equals(vm.getActiveProfileId()) && vm.getStatus() != VpnManager.Status.DISCONNECTED;
        long sRx = active ? vm.getSessionRx() : 0;
        long sTx = active ? vm.getSessionTx() : 0;
        long sStart = active ? vm.getSessionStartMs() : 0;
        long dur = sStart > 0 ? System.currentTimeMillis() - sStart : 0;
        usSessRx.setText("Received: " + Formats.bytes(sRx));
        usSessTx.setText("Sent: " + Formats.bytes(sTx));
        usSessTime.setText("Duration: " + Formats.duration(dur));

        Profile fresh = store.get(profileId);
        if (fresh != null) {
            usTotalRx.setText("Received: " + Formats.bytes(fresh.usageRx));
            usTotalTx.setText("Sent: " + Formats.bytes(fresh.usageTx));
            usTotalTime.setText("Duration: " + Formats.duration(fresh.usageMs));
        }
    }

    // ------------------------------------------------------------------
    // Routing tab
    // ------------------------------------------------------------------

    private void populateRouting() {
        rtDns.setText(profile.dnsOverride == null ? "" : profile.dnsOverride);
        rtMtu.setText(profile.mtuOverride == null ? "" : profile.mtuOverride);
        rtBypassLan.setChecked(profile.bypassLan);
        String mode = profile.splitMode == null ? "OFF" : profile.splitMode.toUpperCase();
        if ("ALLOW".equals(mode)) rtSplitGroup.check(R.id.rt_split_allow);
        else if ("DISALLOW".equals(mode)) rtSplitGroup.check(R.id.rt_split_disallow);
        else rtSplitGroup.check(R.id.rt_split_off);
        pendingSplitApps = new ArrayList<>(profile.splitApps == null ? new ArrayList<String>() : profile.splitApps);
        updateSplitSummary();
        rtInclude.setText(join(profile.includeRoutes));
        rtExclude.setText(join(profile.excludeRoutes));
    }

    private static String join(List<String> list) {
        if (list == null || list.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (String s : list) {
            if (s == null || s.trim().isEmpty()) continue;
            if (sb.length() > 0) sb.append(", ");
            sb.append(s.trim());
        }
        return sb.toString();
    }

    private void updateSplitSummary() {
        int n = pendingSplitApps.size();
        String mode = currentSplitMode();
        if ("OFF".equals(mode)) {
            rtSplitSummary.setText("Split tunneling off" + (n > 0 ? " (" + n + " apps saved)" : ""));
        } else {
            rtSplitSummary.setText(n == 0 ? "No apps selected" : n + (n == 1 ? " app selected" : " apps selected"));
        }
    }

    private String currentSplitMode() {
        int id = rtSplitGroup.getCheckedRadioButtonId();
        if (id == R.id.rt_split_allow) return "ALLOW";
        if (id == R.id.rt_split_disallow) return "DISALLOW";
        return "OFF";
    }

    private void showAppPicker() {
        PackageManager pm = getPackageManager();
        Intent main = new Intent(Intent.ACTION_MAIN, null);
        main.addCategory(Intent.CATEGORY_LAUNCHER);
        List<ResolveInfo> ris = pm.queryIntentActivities(main, 0);
        final List<String> pkgs = new ArrayList<>();
        final List<String> labels = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (ResolveInfo ri : ris) {
            if (ri.activityInfo == null) continue;
            String pkg = ri.activityInfo.packageName;
            if (pkg.equals(getPackageName())) continue;
            if (seen.add(pkg)) {
                pkgs.add(pkg);
                labels.add(String.valueOf(ri.loadLabel(pm)));
            }
        }
        if (pkgs.isEmpty()) {
            Toast.makeText(this, "No launchable apps found", Toast.LENGTH_SHORT).show();
            return;
        }
        List<Integer> order = new ArrayList<>();
        for (int i = 0; i < pkgs.size(); i++) order.add(i);
        Collections.sort(order, new Comparator<Integer>() {
            @Override
            public int compare(Integer a, Integer b) {
                return labels.get(a).compareToIgnoreCase(labels.get(b));
            }
        });
        final String[] labelArr = new String[order.size()];
        final String[] pkgArr = new String[order.size()];
        final boolean[] checked = new boolean[order.size()];
        for (int i = 0; i < order.size(); i++) {
            int idx = order.get(i);
            labelArr[i] = labels.get(idx);
            pkgArr[i] = pkgs.get(idx);
            checked[i] = pendingSplitApps.contains(pkgArr[i]);
        }
        new AlertDialog.Builder(this)
                .setTitle("Choose apps")
                .setMultiChoiceItems(labelArr, checked, (dialog, which, isChecked) -> checked[which] = isChecked)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("OK", (dialog, which) -> {
                    pendingSplitApps = new ArrayList<>();
                    for (int i = 0; i < pkgArr.length; i++) {
                        if (checked[i]) pendingSplitApps.add(pkgArr[i]);
                    }
                    updateSplitSummary();
                })
                .show();
    }

    private void saveRouting() {
        List<String> includes = parseCidrs(rtInclude.getText().toString());
        List<String> excludes = parseCidrs(rtExclude.getText().toString());
        if (includes == null) {
            Toast.makeText(this, "Invalid CIDR in include routes", Toast.LENGTH_LONG).show();
            return;
        }
        if (excludes == null) {
            Toast.makeText(this, "Invalid CIDR in exclude routes", Toast.LENGTH_LONG).show();
            return;
        }
        try {
            String mtuStr = rtMtu.getText().toString().trim();
            if (!mtuStr.isEmpty()) {
                int m = Integer.parseInt(mtuStr);
                if (m < 576 || m > 65535) {
                    Toast.makeText(this, "MTU must be between 576 and 65535", Toast.LENGTH_LONG).show();
                    return;
                }
            }
        } catch (NumberFormatException e) {
            Toast.makeText(this, "MTU must be a number", Toast.LENGTH_LONG).show();
            return;
        }
        profile = store.get(profileId);
        if (profile == null) return;
        profile.dnsOverride = rtDns.getText().toString().trim();
        profile.mtuOverride = rtMtu.getText().toString().trim();
        profile.bypassLan = rtBypassLan.isChecked();
        profile.splitMode = currentSplitMode();
        profile.splitApps = new ArrayList<>(pendingSplitApps);
        profile.includeRoutes = includes;
        profile.excludeRoutes = excludes;
        store.save(profile);
        Toast.makeText(this, "Routing saved", Toast.LENGTH_SHORT).show();
        if (isThisActive()) {
            vm.log(profile.id, "Routing settings changed — they apply the next time the profile connects");
        }
    }

    /** Parses comma/space separated CIDRs. Returns null when any entry is invalid. */
    private static List<String> parseCidrs(String text) {
        List<String> out = new ArrayList<>();
        if (text == null || text.trim().isEmpty()) return out;
        for (String part : text.split("[,;\\s]+")) {
            String c = part.trim();
            if (c.isEmpty()) continue;
            if (!XrayConfigBuilder.isValidCidr(c)) return null;
            out.add(c);
        }
        return out;
    }

    // ------------------------------------------------------------------
    // Overflow / delete
    // ------------------------------------------------------------------

    private void showOverflow(View anchor) {
        PopupMenu pm = new PopupMenu(this, anchor);
        pm.getMenu().add(0, 1, 0, "Export config");
        pm.getMenu().add(0, 2, 1, "Duplicate");
        pm.getMenu().add(0, 3, 2, "Reset stats");
        pm.setOnMenuItemClickListener(item -> {
            switch (item.getItemId()) {
                case 1:
                    exportConfig();
                    return true;
                case 2:
                    duplicateProfile();
                    return true;
                case 3:
                    store.resetUsage(profile.id);
                    refreshUsage();
                    Toast.makeText(this, "Totals reset", Toast.LENGTH_SHORT).show();
                    return true;
            }
            return false;
        });
        pm.show();
    }

    private String buildExportText(Profile p) {
        switch (p.protocol) {
            case XRAY:
            case SHADOWSOCKS:
                try {
                    return XrayConfigBuilder.build(p);
                } catch (Exception e) {
                    return p.xrayUri != null && !p.xrayUri.isEmpty() ? p.xrayUri : ("Cannot build config: " + e.getMessage());
                }
            case WIREGUARD:
                return WgConfParser.build(p);
            case AMNEZIAWG:
                return WgConfParser.buildAmnezia(p);
            case OPENVPN:
                return OpenVpnConfigBuilder.buildExportText(p);
            case SSH: {
                StringBuilder sb = new StringBuilder();
                sb.append("# VPN Client Pro+ SSH profile\n");
                sb.append("Host = ").append(p.host()).append('\n');
                sb.append("Port = ").append(p.portOrZero()).append('\n');
                sb.append("Username = ").append(p.username == null ? "" : p.username).append('\n');
                sb.append("Auth = ").append((p.sshPrivateKey != null && !p.sshPrivateKey.trim().isEmpty()) ? "private key" : "password").append('\n');
                sb.append("LocalSocksPort = ").append(p.sshSocksPort == null ? "0" : p.sshSocksPort).append('\n');
                sb.append("Keepalive = ").append(p.sshKeepalive == null ? "30" : p.sshKeepalive).append('\n');
                return sb.toString();
            }
            case OPENCONNECT:
            case IKEV2:
            case SSTP:
            default: {
                StringBuilder sb = new StringBuilder();
                if (p.rawConfig != null && !p.rawConfig.trim().isEmpty()) {
                    sb.append(p.rawConfig.trim()).append("\n\n");
                }
                sb.append("# VPN Client Pro+ profile (").append(p.protocol.title).append(")\n");
                sb.append("Server = ").append(p.host()).append('\n');
                sb.append("Port = ").append(p.portOrZero()).append('\n');
                if (p.username != null && !p.username.isEmpty()) sb.append("Username = ").append(p.username).append('\n');
                if (p.protocol == Profile.Protocol.OPENCONNECT) {
                    sb.append("LegacyTls = ").append(p.openConnectLegacyTls).append('\n');
                }
                if (p.protocol == Profile.Protocol.SSTP) {
                    sb.append("PPP = ").append(p.sstpPpp).append('\n');
                    sb.append("TLS = ").append(p.sstpTls).append('\n');
                    sb.append("IgnoreCert = ").append(p.sstpIgnoreCert).append('\n');
                }
                if (p.protocol == Profile.Protocol.IKEV2) {
                    sb.append("AuthMode = ").append(p.isIkev2CertMode() ? "CERT" : "EAP").append('\n');
                    if (p.ikev2CaCert != null && !p.ikev2CaCert.trim().isEmpty()) {
                        sb.append("# CA certificate (").append(p.ikev2CaCert.trim().split("\\r?\\n").length).append(" lines of PEM)\n");
                    }
                    if (p.ikev2ClientCertAlias != null && !p.ikev2ClientCertAlias.trim().isEmpty()) {
                        sb.append("KeyChainAlias = ").append(p.ikev2ClientCertAlias.trim()).append('\n');
                    }
                }
                return sb.toString();
            }
        }
    }

    private void exportConfig() {
        String text = buildExportText(profile);
        TextView tv = new TextView(this);
        tv.setTypeface(android.graphics.Typeface.MONOSPACE);
        tv.setTextSize(10.5f);
        tv.setText(text);
        tv.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        tv.setTextIsSelectable(true);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        tv.setPadding(pad, pad / 2, pad, pad / 2);
        ScrollView sv = new ScrollView(this);
        sv.addView(tv);
        new AlertDialog.Builder(this)
                .setTitle("Export config — " + profile.displayName())
                .setView(sv)
                .setNegativeButton("CLOSE", null)
                .setPositiveButton("COPY", (d, w) -> {
                    ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("VPN Client Pro+ config", text));
                    Toast.makeText(this, "Config copied", Toast.LENGTH_SHORT).show();
                })
                .show();
    }

    private void duplicateProfile() {
        Profile copy = profile.copyWithNewId();
        copy.name = profile.displayName() + " copy";
        copy.favorite = false;
        store.save(copy);
        Toast.makeText(this, "Duplicated: " + copy.displayName(), Toast.LENGTH_SHORT).show();
        Intent i = new Intent(this, ProfileDetailActivity.class);
        i.putExtra(EXTRA_PROFILE_ID, copy.id);
        startActivity(i);
    }

    private void confirmDelete() {
        new AlertDialog.Builder(this)
                .setTitle("Delete profile")
                .setMessage("Delete \"" + profile.displayName() + "\"? This cannot be undone.")
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("DELETE", (d, w) -> {
                    if (profile.id.equals(vm.getActiveProfileId()) && vm.getStatus() != VpnManager.Status.DISCONNECTED) {
                        vm.disconnect();
                    }
                    store.delete(profile.id);
                    Toast.makeText(this, "Profile deleted", Toast.LENGTH_SHORT).show();
                    finish();
                })
                .show();
    }

    // ------------------------------------------------------------------
    // Lifecycle / VpnManager.Listener
    // ------------------------------------------------------------------

    @Override
    protected void onResume() {
        super.onResume();
        vm.addListener(this);
        if (store.get(profileId) == null) {
            finish();
            return;
        }
        profile = store.get(profileId);
        populateProfile();
    }

    @Override
    protected void onPause() {
        super.onPause();
        vm.removeListener(this);
    }

    @Override
    public void onVpnState(VpnManager.Status status, String profileId, String profileName, String message) {
        runOnUiThread(() -> {
            if (this.profileId == null) return;
            updateHeader();
            if (this.profileId.equals(profileId)) {
                if ((status == VpnManager.Status.ERROR || status == VpnManager.Status.DISCONNECTED)
                        && message != null && !message.isEmpty()) {
                    // Toast every terminal message (previously most DISCONNECTED
                    // reasons were silently swallowed and the page just bounced).
                    String toastText = message.length() > 180
                            ? message.substring(0, 180) + "… (full diagnostics in Log tab)"
                            : message;
                    Toast.makeText(this, toastText, Toast.LENGTH_LONG).show();
                    if (status == VpnManager.Status.ERROR && message.length() > 180) {
                        showErrorDialog(message);
                    }
                }
                if (currentTab == 0) updateStatusPage();
                if (currentTab == 2) refreshLogText();
                if (currentTab == 3) refreshUsage();
            }
        });
    }

    @Override
    public void onVpnLog(String profileId, String line) {
        runOnUiThread(() -> {
            if (!this.profileId.equals(profileId)) return;
            if (currentTab == 2) refreshLogText();
        });
    }

    @Override
    public void onVpnTraffic(String profileId) {
        runOnUiThread(() -> {
            if (!this.profileId.equals(profileId)) return;
            if (currentTab == 0) updateStatusPage();
            if (currentTab == 3) refreshUsage();
        });
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, @Nullable Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == VpnManager.REQUEST_VPN_CONSENT) {
            vm.onConsentResult(requestCode, resultCode);
            updateHeader();
            return;
        }
        if (requestCode == REQ_EDIT) {
            Profile fresh = store.get(profileId);
            if (fresh == null) {
                finish();
                return;
            }
            profile = fresh;
            populateProfile();
            populateRouting();
        }
    }
}
