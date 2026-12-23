package com.opentunnel.app.engine;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

import androidx.core.content.ContextCompat;

import com.opentunnel.app.model.Profile;
import com.opentunnel.app.util.Prefs;
import com.tim.basevpn.IConnectionStateListener;
import com.tim.basevpn.IVPNService;
import com.tim.basevpn.state.ConnectionState;

import org.strongswan.android.data.VpnProfile;
import org.strongswan.android.data.VpnProfileDataSource;
import org.strongswan.android.data.VpnProfileSqlDataSource;
import org.strongswan.android.logic.CharonVpnService;
import org.strongswan.android.logic.TrustedCertificateManager;
import org.strongswan.android.logic.VpnStateService;
import org.strongswan.android.security.LocalCertificateStore;

import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.List;
import java.util.TreeSet;

/**
 * IKEv2 engine, rewritten cleanly for 0.6.0 on the vendored strongSwan
 * Android 2.7.0 Java layer + 6.2.0 native charon, following the official
 * strongSwan Android app flow exactly:
 *
 *   1. Write the profile into strongSwan's profile database (fixed UUID).
 *   2. Bind VpnStateService (":ikev2" process) and register for state
 *      callbacks through the IVPNService AIDL bridge in that service.
 *   3. Start CharonVpnService as a foreground service with the official
 *      extras (_uuid / password). Charon initiates IKE_SA_INIT, reports
 *      CONNECTING via VpnStateService.startConnection(), and only calls
 *      VpnService.Builder.establish() (taking the Android VPN key) when
 *      the CHILD_SA is up.
 *   4. Disconnect: VpnStateService.disconnect() (stopVPN) sends the
 *      DISCONNECT_ACTION intent to CharonVpnService, which deinitializes
 *      charon and closes the TUN, dropping the VPN key. We also send that
 *      intent directly as a belt-and-braces measure and unbind.
 *
 * Deliberately removed from the pre-0.6.0 engine: killing the :ikev2
 * process per attempt, generation guards, grace-window polling, rebind
 * restarts. The official app reuses the process and charon
 * deinit/re-init; the failures those hacks chased were the old native
 * library crashing (fixed by 6.2.0) and the AIDL binder mismatch
 * (fixed in VpnStateService.LocalBinder).
 */
public final class Ikev2Engine {

    private static final long CONNECT_TIMEOUT_MS = 60_000L;

    private enum Phase { IDLE, CONNECTING, CONNECTED, STOPPING, DONE }

    private final Context appContext;
    private final EngineCallback callback;
    private final Handler main = new Handler(Looper.getMainLooper());

    private volatile Phase phase = Phase.IDLE;
    private volatile IVPNService service;
    private boolean bound;
    private boolean charonStarted;
    private String pendingPassword = "";
    // Proxy mode (0.6.1): null = VPN mode. Persisted via VpnProfile flag
    // bit 6 + descriptor file in filesDir (read by Charon in :ikev2).
    private Socks2TunBridge.Descriptor proxyDescriptor;
    private long connectStartedAt;

    private final Runnable connectTimeout = () -> {
        if (phase == Phase.CONNECTING) {
            fail("IKEv2 connect timed out after " + (CONNECT_TIMEOUT_MS / 1000) + "s. "
                    + diagnostics());
        }
    };

    private final IConnectionStateListener.Stub stateListener =
            new IConnectionStateListener.Stub() {
                @Override
                public void stateChanged(ConnectionState state) {
                    main.post(() -> handleState(state));
                }

                @Override
                public void trafficUpdate(long rx, long tx, long a, long b) {
                }
            };

    private final ServiceConnection connection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            service = IVPNService.Stub.asInterface(binder);
            if (service == null) {
                fail("IKEv2 state service binder unavailable");
                return;
            }
            try {
                service.registerCallback(stateListener);
            } catch (Throwable t) {
                fail("IKEv2 could not register for state callbacks: "
                        + Ikev2CrashLog.stackSummary(t));
                return;
            }
            log("IKEv2 state service connected");
            startCharon();
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            service = null;
            if (phase == Phase.CONNECTING || phase == Phase.CONNECTED) {
                fail("IKEv2 :ikev2 process ended unexpectedly. " + diagnostics());
            }
        }

        @Override
        public void onBindingDied(ComponentName name) {
            onServiceDisconnected(name);
        }

        @Override
        public void onNullBinding(ComponentName name) {
            fail("IKEv2 state service returned a null binding");
        }
    };

    public Ikev2Engine(Context context, EngineCallback callback) {
        this.appContext = context.getApplicationContext();
        this.callback = callback;
    }

    public void connect(Profile p) throws Exception {
        connect(p, "OFF", null);
    }

    /**
     * @param splitMode "OFF" | "ALLOW" (only selected apps) | "DISALLOW"
     *                  (all except selected apps), from GlobalSettings
     * @param splitApps package names for ALLOW/DISALLOW (may be null)
     */
    public void connect(Profile p, String splitMode, List<String> splitApps) throws Exception {
        connect(p, splitMode, splitApps, null);
    }

    public void connect(Profile p, String splitMode, List<String> splitApps,
                        Socks2TunBridge.Descriptor proxy) throws Exception {
        this.proxyDescriptor = proxy != null && proxy.proxy ? proxy : null;
        phase = Phase.CONNECTING;
        charonStarted = false;
        connectStartedAt = System.currentTimeMillis();
        if (!StrongSwanBootstrap.ensureContext(appContext)) {
            throw new IllegalStateException("strongSwan bootstrap failed: "
                    + StrongSwanBootstrap.lastFailure());
        }
        Ikev2CrashLog.clear(appContext);

        Ikev2Config cfg = Ikev2Config.from(p, Prefs.effectiveDnsOverride(appContext));
        if (cfg.gateway.isEmpty()) {
            throw new IllegalArgumentException("IKEv2 server address is required");
        }
        log("IKEv2 starting: gateway=" + cfg.gateway
                + ", type=" + cfg.vpnType().getIdentifier()
                + ", auth=" + cfg.authMode
                + ", username=" + (cfg.username.isEmpty() ? "(none)" : cfg.username));

        VpnProfile vp = toVpnProfile(cfg, splitMode, splitApps);
        writeProfile(vp);
        pendingPassword = cfg.password;
        // Descriptor file for the :ikev2 process (always written, so a stale
        // proxy descriptor can never leak into a later VPN-mode attempt).
        Socks2TunBridge.Descriptor descriptor = proxyDescriptor != null
                ? proxyDescriptor : new Socks2TunBridge.Descriptor();
        descriptor.writeTo(Socks2TunBridge.descriptorFile(appContext, "ikev2"));
        Socks2TunBridge.clearStatus(appContext, "ikev2");
        if (proxyDescriptor != null) {
            log("IKEv2 proxy mode: socketpair + socks2tun local SOCKS5/HTTP on 127.0.0.1:"
                    + proxyDescriptor.socksPort + "/" + proxyDescriptor.httpPort
                    + " (no VpnService TUN/consent; per-app split tunneling does not apply)");
        }

        bound = appContext.bindService(new Intent(appContext, VpnStateService.class),
                connection, Context.BIND_AUTO_CREATE);
        log("IKEv2 bindService(VpnStateService) returned " + bound);
        if (!bound) {
            throw new IllegalStateException(
                    "IKEv2 could not bind VpnStateService — Charon not started");
        }
        main.postDelayed(connectTimeout, CONNECT_TIMEOUT_MS);
    }

    /** Official flow: foreground-service intent with _uuid/password extras. */
    private void startCharon() {
        if (phase != Phase.CONNECTING || charonStarted) return;
        try {
            Intent start = new Intent(appContext, CharonVpnService.class);
            start.putExtra(VpnProfileDataSource.KEY_UUID, Ikev2Config.PROFILE_UUID);
            start.putExtra(VpnProfileDataSource.KEY_PASSWORD, pendingPassword);
            ContextCompat.startForegroundService(appContext, start);
            charonStarted = true;
            log("IKEv2 CharonVpnService started — waiting for CONNECTING");
        } catch (Throwable t) {
            fail("Could not start IKEv2 Charon service: "
                    + Ikev2CrashLog.stackSummary(t) + ". " + diagnostics());
        }
    }

    private void handleState(ConnectionState state) {
        if (state == null || phase == Phase.STOPPING || phase == Phase.DONE) return;
        log("IKEv2 state: " + state);
        switch (state) {
            case CONNECTING:
            case READYFORCONNECT:
            case DISCONNECTING:
                break;
            case CONNECTED:
                if (phase == Phase.CONNECTING) {
                    phase = Phase.CONNECTED;
                    main.removeCallbacks(connectTimeout);
                    if (proxyDescriptor != null) {
                        // Bridge READY precedes CHILD_SA_UP (establish() only
                        // returns the fd once the bridge listens), and the
                        // :ikev2 process recorded the addresses in the status
                        // file for us.
                        String[] status = Socks2TunBridge.readStatus(appContext, "ikev2");
                        if (status != null) {
                            callback.onProxyReady(
                                    status[0] == null ? null : "socks5://" + status[0],
                                    status[1] == null ? null : "http://" + status[1]);
                        } else {
                            log("IKEv2 proxy mode: bridge status file not found yet — "
                                    + "proxy should be on 127.0.0.1:" + proxyDescriptor.socksPort
                                    + "/" + proxyDescriptor.httpPort);
                            callback.onProxyReady(
                                    "socks5://127.0.0.1:" + proxyDescriptor.socksPort,
                                    "http://127.0.0.1:" + proxyDescriptor.httpPort);
                        }
                    }
                    callback.onConnected();
                }
                break;
            case PERMISSION_NOT_GRANTED:
                fail("VPN permission not granted. " + diagnostics());
                break;
            case DISCONNECTED:
            case IDLE:
                if (phase == Phase.CONNECTED) {
                    phase = Phase.DONE;
                    teardown();
                    callback.onDisconnected("IKEv2 tunnel went down. " + diagnostics());
                } else if (phase == Phase.CONNECTING && charonStarted) {
                    // Charon reported an error (auth/lookup/unreachable/generic
                    // all map to DISCONNECTED in VpnStateService.mapState).
                    fail("IKEv2 connection failed. " + diagnostics());
                }
                break;
            default:
                break;
        }
    }

    public void disconnect() {
        if (phase == Phase.DONE) return;
        phase = Phase.STOPPING;
        main.removeCallbacks(connectTimeout);
        teardown();
        phase = Phase.DONE;
    }

    private void fail(String message) {
        if (phase == Phase.STOPPING || phase == Phase.DONE) return;
        phase = Phase.DONE;
        main.removeCallbacks(connectTimeout);
        log("IKEv2 ERROR: " + message);
        teardown();
        callback.onError(message);
    }

    /**
     * Stop Charon and release the TUN/VPN key: stopVPN() resets strongSwan's
     * retry timer and sends DISCONNECT_ACTION; we send that intent directly
     * too (in case the binder is already dead), then unbind. CharonVpnService
     * deinitializes charon and closes the TUN fd, so the key drops.
     */
    private void teardown() {
        IVPNService svc = service;
        if (svc != null) {
            try {
                svc.stopVPN();
            } catch (Throwable t) {
                log("IKEv2 stopVPN warning: " + Ikev2CrashLog.stackSummary(t));
            }
            try {
                svc.unregisterCallback(stateListener);
            } catch (Throwable ignored) {
            }
            service = null;
        }
        try {
            Intent stop = new Intent(appContext, CharonVpnService.class);
            stop.setAction(CharonVpnService.DISCONNECT_ACTION);
            appContext.startService(stop);
        } catch (Throwable ignored) {
        }
        if (bound) {
            bound = false;
            try {
                appContext.unbindService(connection);
            } catch (Throwable ignored) {
            }
        }
    }

    // ---- profile construction (editor fields preserved) ----

    private VpnProfile toVpnProfile(Ikev2Config cfg, String splitMode,
                                    List<String> splitApps) throws Exception {
        VpnProfile vp = new VpnProfile();
        vp.setUUID(cfg.uuid());
        vp.setName(cfg.name);
        vp.setGateway(cfg.gateway);
        vp.setUsername(cfg.username);
        vp.setPassword(cfg.password);
        vp.setVpnType(cfg.vpnType());
        if (!cfg.dnsServers.isEmpty()) {
            // strongSwan splits DNS servers on whitespace only
            vp.setDnsServers(cfg.dnsServers.replace(',', ' '));
            log("IKEv2 DNS servers: " + cfg.dnsServers);
        }
        if (!cfg.localId.isEmpty()) {
            vp.setLocalId(cfg.localId);
            log("IKEv2 local ID: " + cfg.localId);
        }
        if (!cfg.remoteId.isEmpty()) {
            vp.setRemoteId(cfg.remoteId);
            log("IKEv2 remote ID: " + cfg.remoteId);
        }
        if (!cfg.excludedSubnets.isEmpty()) {
            vp.setExcludedSubnets(cfg.excludedSubnets);
            log("IKEv2 excluded subnets: " + cfg.excludedSubnets);
        }
        Integer mtu = cfg.mtuOrNull();
        vp.setMTU(mtu != null ? mtu : 1400);
        log("IKEv2 MTU: " + vp.getMTU() + (mtu == null ? " (default)" : ""));
        vp.setNATKeepAlive(20);
        vp.setFlags(VpnProfile.FLAGS_DISABLE_CRL | VpnProfile.FLAGS_DISABLE_OCSP
                | (proxyDescriptor != null ? VpnProfile.FLAGS_PROXY_MODE : 0));
        vp.setSplitTunneling(0);
        applySplitApps(vp, splitMode, splitApps);
        Integer port = cfg.portOrNull();
        if (port != null && port != 500) {
            vp.setPort(port);
            log("IKEv2 port: " + port);
        } else {
            // 500 is the default; pinning it can block NAT-T float to 4500
            log("IKEv2 port: default (500, NAT-T float to 4500 allowed)");
        }
        if (!cfg.ikeProposal.isEmpty()) {
            vp.setIkeProposal(cfg.ikeProposal);
            log("IKEv2 IKE proposal: " + cfg.ikeProposal);
        }
        if (!cfg.espProposal.isEmpty()) {
            vp.setEspProposal(cfg.espProposal);
            log("IKEv2 ESP proposal: " + cfg.espProposal);
        }
        if (cfg.isCertMode()) {
            if (!cfg.caCertPem.isEmpty()) {
                String alias = importCaCertificate(cfg.caCertPem);
                vp.setCertificateAlias(alias);
                log("IKEv2 CA certificate imported (strongSwan alias " + alias + ")");
            } else {
                log("IKEv2 no CA certificate stored — system trust store");
            }
            if (!cfg.clientCertAlias.isEmpty()) {
                vp.setUserCertificateAlias(cfg.clientCertAlias);
                log("IKEv2 client certificate: Android KeyChain alias "
                        + cfg.clientCertAlias);
            } else if (!cfg.clientCertBase64.isEmpty()) {
                throw new IllegalStateException(
                        "IKEv2 client certificate is not installed in Android KeyChain yet"
                                + " — install/select it in the profile editor");
            } else {
                throw new IllegalStateException(
                        "IKEv2 client certificate is required for Certificate mode");
            }
        } else if (!cfg.caCertPem.isEmpty()) {
            String alias = importCaCertificate(cfg.caCertPem);
            vp.setCertificateAlias(alias);
            log("IKEv2 CA certificate imported for EAP mode (strongSwan alias "
                    + alias + ")");
        }
        return vp;
    }

    private void applySplitApps(VpnProfile vp, String splitMode, List<String> splitApps) {
        if (splitApps == null || splitApps.isEmpty()
                || splitMode == null || "OFF".equals(splitMode)) {
            vp.setSelectedAppsHandling(
                    VpnProfile.SelectedAppsHandling.SELECTED_APPS_DISABLE);
            return;
        }
        TreeSet<String> apps = new TreeSet<>(splitApps);
        if ("ALLOW".equals(splitMode)) {
            vp.setSelectedAppsHandling(
                    VpnProfile.SelectedAppsHandling.SELECTED_APPS_ONLY);
            vp.setSelectedApps(apps);
            log("IKEv2 split tunnel: only " + apps.size() + " selected app(s)");
        } else if ("DISALLOW".equals(splitMode)) {
            vp.setSelectedAppsHandling(
                    VpnProfile.SelectedAppsHandling.SELECTED_APPS_EXCLUDE);
            vp.setSelectedApps(apps);
            log("IKEv2 split tunnel: all except " + apps.size() + " selected app(s)");
        } else {
            vp.setSelectedAppsHandling(
                    VpnProfile.SelectedAppsHandling.SELECTED_APPS_DISABLE);
        }
    }

    private void writeProfile(VpnProfile vp) {
        VpnProfileDataSource ds = new VpnProfileSqlDataSource(appContext);
        ds.open();
        try {
            VpnProfile existing = ds.getVpnProfile(vp.getUUID());
            if (existing != null) ds.deleteVpnProfile(existing);
            VpnProfile inserted = ds.insertProfile(vp);
            VpnProfile check = ds.getVpnProfile(vp.getUUID());
            log("IKEv2 profile saved to strongSwan DB (uuid=" + vp.getUUID()
                    + ", row=" + (inserted != null ? inserted.getId() : 0)
                    + ", readBack=" + (check != null) + ")");
            if (check == null) {
                throw new IllegalStateException(
                        "Could not write the IKEv2 profile into strongSwan's database");
            }
        } finally {
            try {
                ds.close();
            } catch (Exception ignored) {
            }
        }
    }

    private String importCaCertificate(String pem) throws Exception {
        Collection<? extends Certificate> certs = Ikev2Config.parseCertificates(pem);
        if (certs == null || certs.isEmpty()) {
            throw new IllegalArgumentException(
                    "IKEv2 CA certificate is not a valid PEM or DER certificate");
        }
        LocalCertificateStore store = new LocalCertificateStore();
        X509Certificate root = Ikev2Config.rootCertificate(certs);
        String alias = null;
        for (Certificate c : certs) {
            if (!(c instanceof X509Certificate)) continue;
            store.addCertificate(c);
            String a = store.getCertificateAlias(c);
            if (a != null && c.equals(root)) alias = a;
            if (a != null && alias == null) alias = a;
        }
        if (alias == null) {
            throw new IllegalArgumentException(
                    "Could not import IKEv2 CA certificate into strongSwan local store");
        }
        TrustedCertificateManager.getInstance().reset();
        return alias;
    }

    // ---- diagnostics / logging ----

    private void log(String message) {
        if (callback != null) callback.onLog(message);
    }

    /** Redacted charon.log tail + crash/exit diagnostics, persisted for the Log tab. */
    private String diagnostics() {
        StringBuilder sb = new StringBuilder("charon.log tail: ");
        try {
            java.io.File f = new java.io.File(appContext.getFilesDir(), "charon.log");
            if (!f.exists() || f.length() == 0) {
                sb.append("(no charon.log written yet)");
            } else {
                try (java.io.RandomAccessFile raf =
                             new java.io.RandomAccessFile(f, "r")) {
                    long len = raf.length();
                    int n = (int) Math.min(len, 16384);
                    byte[] buf = new byte[n];
                    raf.seek(len - n);
                    raf.readFully(buf);
                    String[] lines = new String(buf, StandardCharsets.UTF_8)
                            .split("\r?\n");
                    int from = Math.max(0, lines.length - 25);
                    for (int i = from; i < lines.length; i++) {
                        String l = lines[i].trim();
                        if (l.isEmpty()) continue;
                        l = Ikev2CrashLog.redact(l);
                        if (l.length() > 220) l = l.substring(0, 220) + "…";
                        sb.append(" | ").append(l);
                    }
                }
            }
        } catch (Throwable t) {
            sb.append("(could not read charon.log: ")
                    .append(t.getClass().getSimpleName()).append(")");
        }
        String crash = Ikev2CrashLog.tail(appContext, 14);
        sb.append(" || ikev2_crash.txt: ").append(crash.isEmpty() ? "(empty)" : crash);
        sb.append(" || exitReason: ")
                .append(Ikev2CrashLog.exitReasons(appContext, connectStartedAt));
        String out = sb.toString();
        try {
            java.io.File df = new java.io.File(appContext.getFilesDir(),
                    "ikev2_last_diag.txt");
            try (java.io.FileOutputStream fos = new java.io.FileOutputStream(df, false)) {
                fos.write((new java.util.Date() + "\n" + out + "\n")
                        .getBytes(StandardCharsets.UTF_8));
            }
        } catch (Throwable ignored) {
        }
        return out;
    }
}
