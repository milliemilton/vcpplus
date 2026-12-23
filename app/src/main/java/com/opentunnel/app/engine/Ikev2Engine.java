package com.opentunnel.app.engine;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.RemoteException;

import androidx.core.content.ContextCompat;

import com.opentunnel.app.model.Profile;
import com.opentunnel.app.util.Prefs;
import com.tim.basevpn.IConnectionStateListener;
import com.tim.basevpn.IVPNService;
import com.tim.basevpn.state.ConnectionState;

import org.strongswan.android.data.VpnProfile;
import org.strongswan.android.data.VpnProfileDataSource;
import org.strongswan.android.logic.CharonVpnService;
import org.strongswan.android.logic.TrustedCertificateManager;
import org.strongswan.android.logic.VpnStateService;
import org.strongswan.android.security.LocalCertificateStore;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collection;

/**
 * Live IKEv2 / IPsec engine: strongSwan (repackaged by io.github.tim06:ikev2 1.1.3,
 * libcharon.so + libstrongswan.so), run in the ":ikev2" process.
 *
 * Flow:
 *   1. write the IKEv2 EAP profile into strongSwan's profile database (fixed UUID)
 *   2. start CharonVpnService (VpnService) with the _uuid/password extras it expects
 *   3. bind VpnStateService via the IVPNService AIDL callback for live ConnectionState
 */
public final class Ikev2Engine {

    private final Context appContext;
    private final EngineCallback callback;
    private final Handler main = new Handler(Looper.getMainLooper());

    private volatile IVPNService service;
    private boolean bound = false;
    private boolean stopping = false;
    private boolean sawConnecting = false;
    private boolean sawConnected = false;
    private boolean finished = false;
    private String lastState = "none";
    private long connectStartedAt = 0L;
    private static final long CONNECT_TIMEOUT_MS = 25000L;

    private final Runnable connectTimeout = new Runnable() {
        @Override
        public void run() {
            if (finished || stopping || sawConnected) return;
            fail("IKEv2 connect timed out after " + (CONNECT_TIMEOUT_MS / 1000) + "s (last state=" + lastState
                    + "). " + diagnostics());
        }
    };

    private final IConnectionStateListener.Stub stateListener = new IConnectionStateListener.Stub() {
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
            IVPNService svc = IVPNService.Stub.asInterface(binder);
            service = svc;
            if (svc == null) {
                main.post(() -> fail("IKEv2 state service binder unavailable"));
                return;
            }
            try {
                svc.registerCallback(stateListener);
                Object st = svc.getState();
                if (callback != null) callback.onLog("IKEv2 state service connected (:ikev2 process up), state=" + st);
                handleState(svc.getState());
            } catch (RemoteException e) {
                main.post(() -> fail("IKEv2 state service error: " + e.getMessage()));
            }
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            service = null;
            if (!stopping) {
                // Small delay so ActivityManager has recorded the process exit reason
                // (getHistoricalProcessExitReasons) before diagnostics() reads it.
                main.postDelayed(() -> {
                    if (!stopping && !finished) {
                        fail("IKEv2 :ikev2 process ended unexpectedly. " + diagnostics());
                    }
                }, 400);
            }
        }
    };

    public Ikev2Engine(Context context, EngineCallback callback) {
        this.appContext = context.getApplicationContext();
        this.callback = callback;
    }

    public void connect(Profile p) throws Exception {
        stopping = false;
        finished = false;
        sawConnecting = false;
        sawConnected = false;
        lastState = "none";
        connectStartedAt = System.currentTimeMillis();
        Ikev2CrashLog.clear(appContext); // drop any crash record from a previous attempt
        String globalDns = Prefs.effectiveDnsOverride(appContext);
        Ikev2Config cfg = Ikev2Config.from(p, globalDns);
        if (cfg.gateway.isEmpty()) throw new IllegalArgumentException("IKEv2 server address is required");
        if (callback != null) {
            callback.onLog("IKEv2 starting: gateway=" + cfg.gateway + ", type=" + cfg.vpnType().getIdentifier()
                    + ", auth=" + cfg.authMode + ", username=" + (cfg.username.isEmpty() ? "(none)" : cfg.username));
        }

        // 1. Persist the profile in strongSwan's database (the wrapper uses one fixed UUID).
        VpnProfile vp = new VpnProfile();
        vp.setUUID(cfg.uuid());
        vp.setName(cfg.name);
        vp.setGateway(cfg.gateway);
        vp.setUsername(cfg.username);
        vp.setPassword(cfg.password);
        vp.setVpnType(cfg.vpnType());
        if (!cfg.dnsServers.isEmpty()) {
            vp.setDnsServers(cfg.dnsServers);
            if (callback != null) callback.onLog("IKEv2 DNS servers: " + cfg.dnsServers);
        }
        // strongSwan VpnProfile advanced fields (real setters on VpnProfile 1.1.3)
        if (!cfg.localId.isEmpty()) {
            vp.setLocalId(cfg.localId);
            if (callback != null) callback.onLog("IKEv2 local ID: " + cfg.localId);
        }
        if (!cfg.remoteId.isEmpty()) {
            vp.setRemoteId(cfg.remoteId);
            if (callback != null) callback.onLog("IKEv2 remote ID: " + cfg.remoteId);
        }
        if (!cfg.excludedSubnets.isEmpty()) {
            vp.setExcludedSubnets(cfg.excludedSubnets);
            if (callback != null) callback.onLog("IKEv2 excluded subnets: " + cfg.excludedSubnets);
        }
        Integer mtu = cfg.mtuOrNull();
        if (mtu != null) {
            vp.setMTU(mtu);
            if (callback != null) callback.onLog("IKEv2 MTU: " + mtu);
        }

        if (cfg.isCertMode()) {
            // CA certificate -> strongSwan LocalCertificateStore; alias "local:<sha1>" is stored in
            // VpnProfile.certificateAlias (read back by TrustedCertificateManager.getCACertificateFromAlias).
            if (!cfg.caCertPem.isEmpty()) {
                String caAlias = importCaCertificate(cfg.caCertPem);
                vp.setCertificateAlias(caAlias);
                if (callback != null) callback.onLog("IKEv2 CA certificate imported (strongSwan alias " + caAlias + ")");
            } else if (callback != null) {
                callback.onLog("IKEv2 no CA certificate stored — strongSwan will use the system trust store");
            }
            // Client certificate + private key: strongSwan's CharonVpnService loads them from the
            // Android KeyChain via VpnProfile.userCertificateAlias (KeyChain.getCertificateChain /
            // KeyChain.getPrivateKey), so an installed KeyChain alias is required at connect time.
            if (!cfg.clientCertAlias.isEmpty()) {
                vp.setUserCertificateAlias(cfg.clientCertAlias);
                if (callback != null) callback.onLog("IKEv2 client certificate: Android KeyChain alias " + cfg.clientCertAlias);
            } else if (!cfg.clientCertBase64.isEmpty()) {
                if (callback != null) {
                    callback.onLog("IKEv2 client certificate (.p12) is stored in the profile but not installed in Android KeyChain — open the profile editor and use Install PKCS#12 / Select KeyChain cert");
                }
                throw new IllegalStateException("IKEv2 client certificate is not installed in Android KeyChain yet — install/select it in the profile editor");
            } else {
                throw new IllegalStateException("IKEv2 client certificate is required for Certificate / EAP-TLS mode");
            }
        } else if (!cfg.caCertPem.isEmpty()) {
            // EAP (username/password) can still pin/trust a private CA supplied by the user.
            String caAlias = importCaCertificate(cfg.caCertPem);
            vp.setCertificateAlias(caAlias);
            if (callback != null) callback.onLog("IKEv2 CA certificate imported for EAP mode (strongSwan alias " + caAlias + ")");
        }
        VpnProfileDataSource ds = new VpnProfileDataSource(appContext);
        ds.open();
        try {
            VpnProfile existing = ds.getVpnProfile(vp.getUUID());
            if (existing != null) ds.deleteVpnProfile(existing);
            long rowId = 0;
            VpnProfile inserted = ds.insertProfile(vp);
            if (inserted != null) rowId = inserted.getId();
            VpnProfile check = ds.getVpnProfile(vp.getUUID());
            if (callback != null) {
                callback.onLog("IKEv2 profile saved to strongSwan DB " + appContext.getDatabasePath("strongswan.db").getAbsolutePath()
                        + " (uuid=" + vp.getUUID() + ", row=" + rowId + ", readBack=" + (check != null) + ")");
            }
            if (check == null) throw new IllegalStateException("Could not write the IKEv2 profile into strongSwan's database");
        } finally {
            try {
                ds.close();
            } catch (Exception ignored) {
            }
        }

        // 2. Bind the state service first so no state transition is missed.
        try {
            bound = appContext.bindService(new Intent(appContext, VpnStateService.class),
                    connection, Context.BIND_AUTO_CREATE);
        } catch (Exception e) {
            bound = false;
            if (callback != null) callback.onLog("IKEv2 bindService(VpnStateService) threw: " + e);
        }
        if (callback != null) callback.onLog("IKEv2 bound to VpnStateService: " + bound);

        // 3. Start CharonVpnService with the same extras VpnStateService.connect() sends.
        Intent start = new Intent(appContext, CharonVpnService.class);
        start.putExtra("_uuid", Ikev2Config.PROFILE_UUID);
        start.putExtra("password", cfg.password);
        try {
            ContextCompat.startForegroundService(appContext, start);
        } catch (Exception e) {
            fail("Could not start IKEv2 service: " + e);
            return;
        }
        main.removeCallbacks(connectTimeout);
        main.postDelayed(connectTimeout, CONNECT_TIMEOUT_MS);
    }

    /**
     * Parses the CA PEM and imports it into strongSwan's LocalCertificateStore (app-private
     * file "certificate-<sha1>"). Returns the alias to store in VpnProfile.certificateAlias.
     */
    private String importCaCertificate(String pem) throws Exception {
        StrongSwanBootstrap.ensureContext(appContext);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        Collection<? extends Certificate> certs = cf.generateCertificates(
                new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8)));
        if (certs == null || certs.isEmpty()) {
            throw new IllegalArgumentException("IKEv2 CA certificate is not a valid PEM certificate");
        }
        LocalCertificateStore localStore = new LocalCertificateStore();
        String alias = null;
        for (Certificate c : certs) {
            if (!(c instanceof X509Certificate)) continue;
            boolean added = localStore.addCertificate(c);
            String a = localStore.getCertificateAlias(c);
            if (added && a != null && alias == null) alias = a;
        }
        if (alias == null) {
            throw new IllegalArgumentException("Could not import IKEv2 CA certificate into strongSwan local store");
        }
        TrustedCertificateManager.getInstance().reset();
        return alias;
    }

    private void handleState(ConnectionState state) {
        if (state == null || stopping || finished) return;
        if (state.name().equals(lastState)) return;
        lastState = state.name();
        if (callback != null) callback.onLog("IKEv2 state: " + state);
        switch (state) {
            case CONNECTING:
            case READYFORCONNECT:
                sawConnecting = true;
                break;
            case CONNECTED:
                if (!sawConnected) {
                    sawConnected = true;
                    main.removeCallbacks(connectTimeout);
                    callback.onConnected();
                }
                break;
            case DISCONNECTING:
                break;
            case PERMISSION_NOT_GRANTED:
                fail("VPN permission not granted");
                break;
            case DISCONNECTED:
            case IDLE:
                if (sawConnected) {
                    finished = true;
                    callback.onDisconnected("IKEv2 tunnel went down");
                } else if (sawConnecting) {
                    fail("IKEv2 connection failed (last state=" + lastState + "). " + diagnostics());
                } else if (lastState != null) {
                    // VpnStateService started in DISABLED/DISCONNECTED before CharonVpnService ran:
                    // keep waiting for the watchdog instead of failing immediately.
                }
                break;
            default:
                break;
        }
    }

    private void fail(String message) {
        if (stopping || finished) return;
        finished = true;
        main.removeCallbacks(connectTimeout);
        callback.onError(message);
    }

    /**
     * Redacted diagnostics: strongSwan charon.log tail + :ikev2 crash stack trace
     * (ikev2_crash.txt, written by the :ikev2 process UncaughtExceptionHandler) + the
     * ActivityManager historical exit reason (API 30+: REASON_CRASH / REASON_CRASH_NATIVE /
     * REASON_ANR, exit status/signal and description). App files are shared across processes.
     */
    private String diagnostics() {
        StringBuilder sb = new StringBuilder("charon.log tail: ");
        try {
            java.io.File f = new java.io.File(appContext.getFilesDir(), "charon.log");
            if (!f.exists() || f.length() == 0) {
                sb.append("(no charon.log written yet)");
            } else {
                java.io.RandomAccessFile raf = new java.io.RandomAccessFile(f, "r");
                long len = raf.length();
                int n = (int) Math.min(len, 4096);
                byte[] buf = new byte[n];
                raf.seek(len - n);
                raf.readFully(buf);
                raf.close();
                String[] lines = new String(buf, StandardCharsets.UTF_8).split("\r?\n");
                int from = Math.max(0, lines.length - 10);
                for (int i = from; i < lines.length; i++) {
                    String l = lines[i].trim();
                    if (l.isEmpty()) continue;
                    l = Ikev2CrashLog.redact(l);
                    if (l.length() > 220) l = l.substring(0, 220) + "…";
                    sb.append(" | ").append(l);
                }
            }
        } catch (Throwable t) {
            sb.append("(could not read charon.log: ").append(t.getClass().getSimpleName()).append(")");
        }
        String crash = Ikev2CrashLog.tail(appContext, 14);
        sb.append(" || ikev2_crash.txt: ").append(crash.isEmpty() ? "(empty)" : crash);
        sb.append(" || exitReason: ").append(Ikev2CrashLog.exitReasons(appContext, connectStartedAt));
        return sb.toString();
    }

    public void disconnect() {
        stopping = true;
        main.removeCallbacks(connectTimeout);
        IVPNService svc = service;
        if (svc != null) {
            try {
                svc.stopVPN();
            } catch (RemoteException ignored) {
            }
        } else {
            try {
                Intent stop = new Intent(appContext, CharonVpnService.class);
                stop.setAction(CharonVpnService.DISCONNECT_ACTION);
                appContext.startService(stop);
            } catch (Exception ignored) {
            }
        }
        unbind();
    }

    private void unbind() {
        IVPNService svc = service;
        if (svc != null) {
            try {
                svc.unregisterCallback(stateListener);
            } catch (Exception ignored) {
            }
        }
        service = null;
        if (bound) {
            bound = false;
            try {
                appContext.unbindService(connection);
            } catch (Exception ignored) {
            }
        }
    }
}
