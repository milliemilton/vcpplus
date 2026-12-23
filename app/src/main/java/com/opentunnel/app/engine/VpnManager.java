package com.opentunnel.app.engine;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Handler;
import android.os.Looper;
import android.widget.Toast;

import androidx.core.content.ContextCompat;

import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;
import com.opentunnel.app.service.OpenConnectVpnService;
import com.opentunnel.app.service.OpenVpnXorVpnService;
import com.opentunnel.app.service.XrayProxyService;
import com.opentunnel.app.service.XrayVpnService;
import com.opentunnel.app.util.Formats;
import com.opentunnel.app.util.Prefs;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Central connection orchestrator: owns the active engine (Xray via XrayVpnService,
 * WireGuard via the official Go backend, AmneziaWG via the AmneziaWG Go backend,
 * OpenVPN via OpenVpnXorVpnService (OpenVPN 2.7 + XOR + real auth-user-pass + obfs4proxy),
 * OpenConnect via OpenConnectVpnService (libopenconnect JNI), IKEv2 via strongSwan
 * CharonVpnService, SSTP via the vpnprotocols-sstp 3.x runtime), live traffic sampling
 * (60 s ring buffer), per-profile log ring buffers and session usage accounting.
 */
public final class VpnManager {

    public enum Status {
        DISCONNECTED, CONNECTING, CONNECTED, ERROR
    }

    public static final int REQUEST_VPN_CONSENT = 9001;
    private static final int LOG_CAPACITY = 500;
    private static final int SAMPLE_COUNT = 60;

    public interface Listener {
        void onVpnState(Status status, String profileId, String profileName, String message);

        void onVpnLog(String profileId, String line);

        void onVpnTraffic(String profileId);
    }

    private static VpnManager instance;

    private final Context appContext;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService engineExec = Executors.newSingleThreadExecutor();
    private final ExecutorService statsExec = Executors.newSingleThreadExecutor();
    private final CopyOnWriteArrayList<Listener> listeners = new CopyOnWriteArrayList<>();

    private final Map<String, ArrayDeque<String>> logs = new HashMap<>();

    private volatile Status status = Status.DISCONNECTED;
    private volatile String activeProfileId = null;
    private volatile String activeProfileName = null;
    private volatile String activeEngine = null; // "XRAY" (also SSH VPN via Xray TUN) | "XRAY_PROXY" | "SSH_PROXY" | "WIREGUARD" | "AMNEZIAWG" | "AMNEZIAWG_PROXY" | "OPENVPN" | "OPENVPN_PROXY" | "OPENCONNECT" | "OPENCONNECT_PROXY" | "IKEV2" | "IKEV2_PROXY" | "SSTP" | "SSTP_PROXY"

    /** Base engine tag without the _PROXY suffix ("" when none). */
    private static String baseEngine(String engine) {
        if (engine == null) return "";
        return engine.endsWith("_PROXY") ? engine.substring(0, engine.length() - 6) : engine;
    }

    private boolean isActiveBase(String base) {
        return base.equals(baseEngine(activeEngine));
    }
    private volatile String lastMessage = "";

    private WireGuardEngine wgEngine;
    private AmneziaWgEngine amneziaEngine;
    private SshTunnelManager sshProxyTunnel;
    private Ikev2Engine ikev2Engine;
    private SstpEngine sstpEngine;
    private boolean stopping = false;
    private String pendingConsentProfileId = null;
    // Connect-attempt generation: callbacks/cleanup from an older attempt (or an
    // older engine instance) must never disconnect or fail a newer attempt.
    private final ConnectAttemptGuard attemptGuard = new ConnectAttemptGuard();
    private volatile long attemptGen = 0L;

    // Proxy mode (Xray local SOCKS5/HTTP) listening addresses while connected
    private volatile String proxyListenSocks = null;
    private volatile String proxyListenHttp = null;

    // TrafficStats uid counters baseline (OpenVPN / IKEv2 / SSTP)
    private long uidPrevRx = 0;
    private long uidPrevTx = 0;
    private boolean uidHavePrev = false;

    // Traffic
    private final long[] dlRates = new long[SAMPLE_COUNT];
    private final long[] ulRates = new long[SAMPLE_COUNT];
    private long sessionRx = 0;
    private long sessionTx = 0;
    private long sessionStartMs = 0;
    private long lastTotalsRx = 0;
    private long lastTotalsTx = 0;
    private boolean haveLastTotals = false;
    private long lastSampleMs = 0;
    private boolean ticking = false;

    private VpnManager(Context context) {
        this.appContext = context.getApplicationContext();
    }

    public static synchronized VpnManager get(Context context) {
        if (instance == null) instance = new VpnManager(context);
        return instance;
    }

    // ------------------------------------------------------------------
    // Listeners / state
    // ------------------------------------------------------------------

    public void addListener(Listener l) {
        if (l != null && !listeners.contains(l)) listeners.add(l);
    }

    public void removeListener(Listener l) {
        listeners.remove(l);
    }

    public Status getStatus() {
        return status;
    }

    public String getActiveProfileId() {
        return activeProfileId;
    }

    public String getActiveProfileName() {
        return activeProfileName;
    }

    public boolean isActive(String profileId) {
        return profileId != null && profileId.equals(activeProfileId) && status != Status.DISCONNECTED;
    }

    public String getLastMessage() {
        return lastMessage;
    }

    public String getProxyListenSocks() {
        return proxyListenSocks;
    }

    public String getProxyListenHttp() {
        return proxyListenHttp;
    }

    /** Re-posts the live foreground notification (if any) after the status bar icon changed. */
    public static void refreshActiveNotification(Context context) {
        try {
            if (com.opentunnel.app.service.XrayVpnService.current != null) {
                com.opentunnel.app.service.XrayVpnService.refreshForegroundNotification();
            }
        } catch (Throwable ignored) {
        }
        try {
            if (com.opentunnel.app.service.XrayProxyService.current != null) {
                com.opentunnel.app.service.XrayProxyService.refreshForegroundNotification();
            }
        } catch (Throwable ignored) {
        }
        try {
            if (com.opentunnel.app.service.OpenVpnXorVpnService.current != null) {
                com.opentunnel.app.service.OpenVpnXorVpnService.refreshForegroundNotification();
            }
        } catch (Throwable ignored) {
        }
        try {
            if (com.opentunnel.app.service.OpenConnectVpnService.current != null) {
                com.opentunnel.app.service.OpenConnectVpnService.refreshForegroundNotification();
            }
        } catch (Throwable ignored) {
        }
    }

    public boolean isProxyModeActive() {
        String e = activeEngine;
        return e != null && e.endsWith("_PROXY") && status == Status.CONNECTED;
    }

    private void setState(Status st, String profileId, String message) {
        this.status = st;
        this.lastMessage = message == null ? "" : message;
        final String name = activeProfileName;
        for (Listener l : listeners) {
            l.onVpnState(st, profileId, name, this.lastMessage);
        }
        try {
            VpnStateNotifier.notifyChanged(appContext);
        } catch (Throwable ignored) {
        }
    }

    private void dispatchLog(String profileId, String line) {
        for (Listener l : listeners) {
            if (l != null) l.onVpnLog(profileId, line);
        }
    }

    /** Visible rejection: log + toast (never silently swallow a connect click). */
    private void rejectVisibly(String profileId, String message) {
        if (profileId != null) log(profileId, message);
        main.post(() -> {
            try {
                Toast.makeText(appContext, message, Toast.LENGTH_LONG).show();
            } catch (Throwable ignored) {
            }
        });
    }

    // ------------------------------------------------------------------
    // Persisted last-connect log/error (survives process death; shown on detail)
    // ------------------------------------------------------------------

    public static final String LAST_CONNECT_LOG_FILE = "last_connect_log.txt";

    public java.io.File lastConnectLogFile() {
        return new java.io.File(appContext.getFilesDir(), LAST_CONNECT_LOG_FILE);
    }

    /** Persists the current per-profile log + terminal message to files/. */
    public void persistLastConnectLog(String profileId, String message) {
        if (profileId == null) return;
        try {
            StringBuilder sb = new StringBuilder();
            sb.append("profileId=").append(profileId).append('\n');
            sb.append("time=").append(new java.util.Date()).append('\n');
            sb.append("status=").append(status).append('\n');
            sb.append("message=").append(message == null ? "" : message).append('\n');
            sb.append("--- log ---\n");
            for (String line : getLogs(profileId)) sb.append(line).append('\n');
            String crash = Ikev2CrashLog.tail(appContext, 20);
            if (!crash.isEmpty()) sb.append("ikev2_crash.txt: ").append(crash).append('\n');
            String mainCrash = Ikev2CrashLog.mainTail(appContext, 20);
            if (!mainCrash.isEmpty()) sb.append("main_crash.txt: ").append(mainCrash).append('\n');
            java.io.File f = lastConnectLogFile();
            try (java.io.FileOutputStream out = new java.io.FileOutputStream(f, false)) {
                out.write(sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                out.flush();
            }
        } catch (Throwable ignored) {
        }
    }

    /** Persisted last-connect log text for a profile, or "" when none/other profile. */
    public String persistedLastConnectLog(String profileId) {
        try {
            java.io.File f = lastConnectLogFile();
            if (!f.exists() || f.length() == 0) return "";
            byte[] buf = new byte[(int) Math.min(f.length(), 65536)];
            try (java.io.FileInputStream in = new java.io.FileInputStream(f)) {
                int n = in.read(buf);
                if (n <= 0) return "";
                String text = new String(buf, 0, n, java.nio.charset.StandardCharsets.UTF_8);
                if (profileId != null && !text.startsWith("profileId=" + profileId + "\n")) return "";
                return text;
            }
        } catch (Throwable t) {
            return "";
        }
    }

    // ------------------------------------------------------------------
    // Connect / disconnect
    // ------------------------------------------------------------------

    /**
     * Entry point from UI. Handles validation, Phase-2 notice, VPN consent and
     * engine dispatch. Must be called on the main thread with a foreground Activity
     * for the consent dialog.
     */
    public void connect(Activity activity, String profileId) {
        ProfileStore store = ProfileStore.get(appContext);
        final Profile p = store.get(profileId);
        if (p == null) {
            rejectVisibly(profileId, "Cannot connect: profile not found");
            setState(Status.ERROR, profileId, "Profile not found");
            return;
        }

        if (status == Status.CONNECTING || status == Status.CONNECTED) {
            if (profileId.equals(activeProfileId)) {
                rejectVisibly(profileId, "Already " + status.name().toLowerCase(java.util.Locale.ROOT)
                        + " — ignoring duplicate connect tap");
                return;
            }
            // Switching profiles: disconnect current engine first, then reconnect.
            disconnect();
            main.postDelayed(() -> connect(activity, profileId), 350);
            return;
        }

        String error = p.validate();
        if (error != null) {
            clearLogForConnect(profileId);
            log(profileId, "Cannot connect: " + error);
            activeProfileId = null;
            activeProfileName = p.displayName();
            setState(Status.ERROR, profileId, error);
            return;
        }

        if (p.protocol != Profile.Protocol.XRAY && p.protocol != Profile.Protocol.WIREGUARD
                && p.protocol != Profile.Protocol.AMNEZIAWG
                && p.protocol != Profile.Protocol.OPENVPN && p.protocol != Profile.Protocol.OPENCONNECT
                && p.protocol != Profile.Protocol.IKEV2 && p.protocol != Profile.Protocol.SSTP
                && p.protocol != Profile.Protocol.SSH && p.protocol != Profile.Protocol.SHADOWSOCKS) {
            clearLogForConnect(profileId);
            activeProfileId = null;
            activeProfileName = p.displayName();
            String msg = p.protocol.title + " engine is not available in this build";
            log(profileId, msg);
            setState(Status.DISCONNECTED, profileId, msg);
            return;
        }

        GlobalSettings settings = Prefs.getSettings(appContext);
        if (settings.isProxyMode()) {
            // Proxy mode (0.6.1: every protocol) runs without a VpnService
            // TUN — Xray/SSH natively, the TUN-only engines via a socketpair
            // + socks2tun bridge — so no VPN consent dialog is needed.
            connectGranted(profileId);
            return;
        }

        // Every engine runs on Android's VpnService, so all of them share the same consent.
        Intent consent = VpnService.prepare(appContext);
        if (consent != null) {
            pendingConsentProfileId = profileId;
            if (activity != null) {
                log(profileId, "Requesting VPN permission");
                activity.startActivityForResult(consent, REQUEST_VPN_CONSENT);
            } else {
                log(profileId, "Cannot connect: VPN permission is required");
                setState(Status.DISCONNECTED, profileId, "VPN permission is required");
            }
            return;
        }
        connectGranted(profileId);
    }

    /** Called by activities from onActivityResult for REQUEST_VPN_CONSENT. */
    public void onConsentResult(int requestCode, int resultCode) {
        if (requestCode != REQUEST_VPN_CONSENT) return;
        String id = pendingConsentProfileId;
        pendingConsentProfileId = null;
        if (id == null) return;
        if (resultCode == Activity.RESULT_OK) {
            connectGranted(id);
        } else {
            log(id, "VPN permission denied by user");
            Profile p = ProfileStore.get(appContext).get(id);
            activeProfileName = p != null ? p.displayName() : null;
            setState(Status.DISCONNECTED, id, "VPN permission denied");
        }
    }

    /** Connects assuming VPN consent is already granted (also used for retries). */
    public void connectGranted(final String profileId) {
        final ProfileStore store = ProfileStore.get(appContext);
        final Profile p = store.get(profileId);
        if (p == null) {
            rejectVisibly(profileId, "Cannot connect: profile not found");
            setState(Status.ERROR, profileId, "Profile not found");
            return;
        }
        if (status == Status.CONNECTING || status == Status.CONNECTED) {
            rejectVisibly(profileId, "Already " + status.name().toLowerCase(java.util.Locale.ROOT)
                    + " (" + activeProfileName + ") — ignoring connect request");
            return;
        }
        final long gen = attemptGuard.begin();
        attemptGen = gen;

        String error = p.validate();
        if (error != null) {
            log(profileId, "Cannot connect: " + error);
            activeProfileName = p.displayName();
            setState(Status.ERROR, profileId, error);
            return;
        }

        GlobalSettings settings = Prefs.getSettings(appContext);
        boolean proxyMode = settings.isProxyMode();
        final Socks2TunBridge.Descriptor proxyDescriptor = proxyMode
                ? new Socks2TunBridge.Descriptor(true, settings.proxySocksPort,
                        settings.proxyHttpPort, settings.proxyLocalhostOnly)
                : null;

        clearingLog(profileId);
        Prefs.setLastProfileId(appContext, profileId);
        activeProfileId = profileId;
        activeProfileName = p.displayName();
        stopping = false;
        proxyListenSocks = null;
        proxyListenHttp = null;
        resetTraffic();
        sessionStartMs = 0;

        log(profileId, "Connecting — " + p.protocolLine() + " @ " + p.hostPort());
        String globalDns = settings.globalDnsOverride();
        if (globalDns != null) log(profileId, "Global DNS override active: " + globalDns);
        setState(Status.CONNECTING, profileId, "Connecting");

        if ((p.protocol == Profile.Protocol.XRAY || p.protocol == Profile.Protocol.SHADOWSOCKS
                || p.protocol == Profile.Protocol.WIREGUARD) && proxyMode) {
            activeEngine = "XRAY_PROXY";
            if (p.protocol == Profile.Protocol.WIREGUARD) {
                log(profileId, "Proxy mode (WireGuard): starting local SOCKS5/HTTP proxy via Xray-core's built-in wireguard outbound (no VpnService / TUN)");
            } else {
                log(profileId, "Proxy mode: starting local SOCKS5/HTTP proxy (no VpnService / TUN)");
            }
            Intent i = new Intent(appContext, XrayProxyService.class);
            i.setAction(XrayProxyService.ACTION_START);
            i.putExtra(XrayProxyService.EXTRA_PROFILE_ID, profileId);
            i.putExtra(XrayProxyService.EXTRA_SOCKS_PORT, settings.proxySocksPort);
            i.putExtra(XrayProxyService.EXTRA_HTTP_PORT, settings.proxyHttpPort);
            i.putExtra(XrayProxyService.EXTRA_LOCALHOST_ONLY, settings.proxyLocalhostOnly);
            try {
                ContextCompat.startForegroundService(appContext, i);
            } catch (Exception e) {
                activeEngine = null;
                log(profileId, "ERROR: could not start proxy service: " + e.getMessage());
                setState(Status.ERROR, profileId, "Could not start proxy service");
            }
        } else if (p.protocol == Profile.Protocol.XRAY || p.protocol == Profile.Protocol.SHADOWSOCKS) {
            activeEngine = "XRAY";
            Intent i = new Intent(appContext, XrayVpnService.class);
            i.setAction(XrayVpnService.ACTION_START);
            i.putExtra(XrayVpnService.EXTRA_PROFILE_ID, profileId);
            try {
                ContextCompat.startForegroundService(appContext, i);
            } catch (Exception e) {
                activeEngine = null;
                log(profileId, "ERROR: could not start VPN service: " + e.getMessage());
                setState(Status.ERROR, profileId, "Could not start VPN service");
            }
        } else if (p.protocol == Profile.Protocol.SSH && proxyMode) {
            activeEngine = "SSH_PROXY";
            int configuredPort = SshTunnelManager.parseSocksPort(p.sshSocksPort);
            final int reqPort = configuredPort > 0 ? configuredPort : settings.proxySocksPort;
            log(profileId, "Engine: SSH tunnel (jsch 0.2.25) — proxy mode SOCKS5 on 127.0.0.1:" + reqPort);
            final SshTunnelManager mgr = new SshTunnelManager(p, reqPort, line -> log(profileId, line));
            sshProxyTunnel = mgr;
            engineExec.execute(() -> {
                try {
                    final int port = mgr.start();
                    main.post(() -> {
                        if (!"SSH_PROXY".equals(activeEngine) || !profileId.equals(activeProfileId) || stopping) {
                            mgr.stop();
                            return;
                        }
                        proxyListenSocks = SshTunnelManager.proxyUrl(port);
                        proxyListenHttp = null;
                        sessionStartMs = System.currentTimeMillis();
                        log(profileId, "Proxy mode connected — listening on " + proxyListenSocks + " (SOCKS5 via SSH tunnel)");
                        setState(Status.CONNECTED, profileId, "Connected (SSH proxy mode)");
                        startTicking();
                    });
                } catch (Throwable e) {
                    final String msg = describe(e);
                    main.post(() -> {
                        if (!"SSH_PROXY".equals(activeEngine) || !profileId.equals(activeProfileId)) return;
                        activeEngine = null;
                        finishSessionAndSetState(Status.ERROR, profileId, "SSH tunnel failed: " + msg);
                        Prefs.setLastProfileId(appContext, profileId);
                    });
                }
            });
        } else if (p.protocol == Profile.Protocol.SSH) {
            // SSH VPN mode: XrayVpnService starts the SSH tunnel and chains Xray's tun inbound
            // to the local SOCKS5 listener (XrayConfigBuilder.buildSshVpn).
            activeEngine = "XRAY";
            log(profileId, "Engine: SSH tunnel (jsch 0.2.25) + Xray TUN inbound -> local SOCKS5");
            Intent i = new Intent(appContext, XrayVpnService.class);
            i.setAction(XrayVpnService.ACTION_START);
            i.putExtra(XrayVpnService.EXTRA_PROFILE_ID, profileId);
            try {
                ContextCompat.startForegroundService(appContext, i);
            } catch (Exception e) {
                activeEngine = null;
                log(profileId, "ERROR: could not start VPN service: " + e.getMessage());
                setState(Status.ERROR, profileId, "Could not start VPN service");
            }
        } else if (p.protocol == Profile.Protocol.WIREGUARD) {
            activeEngine = "WIREGUARD";
            if (wgEngine == null) wgEngine = new WireGuardEngine(appContext);
            final WireGuardEngine engine = wgEngine;
            engineExec.execute(() -> {
                try {
                    engine.connect(p, new WireGuardEngine.Callback() {
                        @Override
                        public void onConnected() {
                            main.post(() -> handleWireGuardConnected(profileId));
                        }

                        @Override
                        public void onDisconnected() {
                            main.post(() -> handleWireGuardUnexpectedDown(profileId));
                        }

                        @Override
                        public void onError(String message) {
                            main.post(() -> handleEngineError(profileId, message));
                        }
                    });
                } catch (Throwable e) {
                    final String msg = e instanceof Exception
                            ? WireGuardEngine.describeError((Exception) e)
                            : Ikev2CrashLog.stackSummary(e);
                    main.post(() -> handleEngineError(profileId, msg));
                }
            });
        } else if (p.protocol == Profile.Protocol.OPENVPN) {
            activeEngine = proxyMode ? "OPENVPN_PROXY" : "OPENVPN";
            String obfs = OpenVpnObfs.mode(p);
            log(profileId, "Engine: OpenVPN 2.7 (libopenvpn-xor.so)"
                    + (OpenVpnObfs.MODE_XOR.equals(obfs) ? " — XOR scramble active" : "")
                    + (OpenVpnXorEngine.usesObfs(p) ? " + " + OpenVpnObfs.mode(p).toLowerCase(java.util.Locale.ROOT) + " via obfs4proxy" : "")
                    + (OpenVpnConfigBuilder.hasUserPasswordAuth(p) ? " — auth-user-pass via management" : ""));
            if (proxyMode) {
                log(profileId, "Proxy mode (OpenVPN): socketpair + socks2tun bridge — local SOCKS5/HTTP on 127.0.0.1:"
                        + settings.proxySocksPort + "/" + settings.proxyHttpPort + " (no VpnService TUN/consent)");
            }
            Intent i = new Intent(appContext, OpenVpnXorVpnService.class);
            i.setAction(OpenVpnXorVpnService.ACTION_START);
            i.putExtra(OpenVpnXorVpnService.EXTRA_PROFILE_ID, profileId);
            i.putExtra(OpenVpnXorVpnService.EXTRA_PROXY_MODE, proxyMode);
            i.putExtra(OpenVpnXorVpnService.EXTRA_SOCKS_PORT, settings.proxySocksPort);
            i.putExtra(OpenVpnXorVpnService.EXTRA_HTTP_PORT, settings.proxyHttpPort);
            i.putExtra(OpenVpnXorVpnService.EXTRA_LOCALHOST_ONLY, settings.proxyLocalhostOnly);
            try {
                ContextCompat.startForegroundService(appContext, i);
            } catch (Exception e) {
                activeEngine = null;
                log(profileId, "ERROR: could not start OpenVPN service: " + e.getMessage());
                setState(Status.ERROR, profileId, "Could not start OpenVPN service");
            }
        } else if (p.protocol == Profile.Protocol.AMNEZIAWG) {
            activeEngine = proxyMode ? "AMNEZIAWG_PROXY" : "AMNEZIAWG";
            log(profileId, "Engine: AmneziaWG (libawg-go.so, AmneziaWG Android tunnel)"
                    + (proxyMode ? " — proxy mode: native awgTurnOn on a socketpair + socks2tun bridge, local SOCKS5/HTTP on 127.0.0.1:"
                            + settings.proxySocksPort + "/" + settings.proxyHttpPort + " (no VpnService TUN/consent)" : ""));
            if (amneziaEngine == null) amneziaEngine = new AmneziaWgEngine(appContext);
            final AmneziaWgEngine engine = amneziaEngine;
            engineExec.execute(() -> {
                try {
                    AmneziaWgEngine.Callback awgCallback = new AmneziaWgEngine.Callback() {
                        @Override
                        public void onConnected() {
                            main.post(() -> handleAmneziaConnected(profileId));
                        }

                        @Override
                        public void onDisconnected() {
                            main.post(() -> handleAmneziaUnexpectedDown(profileId));
                        }

                        @Override
                        public void onError(String message) {
                            main.post(() -> handleEngineError(profileId, message));
                        }

                        @Override
                        public void onProxyReady(String socksUrl, String httpUrl) {
                            main.post(() -> applyProxyReady(profileId, socksUrl, httpUrl));
                        }

                        @Override
                        public void onLog(String message) {
                            log(profileId, message);
                        }
                    };
                    if (proxyMode) {
                        engine.connectProxy(p, proxyDescriptor, awgCallback);
                    } else {
                        engine.connect(p, awgCallback);
                    }
                } catch (Throwable e) {
                    final String msg = e instanceof Exception
                            ? AmneziaWgEngine.describeError((Exception) e)
                            : Ikev2CrashLog.stackSummary(e);
                    main.post(() -> handleEngineError(profileId, msg));
                }
            });
        } else if (p.protocol == Profile.Protocol.IKEV2) {
            activeEngine = proxyMode ? "IKEV2_PROXY" : "IKEV2";
            if (proxyMode) {
                log(profileId, "Proxy mode (IKEv2): socketpair + socks2tun bridge in the :ikev2 process — local SOCKS5/HTTP on 127.0.0.1:"
                        + settings.proxySocksPort + "/" + settings.proxyHttpPort + " (no VpnService TUN/consent)");
            }
            final String effIkeSplit = GlobalSettings.effectiveSplitMode(p, settings);
            final java.util.List<String> effIkeSplitApps =
                    GlobalSettings.effectiveSplitApps(p, settings);
            final Ikev2Engine[] engineRef = new Ikev2Engine[1];
            final Ikev2Engine engine = new Ikev2Engine(appContext, new EngineCallback() {
                @Override
                public void onConnected() {
                    main.post(() -> onLibraryEngineConnected("IKEV2", profileId, "IKEv2", gen, engineRef[0]));
                }

                @Override
                public void onDisconnected(String message) {
                    main.post(() -> onLibraryEngineDisconnected("IKEV2", profileId, message, gen, engineRef[0]));
                }

                @Override
                public void onError(String message) {
                    main.post(() -> onLibraryEngineError("IKEV2", profileId, message, gen, engineRef[0]));
                }

                @Override
                public void onLog(String message) {
                    log(profileId, message);
                }

                @Override
                public void onProxyReady(String socksUrl, String httpUrl) {
                    main.post(() -> applyProxyReady(profileId, socksUrl, httpUrl));
                }
            });
            engineRef[0] = engine;
            ikev2Engine = engine;
            engineExec.execute(() -> {
                try {
                    engine.connect(p, effIkeSplit, effIkeSplitApps, proxyDescriptor);
                } catch (Throwable t) {
                    final String msg = "IKEv2 connect failed: " + Ikev2CrashLog.stackSummary(t);
                    log(profileId, "ERROR: " + msg);
                    main.post(() -> onLibraryEngineError("IKEV2", profileId, msg, gen, engine));
                }
            });
        } else if (p.protocol == Profile.Protocol.SSTP) {
            activeEngine = proxyMode ? "SSTP_PROXY" : "SSTP";
            if (proxyMode) {
                log(profileId, "Proxy mode (SSTP): socketpair + socks2tun bridge in the :sstp process — local SOCKS5/HTTP on 127.0.0.1:"
                        + settings.proxySocksPort + "/" + settings.proxyHttpPort + " (no VpnService TUN/consent)");
            }
            String effSstpSplit = GlobalSettings.effectiveSplitMode(p, settings);
            if ("DISALLOW".equals(effSstpSplit)) {
                log(profileId, "Note: SSTP engine supports an allow-list of apps only; DISALLOW split mode is applied as full tunnel");
            } else if ("ALLOW".equals(effSstpSplit)) {
                log(profileId, "SSTP split tunnel allow-list: " + GlobalSettings.effectiveSplitApps(p, settings).size() + " app(s)");
            }
            final SstpEngine[] sstpRef = new SstpEngine[1];
            final SstpEngine engine = new SstpEngine(appContext, new EngineCallback() {
                @Override
                public void onConnected() {
                    main.post(() -> onLibraryEngineConnected("SSTP", profileId, "SSTP", gen, sstpRef[0]));
                }

                @Override
                public void onDisconnected(String message) {
                    main.post(() -> onLibraryEngineDisconnected("SSTP", profileId, message, gen, sstpRef[0]));
                }

                @Override
                public void onError(String message) {
                    main.post(() -> onLibraryEngineError("SSTP", profileId, message, gen, sstpRef[0]));
                }

                @Override
                public void onLog(String message) {
                    log(profileId, message);
                }

                @Override
                public void onProxyReady(String socksUrl, String httpUrl) {
                    main.post(() -> applyProxyReady(profileId, socksUrl, httpUrl));
                }
            });
            sstpRef[0] = engine;
            sstpEngine = engine;
            engineExec.execute(() -> {
                try {
                    engine.connect(p, proxyDescriptor);
                } catch (Throwable t) {
                    final String msg = "SSTP connect failed: " + Ikev2CrashLog.stackSummary(t);
                    log(profileId, "ERROR: " + msg);
                    main.post(() -> onLibraryEngineError("SSTP", profileId, msg, gen, engine));
                }
            });
        } else if (p.protocol == Profile.Protocol.OPENCONNECT) {
            activeEngine = proxyMode ? "OPENCONNECT_PROXY" : "OPENCONNECT";
            log(profileId, "Engine: OpenConnect (libopenconnect.so JNI)"
                    + (proxyMode ? " — proxy mode: socketpair + socks2tun bridge, local SOCKS5/HTTP on 127.0.0.1:"
                            + settings.proxySocksPort + "/" + settings.proxyHttpPort + " (no VpnService TUN/consent)" : ""));
            Intent i = new Intent(appContext, OpenConnectVpnService.class);
            i.setAction(OpenConnectVpnService.ACTION_START);
            i.putExtra(OpenConnectVpnService.EXTRA_PROFILE_ID, profileId);
            i.putExtra(OpenConnectVpnService.EXTRA_PROXY_MODE, proxyMode);
            i.putExtra(OpenConnectVpnService.EXTRA_SOCKS_PORT, settings.proxySocksPort);
            i.putExtra(OpenConnectVpnService.EXTRA_HTTP_PORT, settings.proxyHttpPort);
            i.putExtra(OpenConnectVpnService.EXTRA_LOCALHOST_ONLY, settings.proxyLocalhostOnly);
            try {
                ContextCompat.startForegroundService(appContext, i);
            } catch (Exception e) {
                activeEngine = null;
                log(profileId, "ERROR: could not start OpenConnect service: " + e.getMessage());
                setState(Status.ERROR, profileId, "Could not start OpenConnect service");
            }
        }
    }

    private static String describe(Throwable e) {
        if (e == null) return "unknown error";
        String m = e.getMessage();
        return m == null || m.isEmpty() ? e.getClass().getSimpleName() : m;
    }

    /**
     * Called when a socks2tun bridge reports READY (OpenVPN/OpenConnect
     * services directly; IKEv2/SSTP/AmneziaWG via their engine callbacks).
     * Records the listening addresses; CONNECTED itself is still gated on
     * the engine reporting its tunnel up, which only happens after READY.
     */
    public void onProxyBridgeReady(final String profileId, final String socksUrl, final String httpUrl) {
        main.post(() -> applyProxyReady(profileId, socksUrl, httpUrl));
    }

    private void applyProxyReady(String profileId, String socksUrl, String httpUrl) {
        String e = activeEngine;
        if (e == null || !e.endsWith("_PROXY") || !profileId.equals(activeProfileId)) return;
        proxyListenSocks = socksUrl;
        proxyListenHttp = httpUrl;
        log(profileId, "Proxy bridge listening on " + socksUrl + " (SOCKS5) and " + httpUrl + " (HTTP)");
    }

    private boolean isStaleAttempt(String engineTag, String profileId, long gen, Object engine) {
        if (!attemptGuard.isCurrent(gen)) return true;
        if (!engineTag.equals(baseEngine(activeEngine)) || !profileId.equals(activeProfileId)) return true;
        if ("IKEV2".equals(engineTag) && engine != null && engine != ikev2Engine) return true;
        if ("SSTP".equals(engineTag) && engine != null && engine != sstpEngine) return true;
        return false;
    }

    private void onLibraryEngineConnected(String engineTag, String profileId, String label,
                                          long gen, Object engine) {
        if (stopping) return;
        if (isStaleAttempt(engineTag, profileId, gen, engine)) {
            log(profileId, engineTag + " connected callback from a stale attempt — ignoring");
            return;
        }
        if (status == Status.CONNECTED) return;
        sessionStartMs = System.currentTimeMillis();
        boolean proxy = activeEngine != null && activeEngine.endsWith("_PROXY");
        log(profileId, label + (proxy ? " proxy tunnel is up — listening on "
                + proxyListenSocks + " (SOCKS5) and " + proxyListenHttp + " (HTTP)" : " tunnel is up"));
        setState(Status.CONNECTED, profileId, proxy ? "Connected (proxy mode)" : "Connected");
        startTicking();
    }

    private void onLibraryEngineDisconnected(String engineTag, String profileId, String message,
                                             long gen, Object engine) {
        if (stopping) return;
        if (isStaleAttempt(engineTag, profileId, gen, engine)) {
            log(profileId, engineTag + " disconnected callback from a stale attempt — ignoring: " + message);
            return;
        }
        log(profileId, message);
        cleanupLibraryEngine(engineTag, engine);
        activeEngine = null;
        finishSessionAndSetState(Status.ERROR, profileId, message);
        maybeRetry(profileId);
    }

    private void onLibraryEngineError(String engineTag, String profileId, String message,
                                      long gen, Object engine) {
        if (isStaleAttempt(engineTag, profileId, gen, engine)) {
            log(profileId, engineTag + " error from a stale attempt — ignoring: " + message);
            return;
        }
        cleanupLibraryEngine(engineTag, engine);
        handleEngineError(profileId, message);
    }

    /**
     * Releases the engine instance after a failure/drop — but only when it is still
     * the current engine, so cleanup of an old attempt cannot disconnect a newer one.
     */
    private void cleanupLibraryEngine(String engineTag, Object engine) {
        try {
            if ("IKEV2".equals(engineTag)) {
                if (ikev2Engine != null && (engine == null || engine == ikev2Engine)) {
                    ikev2Engine.disconnect();
                    ikev2Engine = null;
                }
            } else if ("SSTP".equals(engineTag)) {
                if (sstpEngine != null && (engine == null || engine == sstpEngine)) {
                    sstpEngine.disconnect();
                    sstpEngine = null;
                }
            }
        } catch (Throwable t) {
            if (activeProfileId != null) {
                log(activeProfileId, engineTag + " cleanup warning: " + Ikev2CrashLog.stackSummary(t));
            }
        }
    }

    private void handleWireGuardConnected(String profileId) {
        if (!"WIREGUARD".equals(activeEngine) || !profileId.equals(activeProfileId)) return;
        if (status == Status.CONNECTED) return;
        if (stopping) return;
        sessionStartMs = System.currentTimeMillis();
        log(profileId, "WireGuard tunnel is up");
        setState(Status.CONNECTED, profileId, "Connected");
        startTicking();
    }

    private void handleWireGuardUnexpectedDown(String profileId) {
        if (!"WIREGUARD".equals(activeEngine) || stopping) return;
        log(profileId, "WireGuard tunnel went down unexpectedly");
        activeEngine = null;
        finishSessionAndSetState(Status.ERROR, profileId, "WireGuard tunnel went down");
        maybeRetry(profileId);
    }

    private void handleAmneziaConnected(String profileId) {
        if (!isActiveBase("AMNEZIAWG") || !profileId.equals(activeProfileId)) return;
        if (status == Status.CONNECTED) return;
        if (stopping) return;
        sessionStartMs = System.currentTimeMillis();
        boolean proxy = "AMNEZIAWG_PROXY".equals(activeEngine);
        log(profileId, proxy ? "AmneziaWG proxy tunnel is up — listening on "
                + proxyListenSocks + " (SOCKS5) and " + proxyListenHttp + " (HTTP)"
                : "AmneziaWG tunnel is up");
        setState(Status.CONNECTED, profileId, proxy ? "Connected (proxy mode)" : "Connected");
        startTicking();
    }

    private void handleAmneziaUnexpectedDown(String profileId) {
        if (!isActiveBase("AMNEZIAWG") || stopping) return;
        log(profileId, "AmneziaWG tunnel went down unexpectedly");
        activeEngine = null;
        finishSessionAndSetState(Status.ERROR, profileId, "AmneziaWG tunnel went down");
        maybeRetry(profileId);
    }

    private void handleEngineError(String profileId, String message) {
        if (!profileId.equals(activeProfileId)) return;
        activeEngine = null;
        log(profileId, "ERROR: " + message);
        finishSessionAndSetState(Status.ERROR, profileId, message);
        persistLastConnectLog(profileId, message);
        // Never auto-retry when the user denied VPN consent; that needs user interaction.
        if (message != null && message.toLowerCase().contains("permission")) return;
        maybeRetry(profileId);
    }

    /** Called by XrayVpnService when the core is running. */
    public void onXrayConnected(final String profileId) {
        main.post(() -> {
            if (!"XRAY".equals(activeEngine) || !profileId.equals(activeProfileId)) return;
            if (stopping) return;
            sessionStartMs = System.currentTimeMillis();
            log(profileId, "Connected");
            setState(Status.CONNECTED, profileId, "Connected");
            startTicking();
        });
    }

    /** Called by XrayVpnService after the core stopped. */
    public void onXrayStopped(final String profileId) {
        main.post(() -> {
            if (!"XRAY".equals(activeEngine) || !profileId.equals(activeProfileId)) {
                // Already finalised by disconnect(), or belongs to a previous profile.
                return;
            }
            activeEngine = null;
            finishSessionAndSetState(Status.DISCONNECTED, profileId, "Disconnected");
        });
    }

    /** Called by XrayVpnService on startup failure. */
    public void onXrayError(final String profileId, final String message) {
        main.post(() -> {
            if (!"XRAY".equals(activeEngine) || !profileId.equals(activeProfileId)) return;
            activeEngine = null;
            finishSessionAndSetState(Status.ERROR, profileId, message);
            maybeRetry(profileId);
        });
    }

    /** Called by XrayProxyService when the local SOCKS5/HTTP listeners are up (Proxy mode). */
    public void onXrayProxyConnected(final String profileId, final String socksUrl, final String httpUrl) {
        main.post(() -> {
            if (!"XRAY_PROXY".equals(activeEngine) || !profileId.equals(activeProfileId)) return;
            if (stopping) return;
            proxyListenSocks = socksUrl;
            proxyListenHttp = httpUrl;
            sessionStartMs = System.currentTimeMillis();
            log(profileId, "Proxy mode connected — listening on " + socksUrl + " (SOCKS5) and " + httpUrl + " (HTTP)");
            setState(Status.CONNECTED, profileId, "Connected (proxy mode)");
            startTicking();
        });
    }

    /** Called by XrayProxyService after the proxy core stopped. */
    public void onXrayProxyStopped(final String profileId) {
        main.post(() -> {
            if (!"XRAY_PROXY".equals(activeEngine) || !profileId.equals(activeProfileId)) return;
            activeEngine = null;
            finishSessionAndSetState(Status.DISCONNECTED, profileId, "Disconnected");
        });
    }

    /** Called by XrayProxyService on startup failure. */
    public void onXrayProxyError(final String profileId, final String message) {
        main.post(() -> {
            if (!"XRAY_PROXY".equals(activeEngine) || !profileId.equals(activeProfileId)) return;
            activeEngine = null;
            finishSessionAndSetState(Status.ERROR, profileId, message);
            maybeRetry(profileId);
        });
    }

    /** Called by OpenVpnXorVpnService when OpenVPN reports STATE CONNECTED. */
    public void onOpenVpnConnected(final String profileId) {
        main.post(() -> {
            if (!isActiveBase("OPENVPN") || !profileId.equals(activeProfileId)) return;
            if (stopping) return;
            sessionStartMs = System.currentTimeMillis();
            boolean proxy = "OPENVPN_PROXY".equals(activeEngine);
            log(profileId, proxy ? "OpenVPN proxy tunnel is up — listening on "
                    + proxyListenSocks + " (SOCKS5) and " + proxyListenHttp + " (HTTP)"
                    : "OpenVPN tunnel is up");
            setState(Status.CONNECTED, profileId, proxy ? "Connected (proxy mode)" : "Connected");
            startTicking();
        });
    }

    /** Called by OpenVpnXorVpnService after the OpenVPN process stopped. */
    public void onOpenVpnStopped(final String profileId) {
        main.post(() -> {
            if (!isActiveBase("OPENVPN") || !profileId.equals(activeProfileId)) return;
            activeEngine = null;
            finishSessionAndSetState(Status.DISCONNECTED, profileId, "Disconnected");
        });
    }

    /** Called by OpenVpnXorVpnService on startup/auth failure. */
    public void onOpenVpnError(final String profileId, final String message) {
        main.post(() -> {
            if (!isActiveBase("OPENVPN") || !profileId.equals(activeProfileId)) return;
            activeEngine = null;
            finishSessionAndSetState(Status.ERROR, profileId, message);
            maybeRetry(profileId);
        });
    }

    /** Called by OpenConnectVpnService when the OpenConnect tunnel is up. */
    public void onOpenConnectConnected(final String profileId) {
        main.post(() -> {
            if (!isActiveBase("OPENCONNECT") || !profileId.equals(activeProfileId)) return;
            if (stopping) return;
            sessionStartMs = System.currentTimeMillis();
            boolean proxy = "OPENCONNECT_PROXY".equals(activeEngine);
            log(profileId, proxy ? "OpenConnect proxy tunnel is up — listening on "
                    + proxyListenSocks + " (SOCKS5) and " + proxyListenHttp + " (HTTP)"
                    : "OpenConnect tunnel is up");
            setState(Status.CONNECTED, profileId, proxy ? "Connected (proxy mode)" : "Connected");
            startTicking();
        });
    }

    /** Called by OpenConnectVpnService after the OpenConnect session ended. */
    public void onOpenConnectStopped(final String profileId) {
        main.post(() -> {
            if (!isActiveBase("OPENCONNECT") || !profileId.equals(activeProfileId)) return;
            activeEngine = null;
            finishSessionAndSetState(Status.DISCONNECTED, profileId, "Disconnected");
        });
    }

    /** Called by OpenConnectVpnService on startup/auth failure. */
    public void onOpenConnectError(final String profileId, final String message) {
        main.post(() -> {
            if (!isActiveBase("OPENCONNECT") || !profileId.equals(activeProfileId)) return;
            activeEngine = null;
            finishSessionAndSetState(Status.ERROR, profileId, message);
            maybeRetry(profileId);
        });
    }

    private void finishSessionAndSetState(Status st, String profileId, String message) {
        stopTicking();
        finalizeSession();
        proxyListenSocks = null;
        proxyListenHttp = null;
        setState(st, profileId, message);
        if (st == Status.ERROR) persistLastConnectLog(profileId, message);
    }

    public void disconnect() {
        String engine = baseEngine(activeEngine);
        // XRAY_PROXY / SSH_PROXY keep their dedicated branches below.
        if ("XRAY_PROXY".equals(activeEngine) || "SSH_PROXY".equals(activeEngine)) {
            engine = activeEngine;
        }
        String id = activeProfileId;
        if (engine == null && status == Status.DISCONNECTED) return;
        if (id != null) log(id, "Disconnecting");
        stopping = true;
        attemptGuard.invalidate();
        if ("XRAY_PROXY".equals(engine)) {
            Intent stop = new Intent(appContext, XrayProxyService.class);
            stop.setAction(XrayProxyService.ACTION_STOP);
            try {
                appContext.startService(stop);
            } catch (Exception ignored) {
            }
            activeEngine = null;
            proxyListenSocks = null;
            proxyListenHttp = null;
            stopTicking();
            finalizeSession();
            setState(Status.DISCONNECTED, id, "Disconnected");
        } else if ("XRAY".equals(engine)) {
            // Tell the service to stop; finalise state immediately for responsive UI.
            Intent stop = new Intent(appContext, XrayVpnService.class);
            stop.setAction(XrayVpnService.ACTION_STOP);
            try {
                appContext.startService(stop);
            } catch (Exception ignored) {
            }
            activeEngine = null;
            stopTicking();
            finalizeSession();
            setState(Status.DISCONNECTED, id, "Disconnected");
        } else if ("WIREGUARD".equals(engine)) {
            final WireGuardEngine engineRef = wgEngine;
            engineExec.execute(() -> {
                try {
                    if (engineRef != null) engineRef.disconnect();
                } catch (Exception e) {
                    log(id, "WireGuard stop warning: " + WireGuardEngine.describeError(e));
                }
                main.post(() -> {
                    if ("WIREGUARD".equals(activeEngine)) activeEngine = null;
                    if (status != Status.DISCONNECTED || activeEngine != null) {
                        stopTicking();
                        finalizeSession();
                        setState(Status.DISCONNECTED, id, "Disconnected");
                    }
                });
            });
        } else if ("OPENVPN".equals(engine)) {
            // OpenVPN 2.7 service (libopenvpn-xor.so); stop it and finalise immediately.
            Intent stop = new Intent(appContext, OpenVpnXorVpnService.class);
            stop.setAction(OpenVpnXorVpnService.ACTION_STOP);
            try {
                appContext.startService(stop);
            } catch (Exception ignored) {
            }
            activeEngine = null;
            stopTicking();
            finalizeSession();
            setState(Status.DISCONNECTED, id, "Disconnected");
        } else if ("OPENCONNECT".equals(engine)) {
            Intent stop = new Intent(appContext, OpenConnectVpnService.class);
            stop.setAction(OpenConnectVpnService.ACTION_STOP);
            try {
                appContext.startService(stop);
            } catch (Exception ignored) {
            }
            activeEngine = null;
            stopTicking();
            finalizeSession();
            setState(Status.DISCONNECTED, id, "Disconnected");
        } else if ("AMNEZIAWG".equals(engine)) {
            final AmneziaWgEngine engineRef = amneziaEngine;
            engineExec.execute(() -> {
                try {
                    if (engineRef != null) engineRef.disconnect();
                } catch (Exception e) {
                    log(id, "AmneziaWG stop warning: " + AmneziaWgEngine.describeError(e));
                }
                main.post(() -> {
                    if (isActiveBase("AMNEZIAWG")) activeEngine = null;
                    if (status != Status.DISCONNECTED || activeEngine != null) {
                        stopTicking();
                        finalizeSession();
                        setState(Status.DISCONNECTED, id, "Disconnected");
                    }
                });
            });
        } else if ("SSH_PROXY".equals(engine)) {
            final SshTunnelManager mgr = sshProxyTunnel;
            sshProxyTunnel = null;
            engineExec.execute(() -> {
                try {
                    if (mgr != null) mgr.stop();
                } catch (Exception e) {
                    log(id, "SSH stop warning: " + e.getMessage());
                }
                main.post(() -> {
                    if ("SSH_PROXY".equals(activeEngine)) activeEngine = null;
                    proxyListenSocks = null;
                    proxyListenHttp = null;
                    stopTicking();
                    finalizeSession();
                    setState(Status.DISCONNECTED, id, "Disconnected");
                });
            });
        } else if ("IKEV2".equals(engine)) {
            try {
                if (ikev2Engine != null) ikev2Engine.disconnect();
            } catch (Throwable e) {
                log(id, "IKEv2 stop warning: " + Ikev2CrashLog.stackSummary(e));
            }
            ikev2Engine = null;
            activeEngine = null;
            stopTicking();
            finalizeSession();
            setState(Status.DISCONNECTED, id, "Disconnected");
        } else if ("SSTP".equals(engine)) {
            try {
                if (sstpEngine != null) sstpEngine.disconnect();
            } catch (Throwable e) {
                log(id, "SSTP stop warning: " + Ikev2CrashLog.stackSummary(e));
            }
            sstpEngine = null;
            activeEngine = null;
            stopTicking();
            finalizeSession();
            setState(Status.DISCONNECTED, id, "Disconnected");
        } else {
            activeEngine = null;
            stopTicking();
            finalizeSession();
            setState(Status.DISCONNECTED, id, "Disconnected");
        }
    }

    private void maybeRetry(final String profileId) {
        Profile p = ProfileStore.get(appContext).get(profileId);
        if (p == null || !p.retryOnError) return;
        int seconds = 10;
        if (p.setRetry) {
            try {
                seconds = Math.max(1, Integer.parseInt(p.retrySeconds.trim()));
            } catch (Exception ignored) {
            }
        }
        final int delay = seconds;
        log(profileId, "Retry on error enabled — retrying in " + delay + "s");
        main.postDelayed(() -> {
            if (profileId.equals(activeProfileId) && status == Status.ERROR) {
                status = Status.DISCONNECTED;
                connectGranted(profileId);
            }
        }, delay * 1000L);
    }

    // ------------------------------------------------------------------
    // Traffic sampling
    // ------------------------------------------------------------------

    private void resetTraffic() {
        synchronized (this) {
            for (int i = 0; i < SAMPLE_COUNT; i++) {
                dlRates[i] = 0;
                ulRates[i] = 0;
            }
            sessionRx = 0;
            sessionTx = 0;
            lastTotalsRx = 0;
            lastTotalsTx = 0;
            haveLastTotals = false;
            uidPrevRx = 0;
            uidPrevTx = 0;
            uidHavePrev = false;
            lastSampleMs = 0;
        }
    }

    private void startTicking() {
        if (ticking) return;
        ticking = true;
        lastSampleMs = System.currentTimeMillis();
        main.postDelayed(tickRunnable, 1000);
    }

    private void stopTicking() {
        ticking = false;
        main.removeCallbacks(tickRunnable);
    }

    private final Runnable tickRunnable = new Runnable() {
        @Override
        public void run() {
            if (!ticking || status != Status.CONNECTED) return;
            final String engine = "XRAY_PROXY".equals(activeEngine) || "SSH_PROXY".equals(activeEngine)
                    ? activeEngine : baseEngine(activeEngine);
            final String id = activeProfileId;
            if ("XRAY".equals(engine)) {
                final XrayVpnService svc = XrayVpnService.current;
                if (svc != null) {
                    statsExec.execute(() -> {
                        long[] delta = svc.pollTraffic();
                        main.post(() -> applyTrafficSample(id, delta));
                    });
                }
            } else if ("XRAY_PROXY".equals(engine)) {
                final XrayProxyService svc = XrayProxyService.current;
                if (svc != null) {
                    statsExec.execute(() -> {
                        long[] delta = svc.pollTraffic();
                        main.post(() -> applyTrafficSample(id, delta));
                    });
                }
            } else if ("IKEV2".equals(engine) || "SSTP".equals(engine) || "SSH_PROXY".equals(engine)) {
                // strongSwan / SSTP do not expose byte counters through the wrapper APIs;
                // sample the whole app UID with android.net.TrafficStats instead (all tunnel
                // data flows through this UID, including the :ikev2/:sstp processes).
                // Guards against UNSUPPORTED (-1) and negative counter resets.
                final int uid = android.os.Process.myUid();
                statsExec.execute(() -> {
                    long curRx = android.net.TrafficStats.getUidRxBytes(uid);
                    long curTx = android.net.TrafficStats.getUidTxBytes(uid);
                    main.post(() -> {
                        if (!TrafficStatsSampler.isValidTotal(curRx, curTx)) {
                            applyTrafficSample(id, new long[]{0, 0});
                            return;
                        }
                        long[] delta = TrafficStatsSampler.delta(uidPrevRx, uidPrevTx, curRx, curTx, uidHavePrev);
                        uidPrevRx = curRx;
                        uidPrevTx = curTx;
                        uidHavePrev = true;
                        applyTrafficSample(id, delta);
                    });
                });
            } else if ("OPENVPN".equals(engine)) {
                final OpenVpnXorVpnService svc = OpenVpnXorVpnService.current;
                if (svc != null) {
                    statsExec.execute(() -> {
                        long[] totals = svc.trafficTotals();
                        main.post(() -> applyTotalsSample(id, totals));
                    });
                }
            } else if ("OPENCONNECT".equals(engine)) {
                final OpenConnectVpnService svc = OpenConnectVpnService.current;
                if (svc != null) {
                    statsExec.execute(() -> {
                        long[] totals = svc.trafficTotals();
                        main.post(() -> applyTotalsSample(id, totals));
                    });
                }
            } else if ("AMNEZIAWG".equals(engine)) {
                final AmneziaWgEngine awg = amneziaEngine;
                if (awg != null) {
                    statsExec.execute(() -> {
                        long[] totals = awg.trafficTotals();
                        main.post(() -> applyTotalsSample(id, totals));
                    });
                }
            } else if ("WIREGUARD".equals(engine)) {
                final WireGuardEngine wg = wgEngine;
                if (wg != null) {
                    statsExec.execute(() -> {
                        long[] totals = wg.trafficTotals();
                        main.post(() -> applyTotalsSample(id, totals));
                    });
                }
            }
            if (ticking && status == Status.CONNECTED) {
                main.postDelayed(this, 1000);
            }
        }
    };

    /** Converts cumulative {rx,tx} totals (WireGuard / AmneziaWG / OpenVPN / OpenConnect) to a per-tick delta. */
    private void applyTotalsSample(String profileId, long[] totals) {
        if (totals == null) {
            applyTrafficSample(profileId, new long[]{0, 0});
            return;
        }
        long[] delta;
        synchronized (VpnManager.this) {
            if (haveLastTotals) {
                delta = new long[]{Math.max(0, totals[0] - lastTotalsRx), Math.max(0, totals[1] - lastTotalsTx)};
            } else {
                delta = new long[]{totals[0], totals[1]};
            }
            lastTotalsRx = totals[0];
            lastTotalsTx = totals[1];
            haveLastTotals = true;
        }
        applyTrafficSample(profileId, delta);
    }

    private void applyTrafficSample(String profileId, long[] delta) {
        if (status != Status.CONNECTED) return;
        long rx = delta == null ? 0 : Math.max(0, delta[0]);
        long tx = delta == null ? 0 : Math.max(0, delta[1]);
        long now = System.currentTimeMillis();
        long dtMs = lastSampleMs == 0 ? 1000 : Math.max(200, now - lastSampleMs);
        lastSampleMs = now;
        long dlRate = rx * 1000 / dtMs;
        long ulRate = tx * 1000 / dtMs;
        synchronized (this) {
            for (int i = 0; i < SAMPLE_COUNT - 1; i++) {
                dlRates[i] = dlRates[i + 1];
                ulRates[i] = ulRates[i + 1];
            }
            dlRates[SAMPLE_COUNT - 1] = dlRate;
            ulRates[SAMPLE_COUNT - 1] = ulRate;
            sessionRx += rx;
            sessionTx += tx;
        }
        for (Listener l : listeners) {
            if (l != null) l.onVpnTraffic(profileId);
        }
    }

    private void finalizeSession() {
        long rx;
        long tx;
        long start;
        synchronized (this) {
            rx = sessionRx;
            tx = sessionTx;
            start = sessionStartMs;
            sessionStartMs = 0;
        }
        if (start > 0 && activeProfileId != null) {
            long dur = Math.max(0, System.currentTimeMillis() - start);
            ProfileStore.get(appContext).addUsage(activeProfileId, rx, tx, dur);
        }
    }

    public synchronized long[] getDlRates() {
        return dlRates.clone();
    }

    public synchronized long[] getUlRates() {
        return ulRates.clone();
    }

    public synchronized long getSessionRx() {
        return sessionRx;
    }

    public synchronized long getSessionTx() {
        return sessionTx;
    }

    public synchronized long getSessionStartMs() {
        return sessionStartMs;
    }

    // ------------------------------------------------------------------
    // Logs
    // ------------------------------------------------------------------

    public void log(String profileId, String line) {
        if (profileId == null) return;
        String formatted = Formats.time() + "  " + line;
        synchronized (logs) {
            ArrayDeque<String> q = logs.computeIfAbsent(profileId, k -> new ArrayDeque<>());
            q.addLast(formatted);
            while (q.size() > LOG_CAPACITY) q.removeFirst();
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            dispatchLog(profileId, formatted);
        } else {
            main.post(() -> dispatchLog(profileId, formatted));
        }
    }

    private void clearLogForConnect(String profileId) {
        clearingLog(profileId);
    }

    private void clearingLog(String profileId) {
        synchronized (logs) {
            logs.remove(profileId);
        }
    }

    public List<String> getLogs(String profileId) {
        synchronized (logs) {
            ArrayDeque<String> q = logs.get(profileId);
            if (q == null) return new ArrayList<>();
            return new ArrayList<>(q);
        }
    }

    public void clearLogs(String profileId) {
        synchronized (logs) {
            logs.remove(profileId);
        }
        dispatchLog(profileId, "");
    }

    public String dumpLogs(String profileId) {
        List<String> lines = getLogs(profileId);
        StringBuilder sb = new StringBuilder();
        for (String l : lines) sb.append(l).append('\n');
        return sb.toString();
    }
}
