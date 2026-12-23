package com.opentunnel.app.service;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.IpPrefix;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.system.Os;
import android.system.OsConstants;

import com.opentunnel.app.R;
import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.engine.NetUtils;
import com.opentunnel.app.engine.Obfs4ProxyManager;
import com.opentunnel.app.engine.ObfsRelay;
import com.opentunnel.app.engine.OpenVpnObfs;
import com.opentunnel.app.engine.OpenVpnXorEngine;
import com.opentunnel.app.engine.Socks2TunBridge;
import com.opentunnel.app.engine.VpnManager;
import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;
import com.opentunnel.app.ui.ProfileListActivity;
import com.opentunnel.app.util.AppIconManager;
import com.opentunnel.app.util.Prefs;

import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * VpnService running the bundled OpenVPN 2.7 binary (libopenvpn-xor.so — OpenVPN 2 + the
 * Tunnelblick XOR scramble patch). OpenVPN is launched with {@code --config stdin} and
 * drives this service over a unix-domain management socket:
 *
 *   OpenVPN -> app: >HOLD, >NEED-OK (PROTECTFD, DNSSERVER, ROUTE, IFCONFIG, OPENTUN, ...),
 *                   >PASSWORD (real auth-user-pass credentials!), >STATE, >BYTECOUNT
 *   app -> OpenVPN: hold release, bytecount 1, state on, needok '<type>' ok|cancel,
 *                   username/password '<type>' <value>, plus the TUN fd via SCM_RIGHTS.
 *
 * For obfs3/obfs4 profiles the config's remote is rewritten to a local TCP relay that
 * speaks the obfs4proxy SOCKS5 pluggable-transport protocol (RFC 1929 username carries
 * cert=...;iat-mode=...).
 */
public class OpenVpnXorVpnService extends VpnService {

    public static final String ACTION_START = "com.opentunnel.app.action.OPENVPN_START";
    public static final String ACTION_STOP = "com.opentunnel.app.action.OPENVPN_STOP";
    public static final String EXTRA_PROFILE_ID = "profileId";
    public static final String EXTRA_PROXY_MODE = "proxyMode";
    public static final String EXTRA_SOCKS_PORT = "proxySocksPort";
    public static final String EXTRA_HTTP_PORT = "proxyHttpPort";
    public static final String EXTRA_LOCALHOST_ONLY = "proxyLocalhostOnly";
    /** Live service instance (used by VpnManager for traffic polling). */
    public static volatile OpenVpnXorVpnService current;

    private static final String CHANNEL_ID = "opentunnel_vpn";
    private static final int NOTIF_ID = 1002;

    private final Object lock = new Object();
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    // Stop/teardown NEVER queued behind startTunnel on `worker`.
    private final ExecutorService stopExecutor = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());

    private volatile boolean running = false;
    private String profileId;
    private Profile profile;
    private String globalDnsOverride;

    private Process process;
    private LocalServerSocket serverSocket;
    private LocalSocket serverSocketLocal;
    private LocalSocket mgmtSocket;
    private String mgmtPath;
    private Obfs4ProxyManager obfsManager;
    private ObfsRelay obfsRelay;

    private final ConcurrentLinkedQueue<FileDescriptor> fdQueue = new ConcurrentLinkedQueue<>();
    // PROTECTFD waits happen here, never on the management thread: the ancillary fd
    // arrives on a later management read, which a blocked management thread cannot do.
    private final ExecutorService protectExecutor = Executors.newSingleThreadExecutor();
    private final Object tunLock = new Object();
    private volatile int configVerb = 4;
    private volatile boolean xorActive = false;
    private volatile OpenVpnXorEngine.ConfigIntent configIntent = new OpenVpnXorEngine.ConfigIntent();
    private final AtomicLong bytecountEvents = new AtomicLong(0);
    private volatile boolean bytecountDataLogged = false;
    private TunConfig tunConfig = new TunConfig();
    private TunConfig lastTunConfig = null;
    private ParcelFileDescriptor tunInterface;
    private volatile boolean connectedSent = false;
    private volatile boolean ended = false;
    private final AtomicBoolean stopRequested = new AtomicBoolean(false);
    private volatile long lastRx = 0;
    private volatile long lastTx = 0;
    // Proxy mode (0.6.1): socketpair + socks2tun bridge instead of a TUN.
    // No Builder.establish()/protect() — the service is started without VPN
    // consent and only hosts the OpenVPN process + bridge.
    private volatile boolean proxyMode = false;
    private volatile int proxySocksPort = 10808;
    private volatile int proxyHttpPort = 10809;
    private volatile boolean proxyLocalhostOnly = true;
    private Socks2TunBridge bridge;
    private ParcelFileDescriptor proxyEngineEnd;

    @Override
    public void onCreate() {
        super.onCreate();
        current = this;
        createChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            stopExecutor.execute(this::stopTunnel);
            return START_NOT_STICKY;
        }
        String id = intent == null ? null : intent.getStringExtra(EXTRA_PROFILE_ID);
        if (id == null || id.isEmpty()) {
            stopSelf();
            return START_NOT_STICKY;
        }
        proxyMode = intent.getBooleanExtra(EXTRA_PROXY_MODE, false);
        proxySocksPort = intent.getIntExtra(EXTRA_SOCKS_PORT, 10808);
        proxyHttpPort = intent.getIntExtra(EXTRA_HTTP_PORT, 10809);
        proxyLocalhostOnly = intent.getBooleanExtra(EXTRA_LOCALHOST_ONLY, true);
        startForegroundNotification();
        stopRequested.set(false);
        worker.execute(() -> startTunnel(id));
        return START_NOT_STICKY;
    }

    private void createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) {
                NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "VPN status", NotificationManager.IMPORTANCE_LOW);
                ch.setShowBadge(false);
                nm.createNotificationChannel(ch);
            }
        }
    }

    /** Re-builds the foreground notification with the currently selected status bar icon. */
    public static void refreshForegroundNotification() {
        OpenVpnXorVpnService s = current;
        if (s != null) {
            try {
                s.startForegroundNotification();
            } catch (Throwable ignored) {
            }
        }
    }

    private void startForegroundNotification() {
        Intent open = new Intent(this, ProfileListActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? PendingIntent.FLAG_IMMUTABLE : 0);
        PendingIntent pi = PendingIntent.getActivity(this, 0, open, piFlags);
        Notification.Builder b;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            b = new Notification.Builder(this, CHANNEL_ID);
        } else {
            b = new Notification.Builder(this);
        }
        b.setSmallIcon(AppIconManager.getMonoIconRes(this))
                .setContentTitle("VPN Client Pro+")
                .setContentText(proxyMode ? "OpenVPN proxy mode (local SOCKS5/HTTP)" : "OpenVPN tunnel active")
                .setOngoing(true)
                .setContentIntent(pi);
        startForeground(NOTIF_ID, b.build());
    }

    // ------------------------------------------------------------------
    // Connect
    // ------------------------------------------------------------------

    private void startTunnel(String id) {
        VpnManager vm = VpnManager.get(this);
        if (stopRequested.get()) return;
        ended = false;
        connectedSent = false;
        lastRx = 0;
        lastTx = 0;
        closeOrphanFds();
        synchronized (tunLock) {
            tunConfig = new TunConfig();
            lastTunConfig = null;
        }
        bytecountEvents.set(0);
        bytecountDataLogged = false;

        Profile p;
        synchronized (lock) {
            if (running) {
                if (id.equals(profileId)) return;
                teardownProcesses();
            }
            ProfileStore store = ProfileStore.get(this);
            p = store.get(id);
            if (p == null) {
                vm.onOpenVpnError(id, "Profile not found");
                stopForegroundCompat();
                stopSelf();
                return;
            }
            profileId = id;
            profile = p;
            running = true;
        }
        vm.log(id, "Starting OpenVPN 2 engine (OpenVPN 2.7 + XOR scramble, libopenvpn-xor.so)"
                + (proxyMode ? " — proxy mode: socketpair + socks2tun local SOCKS5/HTTP, no VpnService TUN/consent" : ""));
        try {
            globalDnsOverride = Prefs.effectiveDnsOverride(this);
            if (globalDnsOverride != null) vm.log(id, "Global DNS override active: " + globalDnsOverride);

            String nativeDir = getApplicationInfo().nativeLibraryDir;
            File exe = new File(nativeDir, "libopenvpn-xor.so");
            if (!exe.exists()) {
                reportError(id, "libopenvpn-xor.so is not installed in " + nativeDir);
                return;
            }
            if (!exe.canExecute()) {
                //noinspection ResultOfMethodCallIgnored
                exe.setExecutable(true);
                if (!exe.canExecute()) {
                    reportError(id, "libopenvpn-xor.so is not executable: " + exe);
                    return;
                }
            }

            // ---- Optional obfs3 / obfs4 pluggable transport ----
            int relayPort = 0;
            if (stopRequested.get()) {
                cleanup();
                stopForegroundCompat();
                cancelNotification();
                stopSelf();
                return;
            }
            if (OpenVpnXorEngine.usesObfs(p)) {
                String transport = Obfs4ProxyManager.transportFor(p);
                vm.log(id, "Obfuscation: " + transport + " via bundled obfs4proxy (libobfs4proxy.so)");
                obfsManager = new Obfs4ProxyManager(this, p, msg -> vm.log(id, msg));
                obfsManager.start();
                int socksPort = obfsManager.portFor(transport);
                if (socksPort <= 0) {
                    reportError(id, "obfs4proxy did not open a SOCKS5 port for " + transport
                            + " (" + obfsManager.startupLog() + ")");
                    return;
                }
                String[] bridge = NetUtils.splitHostPort(OpenVpnObfs.obfsRemote(p));
                int bridgePort = NetUtils.parsePort(bridge[1], 0);
                if (bridge[0].isEmpty() || bridgePort <= 0) {
                    reportError(id, "obfs bridge endpoint is invalid: " + OpenVpnObfs.obfsRemote(p));
                    return;
                }
                obfsRelay = new ObfsRelay(socksPort, bridge[0], bridgePort, transport,
                        Obfs4ProxyManager.buildPtUsername(p), msg -> vm.log(id, msg));
                relayPort = obfsRelay.start();
            } else if (OpenVpnObfs.MODE_XOR.equals(OpenVpnObfs.mode(p))) {
                vm.log(id, "Obfuscation: XOR scramble (" + OpenVpnObfs.scrambleMethod(p) + ") — enabled in the bundled OpenVPN 2 binary");
            }
            if (OpenVpnObfs.MODE_NONE.equals(OpenVpnObfs.mode(p))) {
                // Raw .ovpn may still carry a scramble line; the binary supports it either way.
            }

            // ---- Management unix socket (OpenVPN connects to us: management <path> unix + management-client) ----
            mgmtPath = new File(getCacheDir(), "ovpn_mgmt.sock").getAbsolutePath();
            //noinspection ResultOfMethodCallIgnored
            new File(mgmtPath).delete();
            LocalSocket serverLocal = new LocalSocket();
            int tries = 8;
            while (tries > 0 && !serverLocal.isBound()) {
                try {
                    serverLocal.bind(new LocalSocketAddress(mgmtPath, LocalSocketAddress.Namespace.FILESYSTEM));
                } catch (IOException e) {
                    //noinspection ResultOfMethodCallIgnored
                    new File(mgmtPath).delete();
                    try {
                        Thread.sleep(150);
                    } catch (InterruptedException ignored) {
                    }
                }
                tries--;
            }
            if (!serverLocal.isBound()) {
                reportError(id, "Could not bind OpenVPN management socket " + mgmtPath);
                return;
            }
            serverSocketLocal = serverLocal; // keep a strong ref (its finalizer closes the fd)
            serverSocket = new LocalServerSocket(serverLocal.getFileDescriptor());

            // ---- Launch libopenvpn-xor.so --config stdin ----
            ProcessBuilder pb = new ProcessBuilder(exe.getAbsolutePath(), "--config", "stdin");
            pb.redirectErrorStream(true);
            pb.environment().put("TMPDIR", getCacheDir().getAbsolutePath());
            process = pb.start();

            final int finalRelayPort = relayPort;
            String configText = OpenVpnXorEngine.buildConfigText(p, getPackageName(), globalDnsOverride,
                    mgmtPath, finalRelayPort);
            configVerb = Math.max(4, OpenVpnXorEngine.configuredVerb(configText));
            configIntent = OpenVpnXorEngine.configIntent(configText);
            vm.log(id, "OpenVPN routing intent: " + configIntent.describe()
                    + ", verb=" + configVerb);
            xorActive = OpenVpnObfs.MODE_XOR.equals(OpenVpnObfs.mode(p));
            vm.log(id, "OpenVPN config: " + OpenVpnXorEngine.summarize(configText));
            vm.log(id, "OpenVPN placement: " + OpenVpnXorEngine.describePlacement(configText));
            vm.log(id, "OpenVPN keys: " + OpenVpnXorEngine.describeCryptoMaterials(configText));
            if (xorActive) {
                vm.log(id, "XOR scramble applied to " + OpenVpnXorEngine.scrambleApplicationCount(configText) + " connection block(s) (placed before the first <connection> block and inside every <connection> block)");
                vm.log(id, "XOR scramble config: " + OpenVpnXorEngine.describeScramble(configText));
            }
            if (stopRequested.get()) {
                cleanup();
                stopForegroundCompat();
                cancelNotification();
                stopSelf();
                return;
            }

            try {
                OutputStream stdin = process.getOutputStream();
                stdin.write(configText.getBytes(StandardCharsets.UTF_8));
                stdin.flush();
                stdin.close();
            } catch (IOException e) {
                reportError(id, "Failed to write OpenVPN config: " + e.getMessage());
                return;
            }

            Thread logThread = new Thread(() -> readProcessOutput(id), "OpenVpnLog");
            logThread.setDaemon(true);
            logThread.start();

            Thread mgmtThread = new Thread(this::managementLoop, "OpenVpnMgmt");
            mgmtThread.setDaemon(true);
            mgmtThread.start();
        } catch (Exception e) {
            String m = e.getMessage();
            reportError(id, "OpenVPN start failed: " + (m == null || m.isEmpty() ? e.getClass().getSimpleName() : m));
        }
    }

    private void readProcessOutput(String id) {
        VpnManager vm = VpnManager.get(this);
        Process proc = process;
        if (proc == null) return;
        int exit = -1;
        try (InputStream in = proc.getInputStream()) {
            byte[] buf = new byte[4096];
            StringBuilder line = new StringBuilder();
            int n;
            while ((n = in.read(buf)) != -1) {
                line.append(new String(buf, 0, n, StandardCharsets.UTF_8));
                int nl;
                while ((nl = line.indexOf("\n")) >= 0) {
                    String l = line.substring(0, nl).trim();
                    line.delete(0, nl + 1);
                    if (!l.isEmpty() && !stopRequested.get()) {
                        if (l.contains("PUSH_REPLY") || l.contains("OPTIONS IMPORT")) {
                            String redacted = OpenVpnXorEngine.redactPushReply(l);
                            vm.log(id, "openvpn PUSH: " + (redacted.length() > 600
                                    ? redacted.substring(0, 600) + "…" : redacted));
                        } else {
                            vm.log(id, "openvpn: " + (l.length() > 300 ? l.substring(0, 300) + "…" : l));
                        }
                    }
                }
            }
        } catch (IOException ignored) {
        }
        try {
            exit = proc.waitFor();
        } catch (InterruptedException ignored) {
        }
        if (!stopRequested.get()) {
            final int code = exit;
            main.post(() -> onProcessEnded(id, code));
        }
    }

    private void onProcessEnded(String id, int exitCode) {
        if (ended || stopRequested.get()) return;
        ended = true;
        VpnManager vm = VpnManager.get(this);
        if (!connectedSent) {
            reportError(id, "OpenVPN process exited (code " + exitCode + ") before the tunnel came up");
        } else {
            vm.log(id, "OpenVPN process exited (code " + exitCode + ")");
            cleanup();
            vm.onOpenVpnStopped(id);
            stopForegroundCompat();
            stopSelf();
        }
    }

    // ------------------------------------------------------------------
    // Management interface
    // ------------------------------------------------------------------

    private void managementLoop() {
        VpnManager vm = VpnManager.get(this);
        try {
            LocalSocket client = serverSocket.accept();
            mgmtSocket = client;
            try {
                serverSocket.close();
            } catch (IOException ignored) {
            }
            InputStream in = client.getInputStream();
            byte[] buf = new byte[2048];
            StringBuilder pending = new StringBuilder();
            sendCommand("version 3\n");
            while (true) {
                int n;
                try {
                    n = in.read(buf);
                } catch (IOException e) {
                    break;
                }
                if (n < 0) break;
                try {
                    FileDescriptor[] fds = client.getAncillaryFileDescriptors();
                    if (fds != null) {
                        for (FileDescriptor fd : fds) if (fd != null) fdQueue.add(fd);
                    }
                } catch (IOException ignored) {
                }
                pending.append(new String(buf, 0, n, StandardCharsets.UTF_8));
                int nl;
                while ((nl = pending.indexOf("\n")) >= 0) {
                    String line = pending.substring(0, nl);
                    pending.delete(0, nl + 1);
                    if (line.endsWith("\r")) line = line.substring(0, line.length() - 1);
                    if (line.isEmpty()) continue;
                    try {
                        handleManagementLine(line);
                    } catch (Exception e) {
                        vm.log(profileId, "OpenVPN management error: " + e.getMessage());
                    }
                }
            }
        } catch (IOException e) {
            if (!stopRequested.get()) vm.log(profileId, "OpenVPN management socket closed: " + e.getMessage());
        }
    }

    private void handleManagementLine(String line) {
        if (line.startsWith(">")) {
            int c = line.indexOf(':');
            if (c < 0) return;
            String cmd = line.substring(1, c);
            String arg = line.substring(c + 1);
            switch (cmd) {
                case "INFO":
                    break;
                case "HOLD":
                    handleHold(arg);
                    break;
                case "NEED-OK":
                    handleNeedOk(arg);
                    break;
                case "PASSWORD":
                    handlePassword(arg);
                    break;
                case "BYTECOUNT": {
                    long[] bc = OpenVpnXorEngine.parseByteCount(arg);
                    if (bc != null) {
                        lastRx = bc[0];
                        lastTx = bc[1];
                        long n = bytecountEvents.incrementAndGet();
                        boolean flowing = bc[0] > 0 || bc[1] > 0;
                        if (flowing && !bytecountDataLogged) {
                            bytecountDataLogged = true;
                            VpnManager.get(this).log(profileId,
                                    "OpenVPN bytecount: rx=" + bc[0] + " tx=" + bc[1] + " (data flowing)");
                        } else if (n == 15 || n % 60 == 0) {
                            VpnManager.get(this).log(profileId,
                                    "OpenVPN bytecount summary: rx=" + bc[0] + " tx=" + bc[1]
                                            + (flowing ? "" : " (NO data yet — check TUN routes/DNS lines above)"));
                        }
                    }
                    break;
                }
                case "STATE":
                    handleState(arg);
                    break;
                case "LOG":
                    break;
                default:
                    break;
            }
        } else if (line.startsWith("PROTECTFD")) {
            protectNextFdAsync("PROTECTFD-event", false);
        } else if (line.startsWith("SUCCESS:")) {
            // command acknowledgement; ignore
        }
    }

    private void handleHold(String arg) {
        int waitSeconds = 0;
        try {
            String[] parts = arg.split(":");
            if (parts.length > 1) waitSeconds = Integer.parseInt(parts[parts.length - 1].trim());
        } catch (Exception ignored) {
        }
        Runnable release = () -> {
            sendCommand("hold release\n");
            sendCommand("bytecount 1\n");
            sendCommand("state on\n");
            if (xorActive && configVerb < 6) {
                // XOR handshake diagnostics: at verb 6 OpenVPN logs terse `UDPv4 WRITE/READ`
                // lines so the next device log shows whether the (scrambled) hard-reset is
                // sent and whether the server answers. Restored to configVerb (>=4) on
                // CONNECTED so PUSH_REPLY/route/DNS lines stay visible.
                sendCommand("verb 6\n");
                VpnManager.get(this).log(profileId, "XOR diagnostics: OpenVPN verb raised to 6 for the handshake (UDPv4 WRITE/READ lines; restored to " + configVerb + " on CONNECTED)");
            }
        };
        if (waitSeconds > 0) {
            main.postDelayed(release, waitSeconds * 1000L);
        } else {
            main.post(release);
        }
    }

    private void handleState(String arg) {
        String state = OpenVpnXorEngine.parseStateName(arg);
        VpnManager vm = VpnManager.get(this);
        if ("CONNECTED".equals(state)) {
            if (!connectedSent) {
                connectedSent = true;
                if (xorActive && configVerb < 6) {
                    sendCommand("verb " + configVerb + "\n");
                }
                vm.log(profileId, "OpenVPN STATE: CONNECTED (bytecount rx=" + lastRx + " tx=" + lastTx + ")");
                vm.onOpenVpnConnected(profileId);
            }
        } else if ("RECONNECTING".equals(state) || "RESOLVE".equals(state) || "TCP_CONNECT".equals(state)) {
            vm.log(profileId, "OpenVPN STATE: " + state);
        } else if ("EXITING".equals(state)) {
            vm.log(profileId, "OpenVPN STATE: EXITING");
        } else if (!state.isEmpty()) {
            vm.log(profileId, "OpenVPN STATE: " + state);
        }
    }

    private void handleNeedOk(String arg) {
        String needed = OpenVpnXorEngine.parseNeededQuote(arg);
        String extra = OpenVpnXorEngine.parseNeedOkPayload(arg);
        VpnManager vm = VpnManager.get(this);
        String status = "ok";
        switch (needed) {
            case "PROTECTFD":
                if (proxyMode) {
                    // No TUN is established, so OpenVPN's sockets already use
                    // the normal network — protect() is unnecessary (and would
                    // fail without VPN consent). Consume the ancillary fd and
                    // reply ok once it arrives.
                    protectNextFdAsync(needed, true);
                    return;
                }
                // Never block the management thread waiting for the ancillary fd and
                // never reply ok before protect() actually succeeded: the reply is
                // sent from the protect thread once the fd arrives (or cancel on
                // timeout/failure).
                protectNextFdAsync(needed, true);
                return;
            case "DNSSERVER":
            case "DNS6SERVER":
                synchronized (tunLock) {
                    if (!extra.isEmpty() && !tunConfig.dns.contains(extra)) tunConfig.dns.add(extra);
                }
                vm.log(profileId, "OpenVPN pushed DNS: " + extra);
                break;
            case "DNSDOMAIN":
                synchronized (tunLock) {
                    if (!extra.isEmpty() && !tunConfig.domains.contains(extra)) tunConfig.domains.add(extra);
                }
                break;
            case "ROUTE": {
                String[] r = OpenVpnXorEngine.parseRoute(extra);
                if (r == null) {
                    vm.log(profileId, "OpenVPN ROUTE unparsable, skipped: " + extra);
                    break;
                }
                int prefix = NetUtils.ipv4PrefixFromMask(r[1]);
                if (prefix < 0) {
                    vm.log(profileId, "OpenVPN ROUTE bad netmask, skipped: " + extra);
                    break;
                }
                // Normalise host bits instead of letting Builder.addRoute reject it.
                String cidr = OpenVpnXorEngine.normalizeRoute4(r[0], prefix);
                if (cidr == null) {
                    vm.log(profileId, "OpenVPN ROUTE bad network, skipped: " + extra);
                    break;
                }
                boolean include = OpenVpnXorEngine.isTunDevice(r[3]);
                synchronized (tunLock) {
                    if (tunConfig.localIp != null) {
                        long local = NetUtils.ipv4ToLong(tunConfig.localIp);
                        long gw = NetUtils.ipv4ToLong(r[2]);
                        if (local >= 0 && gw >= 0 && prefix > 0) {
                            long mask = (0xffffffffL << (32 - prefix)) & 0xffffffffL;
                            if ((local & mask) == (gw & mask)) include = true;
                        }
                        if ("255.255.255.255".equals(r[2]) || r[2].equals(tunConfig.remoteNetmask)) include = true;
                    }
                    if (include) addRoute4Locked(cidr);
                }
                vm.log(profileId, "OpenVPN pushed route " + cidr + " via " + r[2]
                        + (r[3].isEmpty() ? "" : " dev " + r[3])
                        + (include ? " -> TUN" : " -> NOT in TUN (non-tun device)"));
                break;
            }
            case "ROUTE6": {
                String[] parts = extra.trim().split("\\s+");
                if (parts.length < 1 || parts[0].isEmpty()) break;
                String[] c = NetUtils.splitCidr(parts[0]);
                int prefix = -1;
                if (!c[1].isEmpty()) {
                    try {
                        prefix = Integer.parseInt(c[1]);
                    } catch (NumberFormatException ignored) {
                        prefix = -1;
                    }
                }
                String dev = parts.length > 1 ? parts[1] : "";
                boolean include = OpenVpnXorEngine.isTunDevice(dev) || "(null)".equals(dev);
                String cidr = prefix >= 0 ? OpenVpnXorEngine.normalizeRoute6(c[0], prefix) : null;
                if (cidr == null) {
                    vm.log(profileId, "OpenVPN ROUTE6 unparsable, skipped: " + extra);
                    break;
                }
                if (include) {
                    synchronized (tunLock) {
                        if (!tunConfig.routes6.contains(cidr)) tunConfig.routes6.add(cidr);
                    }
                }
                vm.log(profileId, "OpenVPN pushed IPv6 route " + cidr
                        + (include ? " -> TUN" : " -> NOT in TUN (dev " + dev + ")"));
                break;
            }
            case "IFCONFIG": {
                String[] parts = extra.trim().split("\\s+");
                if (parts.length >= 3) {
                    String local = parts[0];
                    String netmask = parts[1];
                    int mtu = 1500;
                    try {
                        mtu = Integer.parseInt(parts[2]);
                    } catch (NumberFormatException ignored) {
                    }
                    String topology = parts.length > 3 ? parts[3] : "subnet";
                    // ics-openvpn CIDRIP semantics: a non-contiguous "netmask" (a p2p gateway
                    // address used by net30/p2p topologies) is treated as /32 and resolved below.
                    int prefix = NetUtils.ipv4PrefixFromMask(netmask);
                    if (prefix < 0) prefix = 32;
                    long maskAsInt = NetUtils.ipv4ToLong(netmask);
                    if (prefix == 32 && !"255.255.255.255".equals(netmask)) {
                        int masklen;
                        long mask;
                        if ("net30".equals(topology)) {
                            masklen = 30;
                            mask = 0xfffffffcL;
                        } else {
                            masklen = 31;
                            mask = 0xfffffffeL;
                        }
                        long localInt = NetUtils.ipv4ToLong(local);
                        if (localInt >= 0 && maskAsInt >= 0 && (maskAsInt & mask) == (localInt & mask)) {
                            prefix = masklen;
                        } else {
                            prefix = 32;
                        }
                    }
                    synchronized (tunLock) {
                        tunConfig.localIp = local;
                        tunConfig.localPrefix = prefix;
                        tunConfig.mtu = mtu;
                        tunConfig.topology = topology;
                        tunConfig.remoteNetmask = netmask;
                        if (prefix >= 0 && prefix <= 31) {
                            String net = OpenVpnXorEngine.normalizeRoute4(local, prefix);
                            if (net != null) addRoute4Locked(net);
                        }
                    }
                    vm.log(profileId, "OpenVPN IFCONFIG " + local + "/" + prefix
                            + " mtu=" + mtu + " topology=" + topology);
                }
                break;
            }
            case "IFCONFIG6": {
                String[] parts = extra.trim().split("\\s+");
                if (parts.length >= 1) {
                    String[] cidr = NetUtils.splitCidr(parts[0]);
                    int prefix;
                    try {
                        prefix = Integer.parseInt(cidr[1]);
                    } catch (Exception e) {
                        prefix = 64;
                    }
                    synchronized (tunLock) {
                        tunConfig.localIpv6 = cidr[0];
                        tunConfig.localIpv6Prefix = prefix;
                        if (parts.length > 1) {
                            try {
                                tunConfig.mtu = Integer.parseInt(parts[1]);
                            } catch (NumberFormatException ignored) {
                            }
                        }
                    }
                    vm.log(profileId, "OpenVPN IFCONFIG6 " + cidr[0] + "/" + prefix);
                }
                break;
            }
            case "PERSIST_TUN_ACTION": {
                synchronized (tunLock) {
                    status = (lastTunConfig != null && lastTunConfig.sameAs(tunConfig)) ? "NOACTION" : "OPEN_BEFORE_CLOSE";
                }
                vm.log(profileId, "OpenVPN PERSIST_TUN_ACTION -> " + status);
                break;
            }
            case "OPENTUN": {
                if (!extra.equalsIgnoreCase("tun")) {
                    vm.log(profileId, "OpenVPN OPENTUN for non-tun device '" + extra + "' — cancelling");
                    status = "cancel";
                    break;
                }
                ParcelFileDescriptor pfd = buildAndEstablishTun();
                if (pfd != null && sendCommandWithFd("needok 'OPENTUN' ok\n", pfd)) {
                    synchronized (tunLock) {
                        lastTunConfig = tunConfig.snapshot();
                        tunConfig = new TunConfig();
                    }
                    return;
                }
                if (pfd != null) {
                    // Send failed: we still own the fd — close it and clear the field
                    // so cleanup cannot double-close a reused fd number.
                    if (proxyMode) stopBridge();
                    synchronized (lock) {
                        if (tunInterface == pfd) tunInterface = null;
                        if (proxyEngineEnd == pfd) proxyEngineEnd = null;
                    }
                    try {
                        pfd.close();
                    } catch (Exception ignored) {
                    }
                }
                status = "cancel";
                break;
            }
            case "HTTPPROXY":
                // HTTP proxy is not used on Android (VpnService routes everything).
                break;
            default:
                // Unknown request: do not answer (same as ics-openvpn), but log it.
                vm.log(profileId, "OpenVPN NEED-OK '" + needed + "' unknown — not answering");
                return;
        }
        sendCommand("needok '" + needed + "' " + status + "\n");
    }

    private void addRoute4Locked(String cidr) {
        if (cidr != null && !tunConfig.routes4.contains(cidr)) tunConfig.routes4.add(cidr);
    }

    private void handlePassword(String arg) {
        VpnManager vm = VpnManager.get(this);
        if (arg.startsWith("Auth-Token:")) return; // server-issued token, nothing to supply
        if (arg.startsWith("Verification Failed")) {
            String needed = OpenVpnXorEngine.parseNeededQuote(arg);
            vm.log(profileId, "OpenVPN authentication failed (" + needed + ")");
            reportError(profileId, "OpenVPN authentication failed — check username/password");
            return;
        }
        String needed = OpenVpnXorEngine.parseNeededQuote(arg);
        Profile p = profile;
        if (p == null) return;
        if ("Auth".equals(needed)) {
            String user = p.username == null ? "" : p.username;
            String pass = p.password == null ? "" : p.password;
            if (user.isEmpty() && pass.isEmpty()) {
                vm.log(profileId, "ERROR: OpenVPN server requires username/password (auth-user-pass) but the profile stores neither");
                reportError(profileId, "OpenVPN requires a username and password — edit the profile credentials");
                return;
            }
            sendCommand("username 'Auth' " + OpenVpnXorEngine.openVpnEscape(user) + "\n");
            sendCommand("password 'Auth' " + OpenVpnXorEngine.openVpnEscape(pass) + "\n");
            vm.log(profileId, "OpenVPN: supplied stored username/password for auth-user-pass");
        } else if ("Private Key".equals(needed)) {
            String pass = p.password == null ? "" : p.password;
            if (pass.isEmpty()) {
                vm.log(profileId, "ERROR: OpenVPN requests a private key passphrase but the profile has no password stored");
                reportError(profileId, "Encrypted private key needs a passphrase (profile password is empty)");
                return;
            }
            sendCommand("password 'Private Key' " + OpenVpnXorEngine.openVpnEscape(pass) + "\n");
        } else {
            vm.log(profileId, "OpenVPN requests credentials for '" + needed + "' that this profile does not store");
            reportError(profileId, "OpenVPN requires credentials for '" + needed + "'");
        }
    }

    /** Sends a management command; returns true only when the write succeeded. */
    private boolean sendCommand(String cmd) {
        synchronized (lock) {
            return writeCommandLocked(cmd);
        }
    }

    private boolean writeCommandLocked(String cmd) {
        LocalSocket s = mgmtSocket;
        if (s == null) return false;
        try {
            OutputStream out = s.getOutputStream();
            if (out == null) return false;
            out.write(cmd.getBytes(StandardCharsets.UTF_8));
            out.flush();
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * Protects the next socket fd OpenVPN passed over the management socket
     * (SCM_RIGHTS), asynchronously: the ancillary fd normally arrives attached to a
     * neighbouring management read, so waiting for it on the management thread
     * deadlocks that read (and the old code then replied ok for an unprotected
     * socket — traffic looped / no data). The needok reply is sent only after
     * protect() succeeds; failure or timeout replies cancel. Orphan fds are closed.
     */
    private void protectNextFdAsync(String source, boolean needReply) {
        try {
            protectExecutor.execute(() -> {
                boolean ok = protectNextFd(source);
                if (needReply) {
                    boolean sent = sendCommand("needok 'PROTECTFD' " + (ok ? "ok" : "cancel") + "\n");
                    if (!sent) {
                        VpnManager.get(this).log(profileId,
                                "PROTECTFD [" + source + "]: could not send needok reply (management socket gone)");
                    }
                }
            });
        } catch (Throwable t) {
            VpnManager.get(this).log(profileId, "PROTECTFD [" + source + "]: protect thread unavailable: " + t);
            if (needReply) sendCommand("needok 'PROTECTFD' cancel\n");
        }
    }

    private boolean protectNextFd(String source) {
        VpnManager vm = VpnManager.get(this);
        FileDescriptor fd = fdQueue.poll();
        // Wait (off the management thread) up to ~2s for the ancillary fd to land.
        for (int i = 0; i < 200 && fd == null && !stopRequested.get(); i++) {
            try {
                Thread.sleep(10);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            fd = fdQueue.poll();
        }
        if (fd == null) {
            vm.log(profileId, "PROTECTFD [" + source + "]: fdQueue EMPTY after wait — no ancillary fd received over the management socket (socket NOT protected!)");
            return false;
        }
        try {
            Method getInt = FileDescriptor.class.getDeclaredMethod("getInt$");
            int fdInt = (Integer) getInt.invoke(fd);
            if (proxyMode) {
                vm.log(profileId, "PROTECTFD [" + source + "]: proxy mode — no TUN, socket fd "
                        + fdInt + " needs no protect(), replying ok");
                try {
                    Os.close(fd);
                } catch (Exception ignored) {
                }
                return true;
            }
            boolean ok = protect(fdInt);
            vm.log(profileId, "PROTECTFD [" + source + "]: protect(fd " + fdInt + ")=" + ok);
            if (!ok) {
                vm.log(profileId, "Could not protect OpenVPN socket fd " + fdInt + " (VpnService not prepared or revoked?)");
            }
            try {
                Os.close(fd);
            } catch (Exception ignored) {
            }
            return ok;
        } catch (Throwable t) {
            vm.log(profileId, "Failed to protect OpenVPN fd: " + t);
            try {
                Os.close(fd);
            } catch (Exception ignored) {
            }
            return false;
        }
    }

    /** Closes any ancillary fds that were never claimed by a PROTECTFD request. */
    private void closeOrphanFds() {
        FileDescriptor fd;
        int n = 0;
        while ((fd = fdQueue.poll()) != null) {
            try {
                Os.close(fd);
                n++;
            } catch (Exception ignored) {
            }
        }
        if (n > 0 && profileId != null) {
            VpnManager.get(this).log(profileId, "Closed " + n + " orphan OpenVPN ancillary fd(s)");
        }
    }

    /**
     * Hands the TUN fd to OpenVPN over the management socket. Atomic under the
     * management lock (set ancillary fds + write + clear cannot interleave with
     * another command). The local pfd is closed only after a confirmed send, and
     * tunInterface is nulled after handoff so cleanup never double-closes it.
     * On failure the caller still owns (and closes) the pfd.
     */
    private boolean sendCommandWithFd(String cmd, ParcelFileDescriptor pfd) {
        if (pfd == null) return false;
        synchronized (lock) {
            LocalSocket s = mgmtSocket;
            if (s == null) return false;
            try {
                int fdInt = pfd.getFd();
                Method setInt = FileDescriptor.class.getDeclaredMethod("setInt$", int.class);
                FileDescriptor fdtosend = new FileDescriptor();
                setInt.invoke(fdtosend, fdInt);
                s.setFileDescriptorsForSend(new FileDescriptor[]{fdtosend});
                boolean sent;
                try {
                    sent = writeCommandLocked(cmd);
                } finally {
                    try {
                        s.setFileDescriptorsForSend(null);
                    } catch (Exception ignored) {
                    }
                }
                if (!sent) return false;
                if (tunInterface == pfd) tunInterface = null;
                if (proxyEngineEnd == pfd) proxyEngineEnd = null;
                try {
                    pfd.close();
                } catch (Exception ignored) {
                }
                return true;
            } catch (Throwable t) {
                VpnManager.get(this).log(profileId, "Could not send TUN fd over management socket: " + t);
                try {
                    s.setFileDescriptorsForSend(null);
                } catch (Exception ignored) {
                }
                return false;
            }
        }
    }

    // ------------------------------------------------------------------
    // TUN builder
    // ------------------------------------------------------------------

    private ParcelFileDescriptor buildAndEstablishTun() {
        VpnManager vm = VpnManager.get(this);
        Profile p = profile;
        if (p == null) return null;
        TunConfig tc;
        synchronized (tunLock) {
            tc = tunConfig.snapshot();
        }
        if (tc.localIp == null && tc.localIpv6 == null) {
            vm.log(profileId, "ERROR: OpenVPN asked for OPENTUN before IFCONFIG (no local IP)");
            return null;
        }
        if (proxyMode) {
            return establishProxyTun(vm, p, tc);
        }
        try {
            VpnService.Builder b = new Builder();

            // --- Addresses / address families ---
            boolean hasV4 = tc.localIp != null && tc.localPrefix >= 0;
            boolean hasV6 = tc.localIpv6 != null;
            if (hasV4) b.addAddress(tc.localIp, tc.localPrefix);
            if (hasV6) b.addAddress(tc.localIpv6, tc.localIpv6Prefix);
            boolean dummyV6 = false;
            if (!hasV6 && !tc.routes6.isEmpty()) {
                // IPv6 routes (e.g. ::/0) without an IPv6 address: Builder needs an
                // address in the family or establish()/addRoute fails and v6 leaks.
                b.addAddress("fd00::1", 128);
                dummyV6 = true;
                hasV6 = true;
                vm.log(profileId, "TUN: IPv6 routes pushed without an IPv6 address — added dummy fd00::1/128");
            }
            if (hasV4 && !hasV6) {
                // v4-only tunnel: block IPv6 outside the TUN instead of leaking it.
                b.allowFamily(OsConstants.AF_INET);
            } else if (hasV6 && !hasV4) {
                b.allowFamily(OsConstants.AF_INET6);
            }

            // --- MTU: negotiated IFCONFIG mtu wins (it reflects tun-mtu / pushed mtu) ---
            int mtu = tc.mtu > 0 ? tc.mtu : p.effectiveMtu();
            if (mtu < 576) mtu = 576;
            if (mtu > 9000) mtu = 9000;
            b.setMtu(mtu);

            // --- Routes (normalised; host-bit routes are masked, not dropped) ---
            List<String> applied4 = new ArrayList<>();
            for (String r : tc.routes4) {
                String[] c = NetUtils.splitCidr(r);
                int prefix;
                try {
                    prefix = Integer.parseInt(c[1]);
                } catch (Exception e) {
                    vm.log(profileId, "route skipped (bad prefix): " + r);
                    continue;
                }
                String norm = OpenVpnXorEngine.normalizeRoute4(c[0], prefix);
                if (norm == null) {
                    vm.log(profileId, "route skipped (invalid): " + r);
                    continue;
                }
                try {
                    String[] nc = NetUtils.splitCidr(norm);
                    b.addRoute(nc[0], Integer.parseInt(nc[1]));
                    if (!applied4.contains(norm)) applied4.add(norm);
                } catch (Exception e) {
                    vm.log(profileId, "route skipped: " + norm + " (" + e.getMessage() + ")");
                }
            }
            List<String> applied6 = new ArrayList<>();
            for (String r : tc.routes6) {
                String[] c = NetUtils.splitCidr(r);
                int prefix;
                try {
                    prefix = Integer.parseInt(c[1]);
                } catch (Exception e) {
                    vm.log(profileId, "IPv6 route skipped (bad prefix): " + r);
                    continue;
                }
                String norm = OpenVpnXorEngine.normalizeRoute6(c[0], prefix);
                if (norm == null) {
                    vm.log(profileId, "IPv6 route skipped (invalid): " + r);
                    continue;
                }
                try {
                    String[] nc = NetUtils.splitCidr(norm);
                    b.addRoute(nc[0], Integer.parseInt(nc[1]));
                    if (!applied6.contains(norm)) applied6.add(norm);
                } catch (Exception e) {
                    vm.log(profileId, "IPv6 route skipped: " + norm + " (" + e.getMessage() + ")");
                }
            }

            // Extra include/exclude routes from the profile Routing tab.
            List<String> includeRoutes = sanitizeCidrs(p.includeRoutes);
            for (String cidr : includeRoutes) {
                String[] c = NetUtils.splitCidr(cidr);
                try {
                    b.addRoute(c[0], Integer.parseInt(c[1]));
                    if (NetUtils.isIpv4Literal(c[0])) {
                        String norm = OpenVpnXorEngine.normalizeRoute4(c[0], Integer.parseInt(c[1]));
                        if (norm != null && !applied4.contains(norm)) applied4.add(norm);
                    }
                } catch (Exception e) {
                    vm.log(profileId, "include route skipped: " + cidr + " (" + e.getMessage() + ")");
                }
            }
            if (Build.VERSION.SDK_INT >= 33) {
                for (String cidr : sanitizeCidrs(p.excludeRoutes)) {
                    String[] c = NetUtils.splitCidr(cidr);
                    try {
                        b.excludeRoute(new IpPrefix(InetAddress.getByName(c[0]), Integer.parseInt(c[1])));
                    } catch (Exception e) {
                        vm.log(profileId, "exclude route skipped: " + cidr + " (" + e.getMessage() + ")");
                    }
                }
            }

            // --- Default-route fallback ("tunnel up, no data" fix) ---
            boolean explicitInclude = !includeRoutes.isEmpty();
            String decision = OpenVpnXorEngine.defaultRouteDecision(applied4, configIntent, explicitInclude);
            if (hasV4 && OpenVpnXorEngine.shouldAddDefaultRoute4(applied4, configIntent, explicitInclude)) {
                b.addRoute("0.0.0.0", 1);
                b.addRoute("128.0.0.0", 1);
                applied4.add("0.0.0.0/1");
                applied4.add("128.0.0.0/1");
            }
            vm.log(profileId, "TUN default route: " + decision);

            // --- DNS: override > pushed > fallback (never zero DNS) ---
            GlobalSettings settings = Prefs.getSettings(this);
            List<String> overrideDns = GlobalSettings.resolveDnsIps(p, settings, null);
            List<String> dnsToList = !overrideDns.isEmpty() ? overrideDns : tc.dns;
            List<String> dnsApplied = new ArrayList<>();
            for (String s : dnsToList) {
                String d = s == null ? "" : s.trim();
                if (d.isEmpty()) continue;
                try {
                    b.addDnsServer(d);
                    dnsApplied.add(d);
                } catch (Exception e) {
                    vm.log(profileId, "DNS skipped: " + d + " (" + e.getMessage() + ")");
                }
            }
            if (dnsApplied.isEmpty()) {
                String configured = settings == null ? null : settings.defaultDns;
                for (String d : OpenVpnXorEngine.dnsFallback(0, configured)) {
                    try {
                        b.addDnsServer(d);
                        dnsApplied.add(d);
                    } catch (Exception e) {
                        vm.log(profileId, "DNS fallback skipped: " + d + " (" + e.getMessage() + ")");
                    }
                }
                vm.log(profileId, "TUN DNS: none pushed/configured — fallback DNS " + dnsApplied);
            }
            for (String dom : tc.domains) {
                try {
                    b.addSearchDomain(dom);
                } catch (Exception ignored) {
                }
            }

            b.setSession("VPN Client Pro+");
            configurePerApp(b, p, vm, profileId);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false);

            ParcelFileDescriptor pfd = b.establish();
            if (pfd == null) {
                vm.log(profileId, "ERROR: VpnService.Builder.establish() returned null (VPN permission not granted?)");
                return null;
            }
            synchronized (lock) {
                tunInterface = pfd;
            }
            vm.log(profileId, "TUN established: addr=" + tc.localIp + "/" + tc.localPrefix
                    + (tc.localIpv6 != null ? ", " + tc.localIpv6 + "/" + tc.localIpv6Prefix
                            : (dummyV6 ? ", fd00::1/128 (dummy)" : ""))
                    + ", mtu=" + mtu
                    + ", routes4=" + applied4
                    + ", routes6=" + applied6
                    + ", dns=" + dnsApplied
                    + (tc.domains.isEmpty() ? "" : ", domains=" + tc.domains));
            return pfd;
        } catch (Throwable e) {
            vm.log(profileId, "ERROR building TUN: " + e);
            return null;
        }
    }

    /**
     * Proxy mode OPENTUN: SOCK_DGRAM socketpair in place of the TUN. The
     * engine end is returned for the existing SCM_RIGHTS handoff to OpenVPN;
     * the stack end goes to a fresh socks2tun bridge configured with the
     * negotiated TunConfig IP/DNS/MTU. On PERSIST_TUN OPEN_BEFORE_CLOSE
     * OpenVPN asks again — the old bridge is stopped and a new pair/bridge
     * swapped in (the old engine end is closed by OpenVPN itself).
     * Returns null (OPENTUN cancel) when the bridge does not come up, so
     * CONNECTED is never reported without a listening proxy.
     */
    private ParcelFileDescriptor establishProxyTun(VpnManager vm, Profile p, TunConfig tc) {
        stopBridge();
        ParcelFileDescriptor[] pair;
        try {
            pair = Socks2TunBridge.createSocketPair(false);
        } catch (Throwable t) {
            vm.log(profileId, "ERROR: proxy mode socketpair failed: " + t);
            return null;
        }
        GlobalSettings settings = Prefs.getSettings(this);
        List<String> overrideDns = GlobalSettings.resolveDnsIps(p, settings, null);
        Socks2TunBridge.Config cfg = new Socks2TunBridge.Config();
        cfg.tag = "openvpn";
        cfg.addIp(tc.localIp);
        cfg.addIp(tc.localIpv6);
        cfg.addDns(!overrideDns.isEmpty() ? overrideDns : tc.dns);
        int mtu = tc.mtu > 0 ? tc.mtu : p.effectiveMtu();
        cfg.mtu = mtu;
        cfg.socksPort = proxySocksPort;
        cfg.httpPort = proxyHttpPort;
        cfg.localhostOnly = proxyLocalhostOnly;
        Socks2TunBridge b = new Socks2TunBridge();
        Socks2TunBridge.Ready ready = b.start(this, cfg, pair[1],
                line -> vm.log(profileId, line));
        if (ready == null) {
            Socks2TunBridge.closeQuietly(pair[0]);
            vm.log(profileId, "ERROR: proxy bridge did not come up — cancelling OPENTUN");
            return null;
        }
        synchronized (lock) {
            bridge = b;
            proxyEngineEnd = pair[0];
            tunInterface = pair[0];
        }
        vm.log(profileId, "Proxy TUN established (socketpair): addr=" + tc.localIp
                + (tc.localIpv6 != null ? ", " + tc.localIpv6 : "")
                + ", mtu=" + mtu + ", dns=" + cfg.dns
                + " — local SOCKS5/HTTP via socks2tun, no Android TUN");
        vm.onProxyBridgeReady(profileId, ready.socksUrl(), ready.httpUrl());
        return pair[0];
    }

    private void stopBridge() {
        Socks2TunBridge b;
        synchronized (lock) {
            b = bridge;
            bridge = null;
            // proxyEngineEnd ownership: after a successful OPENTUN handoff
            // sendCommandWithFd() closed our copy; before handoff the caller
            // (OPENTUN send-failure path / cleanup via tunInterface) closes
            // it. Never close it here — that could double-close a reused fd.
            proxyEngineEnd = null;
        }
        if (b != null) b.stop();
        Socks2TunBridge.clearStatus(this, "openvpn");
    }

    private void configurePerApp(VpnService.Builder b, Profile p, VpnManager vm, String id) {
        String self = getPackageName();
        com.opentunnel.app.model.GlobalSettings gs = com.opentunnel.app.util.Prefs.getSettings(this);
        String mode = com.opentunnel.app.model.GlobalSettings.effectiveSplitMode(p, gs);
        List<String> apps = new ArrayList<>(com.opentunnel.app.model.GlobalSettings.effectiveSplitApps(p, gs));
        apps.remove(self);
        if (gs.isGlobalSplitActive()) {
            vm.log(id, "Global split tunneling active: " + mode + " (" + apps.size() + " app(s))");
        }
        if ("ALLOW".equals(mode) && !apps.isEmpty()) {
            int added = 0;
            for (String pkg : apps) {
                if (pkg == null || pkg.trim().isEmpty()) continue;
                try {
                    b.addAllowedApplication(pkg.trim());
                    added++;
                } catch (PackageManager.NameNotFoundException e) {
                    vm.log(id, "Split tunnel: app not installed, skipped: " + pkg);
                }
            }
            if (added == 0) addDisallowedSafe(b, self);
        } else {
            addDisallowedSafe(b, self);
            if ("DISALLOW".equals(mode)) {
                for (String pkg : apps) {
                    if (pkg == null || pkg.trim().isEmpty()) continue;
                    try {
                        b.addDisallowedApplication(pkg.trim());
                    } catch (PackageManager.NameNotFoundException e) {
                        vm.log(id, "Split tunnel: app not installed, skipped: " + pkg);
                    }
                }
            }
        }
    }

    private void addDisallowedSafe(VpnService.Builder b, String pkg) {
        try {
            b.addDisallowedApplication(pkg);
        } catch (PackageManager.NameNotFoundException ignored) {
        }
    }

    private static List<String> sanitizeCidrs(List<String> in) {
        List<String> out = new ArrayList<>();
        if (in == null) return out;
        for (String s : in) {
            if (s == null) continue;
            String c = s.trim();
            if (c.isEmpty()) continue;
            String[] parts = NetUtils.splitCidr(c);
            if (parts[1].isEmpty()) continue;
            try {
                int prefix = Integer.parseInt(parts[1]);
                if (prefix < 0) continue;
                if (NetUtils.isIpv4Literal(parts[0]) && prefix <= 32) {
                    String n = OpenVpnXorEngine.normalizeRoute4(parts[0], prefix);
                    if (n != null) out.add(n);
                } else if (NetUtils.isIpv6Literal(parts[0]) && prefix <= 128) {
                    String n = OpenVpnXorEngine.normalizeRoute6(parts[0], prefix);
                    if (n != null) out.add(n);
                }
            } catch (NumberFormatException ignored) {
            }
        }
        return out;
    }

    // ------------------------------------------------------------------
    // Stop / teardown
    // ------------------------------------------------------------------

    private void stopTunnel() {
        stopRequested.set(true);
        ended = true;
        String id = profileId;
        boolean wasRunning = running;
        cleanup();
        if (wasRunning && id != null) {
            VpnManager vm = VpnManager.get(this);
            vm.log(id, "OpenVPN stopped");
            vm.onOpenVpnStopped(id);
        }
        stopForegroundCompat();
        cancelNotification();
        stopSelf();
    }

    private void reportError(String id, String message) {
        ended = true;
        VpnManager vm = VpnManager.get(this);
        vm.log(id, "ERROR: " + message);
        cleanup();
        vm.onOpenVpnError(id, message);
        stopForegroundCompat();
        cancelNotification();
        stopSelf();
    }

    private void teardownProcesses() {
        cleanup();
    }

    private void cleanup() {
        stopBridge();
        synchronized (lock) {
            running = false;
            LocalSocket ms = mgmtSocket;
            mgmtSocket = null;
            if (ms != null) {
                try {
                    ms.close();
                } catch (Exception ignored) {
                }
            }
            LocalServerSocket ss = serverSocket;
            serverSocket = null;
            if (ss != null) {
                try {
                    ss.close();
                } catch (Exception ignored) {
                }
            }
            LocalSocket ssl = serverSocketLocal;
            serverSocketLocal = null;
            if (ssl != null) {
                try {
                    ssl.close();
                } catch (Exception ignored) {
                }
            }
            Process p = process;
            process = null;
            if (p != null) {
                try {
                    p.destroy();
                    if (p.isAlive()) p.destroyForcibly();
                } catch (Exception ignored) {
                }
            }
            if (obfsRelay != null) {
                try {
                    obfsRelay.stop();
                } catch (Exception ignored) {
                }
                obfsRelay = null;
            }
            if (obfsManager != null) {
                try {
                    obfsManager.stop();
                } catch (Exception ignored) {
                }
                obfsManager = null;
            }
            if (tunInterface != null) {
                try {
                    tunInterface.close();
                } catch (Exception ignored) {
                }
                tunInterface = null;
            }
            if (mgmtPath != null) {
                //noinspection ResultOfMethodCallIgnored
                new File(mgmtPath).delete();
            }
        }
        closeOrphanFds();
    }

    private void stopForegroundCompat() {
        try {
            stopForeground(true);
        } catch (Exception ignored) {
        }
    }

    private void cancelNotification() {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) nm.cancel(NOTIF_ID);
        } catch (Throwable ignored) {
        }
    }

    /** Returns {rxBytes, txBytes} totals from the last >BYTECOUNT event, or null. */
    public long[] trafficTotals() {
        if (!running) return null;
        return new long[]{lastRx, lastTx};
    }

    @Override
    public void onRevoke() {
        VpnManager vm = VpnManager.get(this);
        vm.log(profileId, "VPN permission revoked by system");
        stopRequested.set(true);
        stopExecutor.execute(this::stopTunnel);
    }

    @Override
    public void onDestroy() {
        stopRequested.set(true);
        cleanup();
        cancelNotification();
        worker.shutdownNow();
        stopExecutor.shutdownNow();
        protectExecutor.shutdownNow();
        if (current == this) current = null;
        super.onDestroy();
    }

    // ------------------------------------------------------------------
    // TUN config accumulator
    // ------------------------------------------------------------------

    private static final class TunConfig {
        String localIp;
        int localPrefix = -1;
        String localIpv6;
        int localIpv6Prefix = 64;
        int mtu = 1500;
        String topology = "";
        String remoteNetmask = "";
        final List<String> routes4 = new ArrayList<>();
        final List<String> routes6 = new ArrayList<>();
        final List<String> dns = new ArrayList<>();
        final List<String> domains = new ArrayList<>();

        TunConfig snapshot() {
            TunConfig t = new TunConfig();
            t.localIp = localIp;
            t.localPrefix = localPrefix;
            t.localIpv6 = localIpv6;
            t.localIpv6Prefix = localIpv6Prefix;
            t.mtu = mtu;
            t.topology = topology;
            t.remoteNetmask = remoteNetmask;
            t.routes4.addAll(routes4);
            t.routes6.addAll(routes6);
            t.dns.addAll(dns);
            t.domains.addAll(domains);
            return t;
        }

        boolean sameAs(TunConfig o) {
            if (o == null) return false;
            return eq(localIp, o.localIp) && localPrefix == o.localPrefix
                    && eq(localIpv6, o.localIpv6) && mtu == o.mtu
                    && routes4.equals(o.routes4) && routes6.equals(o.routes6)
                    && dns.equals(o.dns) && domains.equals(o.domains);
        }

        private static boolean eq(String a, String b) {
            return a == null ? b == null : a.equals(b);
        }
    }
}
