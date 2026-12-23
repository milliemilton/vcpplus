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

import com.opentunnel.app.R;
import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.engine.NetUtils;
import com.opentunnel.app.engine.Obfs4ProxyManager;
import com.opentunnel.app.engine.ObfsRelay;
import com.opentunnel.app.engine.OpenVpnObfs;
import com.opentunnel.app.engine.OpenVpnXorEngine;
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
    private volatile int configVerb = 1;
    private volatile boolean xorActive = false;
    private TunConfig tunConfig = new TunConfig();
    private TunConfig lastTunConfig = null;
    private ParcelFileDescriptor tunInterface;
    private volatile boolean connectedSent = false;
    private volatile boolean ended = false;
    private final AtomicBoolean stopRequested = new AtomicBoolean(false);
    private volatile long lastRx = 0;
    private volatile long lastTx = 0;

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
                .setContentText("OpenVPN tunnel active")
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
        fdQueue.clear();
        tunConfig = new TunConfig();
        lastTunConfig = null;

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
        vm.log(id, "Starting OpenVPN 2 engine (OpenVPN 2.7 + XOR scramble, libopenvpn-xor.so)");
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
            configVerb = OpenVpnXorEngine.configuredVerb(configText);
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
                        vm.log(id, "openvpn: " + (l.length() > 300 ? l.substring(0, 300) + "…" : l));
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
            protectNextFd("PROTECTFD-event");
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
                // sent and whether the server answers. Restored to configVerb on CONNECTED.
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
                vm.log(profileId, "OpenVPN STATE: CONNECTED");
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
        String status = "ok";
        switch (needed) {
            case "PROTECTFD":
                protectNextFd(needed);
                break;
            case "DNSSERVER":
            case "DNS6SERVER":
                synchronized (tunConfig) {
                    if (!extra.isEmpty() && !tunConfig.dns.contains(extra)) tunConfig.dns.add(extra);
                }
                break;
            case "DNSDOMAIN":
                synchronized (tunConfig) {
                    if (!extra.isEmpty() && !tunConfig.domains.contains(extra)) tunConfig.domains.add(extra);
                }
                break;
            case "ROUTE": {
                String[] r = OpenVpnXorEngine.parseRoute(extra);
                if (r != null) {
                    int prefix = NetUtils.ipv4PrefixFromMask(r[1]);
                    if (prefix >= 0) {
                        boolean include = OpenVpnXorEngine.isTunDevice(r[3]);
                        synchronized (tunConfig) {
                            if (tunConfig.localIp != null) {
                                long local = NetUtils.ipv4ToLong(tunConfig.localIp);
                                long gw = NetUtils.ipv4ToLong(r[2]);
                                if (local >= 0 && gw >= 0 && prefix > 0) {
                                    long mask = prefix == 0 ? 0L : (0xffffffffL << (32 - prefix)) & 0xffffffffL;
                                    if ((local & mask) == (gw & mask)) include = true;
                                }
                                if ("255.255.255.255".equals(r[2]) || r[2].equals(tunConfig.remoteNetmask)) include = true;
                            }
                            if (include) addRoute4Locked(r[0], prefix);
                        }
                    }
                }
                break;
            }
            case "ROUTE6": {
                String[] parts = extra.trim().split("\\s+");
                if (parts.length >= 1) {
                    String[] cidr = NetUtils.splitCidr(parts[0]);
                    int prefix = -1;
                    if (!cidr[1].isEmpty()) {
                        try {
                            prefix = Integer.parseInt(cidr[1]);
                        } catch (NumberFormatException ignored) {
                            prefix = -1;
                        }
                    }
                    String dev = parts.length > 1 ? parts[1] : "";
                    boolean include = OpenVpnXorEngine.isTunDevice(dev) || "(null)".equals(dev);
                    if (prefix >= 0 && include) {
                        synchronized (tunConfig) {
                            String c = cidr[0] + "/" + prefix;
                            if (!tunConfig.routes6.contains(c)) tunConfig.routes6.add(c);
                        }
                    }
                }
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
                    synchronized (tunConfig) {
                        tunConfig.localIp = local;
                        tunConfig.localPrefix = prefix;
                        tunConfig.mtu = mtu;
                        tunConfig.topology = topology;
                        tunConfig.remoteNetmask = netmask;
                        if (prefix >= 0 && prefix <= 31) {
                            String net = NetUtils.normalizeIpv4Network(local, prefix);
                            if (net != null) addRoute4Locked(net, prefix);
                        }
                    }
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
                    synchronized (tunConfig) {
                        tunConfig.localIpv6 = cidr[0];
                        tunConfig.localIpv6Prefix = prefix;
                        if (parts.length > 1) {
                            try {
                                tunConfig.mtu = Integer.parseInt(parts[1]);
                            } catch (NumberFormatException ignored) {
                            }
                        }
                    }
                }
                break;
            }
            case "PERSIST_TUN_ACTION": {
                synchronized (tunConfig) {
                    status = (lastTunConfig != null && lastTunConfig.sameAs(tunConfig)) ? "NOACTION" : "OPEN_BEFORE_CLOSE";
                }
                break;
            }
            case "OPENTUN": {
                ParcelFileDescriptor pfd = buildAndEstablishTun();
                if (pfd != null && extra.equalsIgnoreCase("tun")) {
                    if (sendCommandWithFd("needok 'OPENTUN' ok\n", pfd)) {
                        lastTunConfig = tunConfig;
                        synchronized (tunConfig) {
                            tunConfig = new TunConfig();
                        }
                        return;
                    }
                } else {
                    if (pfd != null) {
                        try {
                            pfd.close();
                        } catch (Exception ignored) {
                        }
                    }
                }
                status = "cancel";
                break;
            }
            case "HTTPPROXY":
                // HTTP proxy is not used on Android (VpnService routes everything).
                break;
            default:
                // Unknown request: do not answer (same as ics-openvpn).
                return;
        }
        sendCommand("needok '" + needed + "' " + status + "\n");
    }

    private void addRoute4Locked(String ip, int prefix) {
        String c = ip + "/" + prefix;
        if (!tunConfig.routes4.contains(c)) tunConfig.routes4.add(c);
    }

    private void handlePassword(String arg) {
        VpnManager vm = VpnManager.get(this);
        if (arg.startsWith("Auth-Token:")) return;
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

    private void sendCommand(String cmd) {
        LocalSocket s = mgmtSocket;
        if (s == null) return;
        synchronized (lock) {
            try {
                OutputStream out = s.getOutputStream();
                if (out != null) {
                    out.write(cmd.getBytes(StandardCharsets.UTF_8));
                    out.flush();
                }
            } catch (IOException ignored) {
            }
        }
    }

    /**
     * Protects the next socket fd that OpenVPN passed over the management socket (SCM_RIGHTS).
     * The ancillary fd normally arrives attached to the same management read as the
     * `>NEED-OK:Need 'PROTECTFD' confirmation` line, but Android's LocalSocket may deliver it
     * on a neighbouring read — so when the queue is still empty we wait briefly for it.
     * Every outcome is logged (no secrets): protect() result, missing fd, reflection failure.
     */
    private boolean protectNextFd(String source) {
        VpnManager vm = VpnManager.get(this);
        FileDescriptor fd = fdQueue.poll();
        if (fd == null) {
            for (int i = 0; i < 30 && fd == null && !stopRequested.get(); i++) {
                try {
                    Thread.sleep(10);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
                fd = fdQueue.poll();
            }
        }
        if (fd == null) {
            vm.log(profileId, "PROTECTFD [" + source + "]: fdQueue EMPTY — no ancillary fd received over the management socket (socket NOT protected!)");
            return false;
        }
        try {
            Method getInt = FileDescriptor.class.getDeclaredMethod("getInt$");
            int fdInt = (Integer) getInt.invoke(fd);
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
            return false;
        }
    }

    private boolean sendCommandWithFd(String cmd, ParcelFileDescriptor pfd) {
        if (pfd == null || mgmtSocket == null) return false;
        try {
            int fdInt = pfd.getFd();
            Method setInt = FileDescriptor.class.getDeclaredMethod("setInt$", int.class);
            FileDescriptor fdtosend = new FileDescriptor();
            setInt.invoke(fdtosend, fdInt);
            mgmtSocket.setFileDescriptorsForSend(new FileDescriptor[]{fdtosend});
            sendCommand(cmd);
            mgmtSocket.setFileDescriptorsForSend(null);
            pfd.close();
            return true;
        } catch (Throwable t) {
            VpnManager.get(this).log(profileId, "Could not send TUN fd over management socket: " + t);
            return false;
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
        synchronized (tunConfig) {
            tc = tunConfig;
        }
        if (tc.localIp == null && tc.localIpv6 == null) {
            vm.log(profileId, "ERROR: OpenVPN asked for OPENTUN before IFCONFIG (no local IP)");
            return null;
        }
        try {
            VpnService.Builder b = new Builder();
            if (tc.localIp != null && tc.localPrefix >= 0) {
                b.addAddress(tc.localIp, tc.localPrefix);
            }
            if (tc.localIpv6 != null) {
                b.addAddress(tc.localIpv6, tc.localIpv6Prefix);
            }
            int mtu = tc.mtu > 0 ? tc.mtu : p.effectiveMtu();
            if (p.mtuOverride != null && !p.mtuOverride.trim().isEmpty()) mtu = p.effectiveMtu();
            if (mtu < 576) mtu = 576;
            b.setMtu(mtu);

            for (String r : tc.routes4) {
                String[] c = NetUtils.splitCidr(r);
                try {
                    b.addRoute(c[0], Integer.parseInt(c[1]));
                } catch (Exception e) {
                    vm.log(profileId, "route skipped: " + r + " (" + e.getMessage() + ")");
                }
            }
            for (String r : tc.routes6) {
                String[] c = NetUtils.splitCidr(r);
                try {
                    b.addRoute(c[0], Integer.parseInt(c[1]));
                } catch (Exception e) {
                    vm.log(profileId, "IPv6 route skipped: " + r + " (" + e.getMessage() + ")");
                }
            }

            // Extra include/exclude routes from the profile Routing tab.
            for (String cidr : sanitizeCidrs(p.includeRoutes)) {
                String[] c = NetUtils.splitCidr(cidr);
                try {
                    b.addRoute(c[0], Integer.parseInt(c[1]));
                } catch (Exception ignored) {
                }
            }
            if (Build.VERSION.SDK_INT >= 33) {
                for (String cidr : sanitizeCidrs(p.excludeRoutes)) {
                    String[] c = NetUtils.splitCidr(cidr);
                    try {
                        b.excludeRoute(new IpPrefix(InetAddress.getByName(c[0]), Integer.parseInt(c[1])));
                    } catch (Exception ignored) {
                    }
                }
            }

            // DNS: explicit global / per-profile override wins, otherwise pushed DNS.
            GlobalSettings settings = Prefs.getSettings(this);
            List<String> overrideDns = GlobalSettings.resolveDnsIps(p, settings, null);
            List<String> dnsToList = !overrideDns.isEmpty() ? overrideDns : tc.dns;
            int dnsAdded = 0;
            for (String s : dnsToList) {
                String d = s == null ? "" : s.trim();
                if (d.isEmpty()) continue;
                try {
                    b.addDnsServer(d);
                    dnsAdded++;
                } catch (Exception e) {
                    vm.log(profileId, "DNS skipped: " + d + " (" + e.getMessage() + ")");
                }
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
            tunInterface = pfd;
            vm.log(profileId, "TUN established: " + tc.localIp + "/" + tc.localPrefix
                    + (tc.localIpv6 != null ? ", " + tc.localIpv6 + "/" + tc.localIpv6Prefix : "")
                    + ", mtu=" + mtu + ", routes=" + (tc.routes4.isEmpty() ? "none pushed" : tc.routes4)
                    + ", dns=" + dnsAdded);
            return pfd;
        } catch (Exception e) {
            vm.log(profileId, "ERROR building TUN: " + e.getMessage());
            return null;
        }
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
                if (NetUtils.isIpv4Literal(parts[0]) && prefix <= 32) out.add(parts[0] + "/" + prefix);
                else if (NetUtils.isIpv6Literal(parts[0]) && prefix <= 128) out.add(parts[0] + "/" + prefix);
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
        fdQueue.clear();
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
