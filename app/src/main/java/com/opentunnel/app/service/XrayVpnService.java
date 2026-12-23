package com.opentunnel.app.service;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import com.opentunnel.app.R;
import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.engine.SshTunnelManager;
import com.opentunnel.app.engine.VpnManager;
import com.opentunnel.app.engine.XrayConfigBuilder;
import com.opentunnel.app.engine.XrayCore;
import com.opentunnel.app.engine.XrayStats;
import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;
import com.opentunnel.app.ui.ProfileListActivity;
import com.opentunnel.app.util.AppIconManager;
import com.opentunnel.app.util.Prefs;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import libv2ray.CoreCallbackHandler;
import libv2ray.CoreController;
import libv2ray.Libv2ray;

/**
 * VpnService that runs the Xray-core tunnel through Xray's own TUN inbound.
 *
 * Flow:
 *   1. establish() a TUN with the app excluded from the VPN (so Xray's outbound sockets
 *      never loop back into the tunnel)
 *   2. build the Xray JSON config (tun inbound + proxy outbound + dns + routing)
 *   3. Libv2ray.initCoreEnv() once, then CoreController.startLoop(configJson, tunFd)
 *   4. Xray's Android TUN inbound reads the fd from xray.tun.fd (set by libv2ray)
 *
 * Stop/teardown runs on its own stopExecutor (never queued behind the start worker) and
 * updates state under short lock sections only.
 */
public class XrayVpnService extends VpnService {

    public static final String ACTION_START = "com.opentunnel.app.action.XRAY_START";
    public static final String ACTION_STOP = "com.opentunnel.app.action.XRAY_STOP";
    public static final String EXTRA_PROFILE_ID = "profileId";
    /** Reference to the live service instance (used by VpnManager for traffic polling). */
    public static volatile XrayVpnService current;

    private static final String CHANNEL_ID = "opentunnel_vpn";
    private static final int NOTIF_ID = 1001;

    private static final String VPN_IPV4_CLIENT = "10.10.14.2";
    private static final int VPN_IPV4_PREFIX = 30;
    private static final String VPN_IPV6_CLIENT = "fc00::10:10:14:2";
    private static final int VPN_IPV6_PREFIX = 126;
    private static final String DEFAULT_VPN_DNS = "1.1.1.1";

    private final Object lock = new Object();
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final ExecutorService stopExecutor = Executors.newSingleThreadExecutor();

    private ParcelFileDescriptor tunInterface;
    private CoreController controller;
    private SshTunnelManager sshTunnel;
    private volatile boolean running = false;
    private volatile boolean stopRequested = false;
    private final AtomicBoolean stopping = new AtomicBoolean(false);
    private String profileId;
    private int notificationId = NOTIF_ID;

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
            // Dedicated stop thread: never wait behind startTunnel on `worker`.
            stopExecutor.execute(this::stopTunnel);
            return START_NOT_STICKY;
        }
        String id = intent == null ? null : intent.getStringExtra(EXTRA_PROFILE_ID);
        if (id == null || id.isEmpty()) {
            stopSelf();
            return START_NOT_STICKY;
        }
        stopRequested = false;
        stopping.set(false);
        // Must enter foreground quickly after startForegroundService().
        startForegroundNotification();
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
        XrayVpnService s = current;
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
                .setContentText("Xray tunnel active")
                .setOngoing(true)
                .setContentIntent(pi);
        startForeground(NOTIF_ID, b.build());
    }

    private void startTunnel(String id) {
        VpnManager vm = VpnManager.get(this);
        Profile profile;
        CoreController startedController = null;
        try {
            synchronized (lock) {
                if (running) {
                    if (id.equals(profileId)) return;
                    // A previous tunnel is still active (profile switch): tear it down first.
                    teardownLockedAndStop();
                } else if (controller != null || tunInterface != null) {
                    teardownLockedAndStop();
                }
                profileId = id;
                profile = ProfileStore.get(this).get(id);
            }
            if (profile == null) {
                reportError(id, "Profile not found");
                return;
            }
            if (stopRequested) return;

            String globalDns = Prefs.effectiveDnsOverride(this);

            // SSH VPN mode: start the real SSH tunnel (JSch) first and expose its local
            // dynamic SOCKS5 forwarder; Xray's tun inbound is then chained to that listener.
            int sshSocksPort = -1;
            if (profile.protocol == Profile.Protocol.SSH) {
                vm.log(id, "Preparing SSH tunnel (" + SshTunnelManager.describe(profile) + ")");
                SshTunnelManager mgr = new SshTunnelManager(profile, line -> vm.log(id, line));
                synchronized (lock) {
                    sshTunnel = mgr;
                }
                try {
                    sshSocksPort = mgr.start();
                } catch (Exception e) {
                    String m = e.getMessage();
                    reportError(id, "SSH tunnel failed: " + (m == null ? e.getClass().getSimpleName() : m));
                    return;
                }
                vm.log(id, "SSH tunnel up — local SOCKS5 forwarding on " + SshTunnelManager.proxyUrl(sshSocksPort));
            }
            if (stopRequested || stopping.get()) {
                cleanUpHalfStarted();
                return;
            }

            vm.log(id, "Preparing TUN interface (" + profile.protocolLine() + ")");
            establishTun(profile, vm, id);
            if (stopRequested || stopping.get()) {
                cleanUpHalfStarted();
                return;
            }

            XrayCore.initOnce(this);
            vm.log(id, "Xray core: " + XrayCore.version());

            if (globalDns != null && !globalDns.isEmpty()) {
                vm.log(id, "Global DNS override active: " + globalDns);
            }
            String config;
            try {
                if (profile.protocol == Profile.Protocol.SSH) {
                    config = XrayConfigBuilder.buildSshVpn(profile, sshSocksPort, globalDns);
                    vm.log(id, "Xray config chained: tun inbound -> socks outbound 127.0.0.1:" + sshSocksPort + " (SSH tunnel)");
                } else {
                    config = XrayConfigBuilder.build(profile, globalDns);
                }
            } catch (Exception e) {
                reportError(id, "Invalid Xray configuration: " + e.getMessage());
                return;
            }
            vm.log(id, "Xray config ready; starting core");
            if (profile.obfuscation) {
                vm.log(id, "Note: 'Enable obfuscation / scramble' is not supported by the Xray engine and was ignored");
            }
            if (stopRequested || stopping.get()) {
                cleanUpHalfStarted();
                return;
            }

            CoreCallbackHandler handler = new CoreCallbackHandler() {
                @Override
                public long startup() {
                    return 0;
                }

                @Override
                public long shutdown() {
                    return 0;
                }

                @Override
                public long onEmitStatus(long code, String msg) {
                    if (msg != null && !msg.isEmpty()) VpnManager.get(XrayVpnService.this).log(id, "[core] " + msg);
                    return 0;
                }
            };
            CoreController cc = Libv2ray.newCoreController(handler);
            ParcelFileDescriptor tunRef;
            synchronized (lock) {
                controller = cc;
                tunRef = tunInterface;
            }
            if (tunRef == null) {
                cleanUpHalfStarted();
                return;
            }
            int fd = tunRef.getFd();
            try {
                cc.startLoop(config, fd);
            } catch (Exception e) {
                String m = e.getMessage();
                reportError(id, "Xray core failed to start: " + (m == null ? e.getClass().getSimpleName() : m));
                return;
            }
            startedController = cc;
            boolean stoppedMeanwhile;
            synchronized (lock) {
                stoppedMeanwhile = stopRequested || stopping.get() || controller != cc;
                if (!stoppedMeanwhile) running = true;
            }
            if (stoppedMeanwhile) {
                // Disconnect/stop raced with startLoop: unwind immediately.
                try {
                    cc.stopLoop();
                } catch (Exception ignored) {
                }
                cleanUpHalfStarted();
                return;
            }
            vm.log(id, "Tunnel established (TUN fd=" + fd + ")");
            VpnManager.get(this).onXrayConnected(id);
        } catch (Exception e) {
            String m = e.getMessage();
            reportError(id, "Failed to start tunnel: " + (m == null ? e.getClass().getSimpleName() : m));
        }
    }

    private void cleanUpHalfStarted() {
        CoreController cc;
        ParcelFileDescriptor tun;
        SshTunnelManager ssh;
        synchronized (lock) {
            cc = controller;
            controller = null;
            tun = tunInterface;
            tunInterface = null;
            ssh = sshTunnel;
            sshTunnel = null;
            running = false;
        }
        try {
            if (cc != null) cc.stopLoop();
        } catch (Exception ignored) {
        }
        if (ssh != null) {
            try {
                ssh.stop();
            } catch (Exception ignored) {
            }
        }
        try {
            if (tun != null) tun.close();
        } catch (Exception ignored) {
        }
    }

    private void teardownLockedAndStop() {
        CoreController cc = controller;
        ParcelFileDescriptor tun = tunInterface;
        SshTunnelManager ssh = sshTunnel;
        controller = null;
        tunInterface = null;
        sshTunnel = null;
        running = false;
        try {
            if (cc != null) cc.stopLoop();
        } catch (Exception ignored) {
        }
        if (ssh != null) {
            try {
                ssh.stop();
            } catch (Exception ignored) {
            }
        }
        try {
            if (tun != null) tun.close();
        } catch (Exception ignored) {
        }
    }

    private void establishTun(Profile p, VpnManager vm, String id) throws IOException {
        VpnService.Builder b = new Builder();
        int mtu = p.effectiveMtu();
        b.setMtu(mtu);
        b.addAddress(VPN_IPV4_CLIENT, VPN_IPV4_PREFIX);

        List<String> includes = sanitizeCidrs(p.includeRoutes);
        if (includes.isEmpty()) {
            b.addRoute("0.0.0.0", 0);
            // Also route IPv6 into the tunnel so it cannot leak around the VPN.
            b.addAddress(VPN_IPV6_CLIENT, VPN_IPV6_PREFIX);
            b.addRoute("::", 0);
        } else {
            for (String cidr : includes) {
                int slash = cidr.indexOf('/');
                String ip = cidr.substring(0, slash);
                int prefix = Integer.parseInt(cidr.substring(slash + 1));
                if (ip.contains(":")) {
                    b.addAddress(VPN_IPV6_CLIENT, VPN_IPV6_PREFIX);
                }
                b.addRoute(ip, prefix);
            }
        }

        b.addDnsServer(vpnDnsServer(p));
        b.setSession("VPN Client Pro+");

        configurePerApp(b, p, vm, id);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            b.setMetered(false);
        }

        ParcelFileDescriptor pfd = b.establish();
        if (pfd == null) {
            throw new IOException("VPN permission not granted (establish() returned null)");
        }
        synchronized (lock) {
            tunInterface = pfd;
        }
        vm.log(id, "TUN established: mtu=" + mtu + ", route=" + (includes.isEmpty() ? "0.0.0.0/0, ::/0" : includes));
    }

    private void configurePerApp(VpnService.Builder b, Profile p, VpnManager vm, String id) {
        String self = getPackageName();
        GlobalSettings gs = Prefs.getSettings(this);
        String mode = GlobalSettings.effectiveSplitMode(p, gs);
        List<String> apps = new ArrayList<>(GlobalSettings.effectiveSplitApps(p, gs));
        apps.remove(self);
        if (gs.isGlobalSplitActive()) {
            vm.log(id, "Global split tunneling active: " + mode + " (" + apps.size() + " app(s))");
        }

        if ("ALLOW".equals(mode) && !apps.isEmpty()) {
            // Only selected apps use the VPN. Our own app is not in the list, so its sockets bypass it.
            int added = 0;
            for (String pkg : apps) {
                try {
                    b.addAllowedApplication(pkg);
                    added++;
                } catch (PackageManager.NameNotFoundException e) {
                    vm.log(id, "Split tunnel: app not installed, skipped: " + pkg);
                }
            }
            if (added == 0) {
                addDisallowedApplicationSafe(b, self);
            }
        } else {
            // Default: exclude our own package so Xray's outbound sockets do not loop into the TUN.
            try {
                b.addDisallowedApplication(self);
            } catch (PackageManager.NameNotFoundException ignored) {
            }
            if ("DISALLOW".equals(mode)) {
                for (String pkg : apps) {
                    try {
                        b.addDisallowedApplication(pkg);
                    } catch (PackageManager.NameNotFoundException e) {
                        vm.log(id, "Split tunnel: app not installed, skipped: " + pkg);
                    }
                }
            }
        }
    }

    private static void addDisallowedApplicationSafe(VpnService.Builder b, String pkg) {
        try {
            b.addDisallowedApplication(pkg);
        } catch (PackageManager.NameNotFoundException ignored) {
        }
    }

    /** Runs on the dedicated stopExecutor — never on the worker thread. */
    private void stopTunnel() {
        stopRequested = true;
        stopping.set(true);
        boolean wasRunning;
        String id;
        CoreController cc;
        ParcelFileDescriptor tun;
        SshTunnelManager ssh;
        synchronized (lock) {
            wasRunning = running;
            running = false;
            id = profileId;
            cc = controller;
            controller = null;
            tun = tunInterface;
            tunInterface = null;
            ssh = sshTunnel;
            sshTunnel = null;
        }
        try {
            if (cc != null) cc.stopLoop();
        } catch (Exception e) {
            VpnManager.get(this).log(id, "stopLoop error: " + e.getMessage());
        }
        if (ssh != null) {
            try {
                ssh.stop();
            } catch (Exception ignored) {
            }
        }
        if (tun != null) {
            try {
                tun.close();
            } catch (Exception ignored) {
            }
        }
        if (wasRunning && id != null) {
            VpnManager.get(this).log(id, "Core stopped, TUN closed");
            VpnManager.get(this).onXrayStopped(id);
        }
        try {
            stopForeground(true);
        } catch (Exception ignored) {
        }
        cancelNotification();
        stopSelf();
    }

    private void reportError(String id, String message) {
        boolean wasRunning;
        CoreController cc;
        ParcelFileDescriptor tun;
        SshTunnelManager ssh;
        synchronized (lock) {
            wasRunning = running;
            running = false;
            cc = controller;
            controller = null;
            tun = tunInterface;
            tunInterface = null;
            ssh = sshTunnel;
            sshTunnel = null;
        }
        try {
            if (cc != null) cc.stopLoop();
        } catch (Exception ignored) {
        }
        if (ssh != null) {
            try {
                ssh.stop();
            } catch (Exception ignored) {
            }
        }
        if (tun != null) {
            try {
                tun.close();
            } catch (Exception ignored) {
            }
        }
        VpnManager.get(this).log(id, "ERROR: " + message);
        if (!stopRequested) VpnManager.get(this).onXrayError(id, message);
        try {
            stopForeground(true);
        } catch (Exception ignored) {
        }
        cancelNotification();
        stopSelf();
    }

    private void cancelNotification() {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) nm.cancel(NOTIF_ID);
        } catch (Throwable ignored) {
        }
    }

    /** Polls and resets Xray outbound counters. Returns {rx, tx} bytes since last poll, or null. */
    public long[] pollTraffic() {
        CoreController cc;
        synchronized (lock) {
            if (!running) return null;
            cc = controller;
        }
        if (cc == null) return null;
        try {
            String payload = cc.queryAllOutboundTrafficStats();
            return XrayStats.parse(payload);
        } catch (Throwable t) {
            return null;
        }
    }

    @Override
    public void onRevoke() {
        // Another VPN app was started or the user revoked our VPN permission.
        VpnManager.get(this).log(profileId, "VPN permission revoked by system");
        stopExecutor.execute(this::stopTunnel);
    }

    @Override
    public void onDestroy() {
        stopRequested = true;
        final ParcelFileDescriptor pfd;
        final CoreController cc;
        final SshTunnelManager st;
        synchronized (lock) {
            pfd = tunInterface;
            cc = controller;
            st = sshTunnel;
            tunInterface = null;
            controller = null;
            sshTunnel = null;
        }
        if (st != null) {
            try {
                st.stop();
            } catch (Exception ignored) {
            }
        }
        if (cc != null || pfd != null) {
            // Service destroyed without explicit stop (e.g. system kill of task).
            try {
                if (cc != null) cc.stopLoop();
            } catch (Exception ignored) {
            }
            try {
                if (pfd != null) pfd.close();
            } catch (Exception ignored) {
            }
        }
        running = false;
        cancelNotification();
        worker.shutdownNow();
        stopExecutor.shutdownNow();
        if (current == this) current = null;
        super.onDestroy();
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static List<String> sanitizeCidrs(List<String> in) {
        List<String> out = new ArrayList<>();
        if (in == null) return out;
        for (String s : in) {
            String c = s == null ? "" : s.trim();
            if (XrayConfigBuilder.isValidCidr(c)) out.add(c);
        }
        return out;
    }

    private String vpnDnsServer(Profile p) {
        // Global DNS override (when enabled and non-empty) wins over the profile's own DNS.
        GlobalSettings settings = Prefs.getSettings(this);
        return GlobalSettings.resolveFirstIp(p, settings, DEFAULT_VPN_DNS);
    }
}
