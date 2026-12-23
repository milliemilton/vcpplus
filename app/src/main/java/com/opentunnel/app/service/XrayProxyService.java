package com.opentunnel.app.service;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

import com.opentunnel.app.R;
import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.engine.VpnManager;
import com.opentunnel.app.engine.XrayConfigBuilder;
import com.opentunnel.app.engine.XrayCore;
import com.opentunnel.app.engine.XrayStats;
import com.opentunnel.app.model.Profile;
import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.ui.ProfileListActivity;
import com.opentunnel.app.util.AppIconManager;
import com.opentunnel.app.util.Prefs;

import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import libv2ray.CoreCallbackHandler;
import libv2ray.CoreController;
import libv2ray.Libv2ray;

/**
 * Lightweight foreground service that runs the Xray-core proxy in Proxy mode
 * (local SOCKS5 + HTTP listeners) WITHOUT Android VpnService / TUN.
 *
 * The Xray JSON config contains only "socks" and "http" inbounds bound to
 * 127.0.0.1:<socksPort> / 127.0.0.1:<httpPort> (or 0.0.0.0 when localhost-only is off).
 * startLoop() is called with tunFd = -1 because there is no tun inbound and no fd is used.
 * Traffic is reported via the same queryAllOutboundTrafficStats() counters as VPN mode.
 *
 * Stop/teardown runs on a dedicated stopExecutor so disconnect is never queued behind a
 * slow/blocked start on the worker thread.
 */
public class XrayProxyService extends Service {

    public static final String ACTION_START = "com.opentunnel.app.action.XRAY_PROXY_START";
    public static final String ACTION_STOP = "com.opentunnel.app.action.XRAY_PROXY_STOP";
    public static final String EXTRA_PROFILE_ID = "profileId";
    public static final String EXTRA_SOCKS_PORT = "socksPort";
    public static final String EXTRA_HTTP_PORT = "httpPort";
    public static final String EXTRA_LOCALHOST_ONLY = "localhostOnly";
    /** Reference to the live service instance (used by VpnManager for traffic polling). */
    public static volatile XrayProxyService current;

    private static final String CHANNEL_ID = "opentunnel_proxy";
    private static final int NOTIF_ID = 1002;

    private final Object lock = new Object();
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final ExecutorService stopExecutor = Executors.newSingleThreadExecutor();
    private final AtomicBoolean stopping = new AtomicBoolean(false);

    private CoreController controller;
    private volatile boolean running = false;
    private volatile boolean stopRequested = false;
    private String profileId;
    private String socksUrl = "";
    private String httpUrl = "";

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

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
            stopExecutor.execute(this::stopProxy);
            return START_NOT_STICKY;
        }
        String id = intent == null ? null : intent.getStringExtra(EXTRA_PROFILE_ID);
        if (id == null || id.isEmpty()) {
            stopSelf();
            return START_NOT_STICKY;
        }
        int socksPort = intent.getIntExtra(EXTRA_SOCKS_PORT, GlobalSettings.DEFAULT_SOCKS_PORT);
        int httpPort = intent.getIntExtra(EXTRA_HTTP_PORT, GlobalSettings.DEFAULT_HTTP_PORT);
        boolean localhostOnly = intent.getBooleanExtra(EXTRA_LOCALHOST_ONLY, true);
        stopRequested = false;
        stopping.set(false);
        startForegroundNotification();
        worker.execute(() -> startProxy(id, socksPort, httpPort, localhostOnly));
        return START_NOT_STICKY;
    }

    private void createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) {
                NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "Local proxy status", NotificationManager.IMPORTANCE_LOW);
                ch.setShowBadge(false);
                nm.createNotificationChannel(ch);
            }
        }
    }

    /** Re-builds the foreground notification with the currently selected status bar icon. */
    public static void refreshForegroundNotification() {
        XrayProxyService s = current;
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
                .setContentText("Proxy mode active (local SOCKS5/HTTP)")
                .setOngoing(true)
                .setContentIntent(pi);
        startForeground(NOTIF_ID, b.build());
    }

    private void startProxy(String id, int socksPort, int httpPort, boolean localhostOnly) {
        ProfileStore store = ProfileStore.get(this);
        Profile profile = store.get(id);
        VpnManager vm = VpnManager.get(this);
        if (profile == null) {
            reportError(id, "Profile not found");
            return;
        }
        try {
            synchronized (lock) {
                if (running && id.equals(profileId)) return;
                if (running || controller != null) stopCoreLocked();
                profileId = id;
            }
            if (stopRequested || stopping.get()) return;

            vm.log(id, "Proxy mode: starting local proxy (no VpnService / TUN)");
            if (profile.protocol == Profile.Protocol.WIREGUARD) {
                vm.log(id, "WireGuard: using Xray-core's built-in userspace wireguard outbound (no kernel TUN; endpoint " + XrayConfigBuilder.resolveWireGuardEndpoint(profile) + ", mtu " + profile.effectiveMtu() + ")");
            }
            XrayCore.initOnce(this);
            vm.log(id, "Xray core: " + XrayCore.version());

            String globalDns = Prefs.effectiveDnsOverride(this);
            String config;
            try {
                config = XrayConfigBuilder.buildProxyMode(profile, socksPort, httpPort, localhostOnly, globalDns);
            } catch (Exception e) {
                reportError(id, "Invalid Xray proxy configuration: " + e.getMessage());
                return;
            }
            if (globalDns != null && !globalDns.isEmpty()) {
                vm.log(id, "Global DNS override active: " + globalDns);
            }
            String host = localhostOnly ? "127.0.0.1" : "0.0.0.0";
            String socks = "socks5://" + host + ":" + socksPort;
            String http = "http://" + host + ":" + httpPort;

            if (profile.obfuscation) {
                vm.log(id, "Note: 'Enable obfuscation / scramble' is not supported by the Xray engine and was ignored");
            }
            vm.log(id, "Proxy config ready (socks + http inbounds, no tun); starting core");
            if (stopRequested || stopping.get()) return;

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
                    if (msg != null && !msg.isEmpty()) VpnManager.get(XrayProxyService.this).log(id, "[core] " + msg);
                    return 0;
                }
            };
            CoreController cc = Libv2ray.newCoreController(handler);
            synchronized (lock) {
                controller = cc;
                socksUrl = socks;
                httpUrl = http;
            }
            try {
                // -1: no tun inbound in proxy mode, so no fd is consumed by the core.
                cc.startLoop(config, -1);
            } catch (Exception e) {
                String m = e.getMessage();
                reportError(id, "Xray core failed to start: " + (m == null ? e.getClass().getSimpleName() : m));
                return;
            }
            boolean stoppedMeanwhile;
            synchronized (lock) {
                stoppedMeanwhile = stopRequested || stopping.get() || controller != cc;
                if (!stoppedMeanwhile) running = true;
            }
            if (stoppedMeanwhile) {
                try {
                    cc.stopLoop();
                } catch (Exception ignored) {
                }
                cleanupRefs();
                return;
            }
            vm.log(id, "Proxy listeners started: " + socksUrl + " (SOCKS5), " + httpUrl + " (HTTP)");
            vm.onXrayProxyConnected(id, socksUrl, httpUrl);
        } catch (Exception e) {
            String m = e.getMessage();
            reportError(id, "Failed to start proxy: " + (m == null ? e.getClass().getSimpleName() : m));
        }
    }

    private void stopCoreLocked() {
        CoreController cc = controller;
        controller = null;
        running = false;
        if (cc != null) {
            try {
                cc.stopLoop();
            } catch (Exception e) {
                VpnManager.get(this).log(profileId, "stopLoop error: " + e.getMessage());
            }
        }
    }

    private void cleanupRefs() {
        synchronized (lock) {
            controller = null;
            running = false;
        }
    }

    /** Runs on the dedicated stopExecutor — never on the worker thread. */
    private void stopProxy() {
        stopRequested = true;
        stopping.set(true);
        boolean wasRunning;
        String id;
        CoreController cc;
        synchronized (lock) {
            wasRunning = running;
            id = profileId;
            cc = controller;
            controller = null;
            running = false;
            socksUrl = "";
            httpUrl = "";
        }
        if (cc != null) {
            try {
                cc.stopLoop();
            } catch (Exception e) {
                VpnManager.get(this).log(id, "stopLoop error: " + e.getMessage());
            }
        }
        if (wasRunning && id != null) {
            VpnManager.get(this).log(id, "Proxy core stopped");
            VpnManager.get(this).onXrayProxyStopped(id);
        }
        try {
            stopForeground(true);
        } catch (Exception ignored) {
        }
        cancelNotification();
        stopSelf();
    }

    private void reportError(String id, String message) {
        CoreController cc;
        synchronized (lock) {
            cc = controller;
            controller = null;
            running = false;
            socksUrl = "";
            httpUrl = "";
        }
        if (cc != null) {
            try {
                cc.stopLoop();
            } catch (Exception ignored) {
            }
        }
        VpnManager.get(this).log(id, "ERROR: " + message);
        if (!stopRequested) VpnManager.get(this).onXrayProxyError(id, message);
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
    public void onDestroy() {
        stopRequested = true;
        final CoreController cc;
        synchronized (lock) {
            cc = controller;
            controller = null;
            running = false;
        }
        if (cc != null) {
            try {
                cc.stopLoop();
            } catch (Exception ignored) {
            }
        }
        cancelNotification();
        worker.shutdownNow();
        stopExecutor.shutdownNow();
        if (current == this) current = null;
        super.onDestroy();
    }

    public static String formatUrl(String scheme, String host, int port) {
        return String.format(Locale.ROOT, "%s://%s:%d", scheme, host, port);
    }
}
