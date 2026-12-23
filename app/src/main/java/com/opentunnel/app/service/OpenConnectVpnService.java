package com.opentunnel.app.service;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;

import com.opentunnel.app.R;
import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.engine.OpenConnectConfig;
import com.opentunnel.app.engine.OpenConnectEngine;
import com.opentunnel.app.engine.Socks2TunBridge;
import com.opentunnel.app.engine.VpnManager;
import com.opentunnel.app.model.Profile;
import com.opentunnel.app.ui.ProfileListActivity;
import com.opentunnel.app.util.AppIconManager;
import com.opentunnel.app.util.Prefs;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * VpnService hosting the OpenConnect engine (libopenconnect.so + libstoken.so via the
 * org.infradead.libopenconnect JNI wrapper). The engine runs on a worker thread; all
 * VpnService.Builder / protect() calls from LibOpenConnect callbacks are routed back
 * through this service.
 */
public class OpenConnectVpnService extends VpnService implements OpenConnectEngine.Host {

    public static final String ACTION_START = "com.opentunnel.app.action.OPENCONNECT_START";
    public static final String ACTION_STOP = "com.opentunnel.app.action.OPENCONNECT_STOP";
    public static final String EXTRA_PROFILE_ID = "profileId";
    public static final String EXTRA_PROXY_MODE = "proxyMode";
    public static final String EXTRA_SOCKS_PORT = "proxySocksPort";
    public static final String EXTRA_HTTP_PORT = "proxyHttpPort";
    public static final String EXTRA_LOCALHOST_ONLY = "proxyLocalhostOnly";
    /** Live service instance (used by VpnManager for traffic polling). */
    public static volatile OpenConnectVpnService current;

    private static final String CHANNEL_ID = "opentunnel_vpn";
    private static final int NOTIF_ID = 1003;

    private final Object lock = new Object();
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    // Stop/teardown NEVER runs on `worker`: that thread is blocked inside engine.run()'
    // mainloop, so queueing ACTION_STOP there deadlocked disconnect (and left the VPN key icon
    // stuck) for as long as the engine kept running.
    private final ExecutorService stopExecutor = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());

    private volatile boolean running = false;
    private volatile boolean stopRequested = false;
    private volatile boolean ended = false;
    private String profileId;
    private Profile profile;
    private volatile OpenConnectEngine engine;
    // Proxy mode (0.6.1): socketpair + socks2tun bridge instead of a TUN;
    // service started without VPN consent, no Builder.establish()/protect().
    private volatile boolean proxyMode = false;
    private volatile int proxySocksPort = 10808;
    private volatile int proxyHttpPort = 10809;
    private volatile boolean proxyLocalhostOnly = true;

    @Override
    public void onCreate() {
        super.onCreate();
        current = this;
        createChannel();
        OpenConnectConfig.setCurlExtractor(this::extractCurlAssets);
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
        OpenConnectVpnService s = current;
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
                .setContentText(proxyMode ? "OpenConnect proxy mode (local SOCKS5/HTTP)" : "OpenConnect tunnel active")
                .setOngoing(true)
                .setContentIntent(pi);
        startForeground(NOTIF_ID, b.build());
    }

    private void startTunnel(String id) {
        VpnManager vm = VpnManager.get(this);
        remoteLog(id, "Starting OpenConnect engine (libopenconnect.so + libstoken.so)"
                + (proxyMode ? " — proxy mode: socketpair + socks2tun local SOCKS5/HTTP, no VpnService TUN/consent" : ""));
        try {
            OpenConnectConfig.loadNativeLibraries();
        } catch (Throwable t) {
            vm.log(id, "ERROR: could not load native libraries: " + t);
            vm.onOpenConnectError(id, "Could not load libopenconnect.so / libstoken.so: " + t.getMessage());
            stopForegroundCompat();
            cancelNotification();
            stopSelf();
            return;
        }

        Profile p;
        synchronized (lock) {
            if (running) {
                if (id.equals(profileId)) return;
                stopRequested = true;
                if (engine != null) engine.stop();
            }
            p = ProfileStore.get(this).get(id);
            if (p == null) {
                vm.onOpenConnectError(id, "Profile not found");
                stopForegroundCompat();
                cancelNotification();
                stopSelf();
                return;
            }
            profileId = id;
            profile = p;
            stopRequested = false;
            ended = false;
            running = true;
        }

        String globalDns = Prefs.effectiveDnsOverride(this);
        if (globalDns != null) vm.log(id, "Global DNS override active: " + globalDns);

        OpenConnectEngine eng;
        try {
            eng = new OpenConnectEngine(this, p, globalDns, getPackageName(),
                    getFilesDir().getAbsolutePath(), getCacheDir().getAbsolutePath(),
                    Prefs.getSettings(this),
                    proxyMode ? new Socks2TunBridge.Descriptor(true, proxySocksPort,
                            proxyHttpPort, proxyLocalhostOnly) : null);
        } catch (Throwable t) {
            reportError(id, "OpenConnect init failed: " + t);
            return;
        }
        engine = eng;
        try {
            if (stopRequested) return;
            eng.run();
        } catch (Throwable t) {
            if (!ended) reportError(id, "OpenConnect error: " + t);
        } finally {
            try {
                eng.destroy();
            } catch (Throwable ignored) {
            }
            if (engine == eng) engine = null;
            running = false;
            main.post(() -> {
                stopForegroundCompat();
                cancelNotification();
                stopSelf();
            });
        }
    }

    private void stopTunnel() {
        stopRequested = true;
        OpenConnectEngine eng = engine;
        if (eng != null) {
            try {
                eng.stop(); // cancel() + closes the TUN fd immediately
            } catch (Throwable ignored) {
            }
        }
        String id = profileId;
        boolean wasRunning = running;
        running = false;
        ended = true;
        // Clear the VPN key / notification right away, then let the worker unwind.
        stopForegroundCompat();
        cancelNotification();
        stopSelf();
        if (wasRunning && id != null) {
            try {
                VpnManager.get(this).log(id, "OpenConnect stopped");
            } catch (Throwable ignored) {
            }
        }
    }

    @Override
    public void onRevoke() {
        remoteLog(profileId, "VPN permission revoked by system");
        // Direct stop on the dedicated stop thread (never the blocked worker thread).
        stopExecutor.execute(this::stopTunnel);
    }

    @Override
    public void onDestroy() {
        stopRequested = true;
        OpenConnectEngine eng = engine;
        if (eng != null) {
            try {
                eng.stop();
            } catch (Throwable ignored) {
            }
        }
        cancelNotification();
        worker.shutdownNow();
        stopExecutor.shutdownNow();
        if (current == this) current = null;
        super.onDestroy();
    }

    private void cancelNotification() {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) nm.cancel(NOTIF_ID);
        } catch (Throwable ignored) {
        }
    }

    // ------------------------------------------------------------------
    // OpenConnectEngine.Host callbacks (engine worker thread)
    // ------------------------------------------------------------------

    @Override
    public Builder newBuilder() {
        return new Builder();
    }

    @Override
    public boolean protectSocket(int fd) {
        if (proxyMode) return true; // no TUN: nothing to protect from
        return protect(fd);
    }

    @Override
    public void onProxyReady(String socksUrl, String httpUrl) {
        String id = profileId;
        if (id != null) VpnManager.get(this).onProxyBridgeReady(id, socksUrl, httpUrl);
    }

    @Override
    public android.content.Context bridgeContext() {
        return this;
    }

    @Override
    public void log(String message) {
        remoteLog(profileId, message);
    }

    @Override
    public void onConnected() {
        String id = profileId;
        if (id == null) return;
        VpnManager.get(this).onOpenConnectConnected(id);
    }

    @Override
    public void onDisconnected(String message) {
        if (ended) return;
        ended = true;
        String id = profileId;
        if (id != null && !stopRequested) {
            VpnManager vm = VpnManager.get(this);
            vm.log(id, message == null ? "OpenConnect session ended" : message);
            vm.onOpenConnectStopped(id);
        }
    }

    @Override
    public void onError(String message) {
        if (ended) return;
        ended = true;
        String id = profileId;
        if (id != null) {
            VpnManager vm = VpnManager.get(this);
            vm.log(id, "ERROR: " + message);
            vm.onOpenConnectError(id, message);
        }
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private void remoteLog(String id, String message) {
        if (id == null) return;
        VpnManager.get(this).log(id, message);
    }

    private void reportError(String id, String message) {
        ended = true;
        VpnManager vm = VpnManager.get(this);
        vm.log(id, "ERROR: " + message);
        vm.onOpenConnectError(id, message);
        running = false;
        stopForegroundCompat();
        cancelNotification();
        main.post(this::stopSelf);
    }

    /** Polled by VpnManager at 1 Hz: asks libopenconnect for fresh stats and returns totals. */
    public long[] trafficTotals() {
        OpenConnectEngine eng = engine;
        if (eng == null || !running) return null;
        eng.requestStatsNow();
        return eng.trafficTotals();
    }

    private boolean extractCurlAssets(String filesDir) {
        try {
            File out = new File(filesDir, "curl-bin");
            if (!out.exists() || out.length() == 0) {
                try (InputStream in = getAssets().open("raw/arm64-v8a/curl-bin");
                     FileOutputStream fos = new FileOutputStream(out)) {
                    byte[] buf = new byte[16384];
                    int n;
                    while ((n = in.read(buf)) > 0) fos.write(buf, 0, n);
                }
                //noinspection ResultOfMethodCallIgnored
                out.setExecutable(true);
            }
            File wrapper = new File(filesDir, "curl");
            if (!wrapper.exists()) {
                try (FileOutputStream fos = new FileOutputStream(wrapper)) {
                    fos.write(("#!/system/bin/sh\nexec " + out.getAbsolutePath() + " \"$@\"\n").getBytes("UTF-8"));
                }
                //noinspection ResultOfMethodCallIgnored
                wrapper.setExecutable(true);
            }
            return out.canExecute();
        } catch (Exception e) {
            remoteLog(profileId, "curl helper extraction failed: " + e.getMessage());
            return false;
        }
    }

    private void stopForegroundCompat() {
        try {
            stopForeground(true);
        } catch (Exception ignored) {
        }
    }
}
