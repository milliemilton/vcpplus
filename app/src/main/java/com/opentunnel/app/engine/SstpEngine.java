package com.opentunnel.app.engine;

import android.app.ActivityManager;
import android.app.Application;
import android.content.Context;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import com.opentunnel.app.model.Profile;
import com.opentunnel.app.util.Prefs;
import com.tim.basevpn.vpn.api.CommandResult;
import com.tim.basevpn.vpn.api.DisconnectReason;
import com.tim.basevpn.vpn.api.VpnConfig;
import com.tim.basevpn.vpn.api.VpnStateHolder;
import com.tim.basevpn.vpn.api.VpnStateHolderAsync;
import com.tim.basevpn.vpn.api.VpnUiState;
import com.tim.vpnprotocols.sstp.SstpProtocol;
import com.tim.vpnprotocols.sstp.init.InitSstpVpnLibraryKt;

import java.util.ArrayList;
import java.util.List;

import kotlin.Unit;
import kotlin.jvm.functions.Function0;
import kotlinx.coroutines.CoroutineScope;
import kotlinx.coroutines.GlobalScope;

/**
 * Live SSTP engine: pure-Kotlin io.github.tim06:vpnprotocols-sstp 3.0.4 runtime
 * (SstpVpnService runs in the ":sstp" process, no native libraries).
 *
 * Flow:
 *   1. App.onCreate calls {@link #initInApplication(Application)} (main + ":sstp" processes)
 *   2. a shared VpnStateHolder is created for SstpProtocol.descriptor
 *   3. connect() sends the serialised SstpConfiguration via VpnStateHolderAsync
 *   4. currentState() is polled every 500 ms to mirror the service state into VpnManager
 */
public final class SstpEngine {

    private static final String TAG = "SstpEngine";

    private static final CoroutineScope SCOPE = GlobalScope.INSTANCE;

    private static VpnStateHolder sharedHolder;
    private static boolean creatingHolder = false;
    private static final List<VpnStateHolder.CreationCallback> pendingHolders = new ArrayList<>();

    private final Context appContext;
    private final EngineCallback callback;
    private final Handler main = new Handler(Looper.getMainLooper());

    private String configJson;
    // Proxy mode (0.6.1): null = VPN mode. Descriptor file in filesDir is
    // read by SstpCapturingBuilder in the :sstp process.
    private Socks2TunBridge.Descriptor proxyDescriptor;
    private volatile VpnStateHolder holder;
    private boolean stopping = false;
    private boolean connecting = false;
    private boolean connected = false;
    private boolean finished = false;
    private int polls = 0;
    private int unavailablePolls = 0;

    public SstpEngine(Context context, EngineCallback callback) {
        this.appContext = context.getApplicationContext();
        this.callback = callback;
    }

    // ------------------------------------------------------------------
    // Application init
    // ------------------------------------------------------------------

    /**
     * Initialises the 3.x VPNProtocols runtime. Only the main process and the ":sstp"
     * service process need it (the legacy OpenVPN/IKEv2 processes must stay untouched).
     */
    public static void initInApplication(Application app) {
        String proc = currentProcessName(app);
        String pkg = app.getPackageName();
        if (proc != null && !proc.equals(pkg) && !proc.equals(pkg + ":sstp")) return;
        try {
            InitSstpVpnLibraryKt.initializeSstpVpnLibrary(app, new Function0<Unit>() {
                @Override
                public Unit invoke() {
                    return Unit.INSTANCE;
                }
            }, null, null, null);
        } catch (Throwable t) {
            Log.w(TAG, "SSTP library init failed", t);
        }
    }

    public static String currentProcessName(Context ctx) {
        try {
            if (Build.VERSION.SDK_INT >= 28) return Application.getProcessName();
        } catch (Throwable ignored) {
        }
        try {
            ActivityManager am = (ActivityManager) ctx.getSystemService(Context.ACTIVITY_SERVICE);
            if (am != null) {
                int pid = android.os.Process.myPid();
                List<ActivityManager.RunningAppProcessInfo> list = am.getRunningAppProcesses();
                if (list != null) {
                    for (ActivityManager.RunningAppProcessInfo info : list) {
                        if (info.pid == pid) return info.processName;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Shared state holder
    // ------------------------------------------------------------------

    private static synchronized void ensureHolder(Context ctx, VpnStateHolder.CreationCallback cb) {
        if (sharedHolder != null) {
            cb.onReady(sharedHolder);
            return;
        }
        pendingHolders.add(cb);
        if (creatingHolder) return;
        creatingHolder = true;
        final Context appCtx = ctx.getApplicationContext();
        try {
            VpnStateHolder.createForDescriptorAsync(appCtx, SstpProtocol.descriptor, null,
                    new VpnStateHolder.CreationCallback() {
                        @Override
                        public void onReady(VpnStateHolder holder) {
                            List<VpnStateHolder.CreationCallback> notify;
                            synchronized (SstpEngine.class) {
                                sharedHolder = holder;
                                creatingHolder = false;
                                notify = new ArrayList<>(pendingHolders);
                                pendingHolders.clear();
                            }
                            for (VpnStateHolder.CreationCallback c : notify) {
                                try {
                                    c.onReady(holder);
                                } catch (Throwable ignored) {
                                }
                            }
                        }

                        @Override
                        public void onError(Throwable t) {
                            List<VpnStateHolder.CreationCallback> notify;
                            synchronized (SstpEngine.class) {
                                creatingHolder = false;
                                notify = new ArrayList<>(pendingHolders);
                                pendingHolders.clear();
                            }
                            for (VpnStateHolder.CreationCallback c : notify) {
                                try {
                                    c.onError(t);
                                } catch (Throwable ignored) {
                                }
                            }
                        }
                    });
        } catch (Throwable t) {
            creatingHolder = false;
            pendingHolders.remove(cb);
            cb.onError(t);
        }
    }

    // ------------------------------------------------------------------
    // Connect / disconnect
    // ------------------------------------------------------------------

    public void connect(Profile p) {
        connect(p, null);
    }

    public void connect(Profile p, Socks2TunBridge.Descriptor proxy) {
        this.proxyDescriptor = proxy != null && proxy.proxy ? proxy : null;
        try {
            // Always written, so a stale proxy descriptor can never leak
            // into a later VPN-mode attempt in the :sstp process.
            Socks2TunBridge.Descriptor descriptor = proxyDescriptor != null
                    ? proxyDescriptor : new Socks2TunBridge.Descriptor();
            descriptor.writeTo(Socks2TunBridge.descriptorFile(appContext, "sstp"));
            Socks2TunBridge.clearStatus(appContext, "sstp");
            if (proxyDescriptor != null) {
                callback.onLog("SSTP proxy mode: socketpair + socks2tun local SOCKS5/HTTP on 127.0.0.1:"
                        + proxyDescriptor.socksPort + "/" + proxyDescriptor.httpPort
                        + " (no VpnService TUN/consent; per-app split tunneling does not apply)");
            }
        } catch (Throwable t) {
            fail("SSTP proxy descriptor error: " + msg(t));
            return;
        }
        try {
            configJson = SstpConfigBuilder.buildJson(p, appContext.getPackageName(), Prefs.effectiveDnsOverride(appContext), Prefs.getSettings(appContext));
        } catch (Throwable t) {
            fail("SSTP configuration error: " + msg(t));
            return;
        }
        final VpnStateHolder.CreationCallback holderCb = new VpnStateHolder.CreationCallback() {
            @Override
            public void onReady(VpnStateHolder holder) {
                main.post(() -> startConnect(holder));
            }

            @Override
            public void onError(Throwable t) {
                main.post(() -> fail("SSTP engine unavailable: " + msg(t)));
            }
        };
        // Holder creation touches Koin/coroutines from the library — keep it on the main thread.
        main.post(() -> ensureHolder(appContext, holderCb));
    }

    private void startConnect(VpnStateHolder holder) {
        if (stopping || finished) return;
        this.holder = holder;
        connecting = true;
        try {
            VpnStateHolderAsync.connect(holder, SCOPE, new VpnConfig(configJson),
                    new VpnStateHolderAsync.CommandCallback() {
                        @Override
                        public void onResult(CommandResult result) {
                            if (result instanceof CommandResult.Rejected) {
                                CommandResult.Rejected rej = (CommandResult.Rejected) result;
                                main.post(() -> fail("SSTP connect rejected: " + rej.getReason()));
                            }
                        }

                        @Override
                        public void onError(Throwable t) {
                            main.post(() -> fail("SSTP connect error: " + msg(t)));
                        }
                    });
        } catch (Throwable t) {
            fail("SSTP connect error: " + msg(t));
            return;
        }
        main.postDelayed(poll, 400);
    }

    private final Runnable poll = new Runnable() {
        @Override
        public void run() {
            if (stopping || finished) return;
            VpnStateHolder h = holder;
            if (h == null) {
                main.postDelayed(this, 500);
                return;
            }
            VpnUiState st;
            try {
                st = h.currentState();
            } catch (Throwable t) {
                fail("SSTP state error: " + msg(t));
                return;
            }
            polls++;
            if (st instanceof VpnUiState.Connected) {
                unavailablePolls = 0;
                if (!connected) {
                    connected = true;
                    if (proxyDescriptor != null) {
                        // Bridge READY precedes Connected (establish() only
                        // returns the fd once the bridge listens); the :sstp
                        // process recorded the addresses in the status file.
                        String[] status = Socks2TunBridge.readStatus(appContext, "sstp");
                        if (status != null) {
                            callback.onProxyReady(
                                    status[0] == null ? null : "socks5://" + status[0],
                                    status[1] == null ? null : "http://" + status[1]);
                        } else {
                            callback.onLog("SSTP proxy mode: bridge status file not found yet — "
                                    + "proxy should be on 127.0.0.1:" + proxyDescriptor.socksPort
                                    + "/" + proxyDescriptor.httpPort);
                            callback.onProxyReady(
                                    "socks5://127.0.0.1:" + proxyDescriptor.socksPort,
                                    "http://127.0.0.1:" + proxyDescriptor.httpPort);
                        }
                    }
                    callback.onConnected();
                }
            } else if (st instanceof VpnUiState.Connecting) {
                connecting = true;
                unavailablePolls = 0;
            } else if (st instanceof VpnUiState.Disconnecting) {
                // wait for the service to finish shutting the tunnel down
            } else if (st instanceof VpnUiState.Disconnected) {
                VpnUiState.Disconnected d = (VpnUiState.Disconnected) st;
                DisconnectReason reason = d.getReason();
                if (connected) {
                    finished = true;
                    callback.onDisconnected("SSTP tunnel went down" + reasonSuffix(reason));
                    return;
                }
                if (connecting && reason != DisconnectReason.Initial && reason != DisconnectReason.UserRequested) {
                    fail("SSTP connection failed" + reasonSuffix(reason));
                    return;
                }
            } else if (st instanceof VpnUiState.ServiceUnavailable) {
                VpnUiState.ServiceUnavailable s = (VpnUiState.ServiceUnavailable) st;
                unavailablePolls++;
                if (unavailablePolls >= 24 && !connected) {
                    fail("SSTP service unavailable (" + s.getReason() + ")");
                    return;
                }
            }
            if (polls > 100 && !connected) {
                fail("SSTP connection timed out");
                return;
            }
            main.postDelayed(this, 500);
        }
    };

    private static String reasonSuffix(DisconnectReason reason) {
        return reason == null ? "" : " (" + reason + ")";
    }

    private void fail(String message) {
        if (stopping || finished) return;
        finished = true;
        main.removeCallbacks(poll);
        callback.onError(message);
    }

    public void disconnect() {
        stopping = true;
        main.removeCallbacks(poll);
        VpnStateHolder h = holder;
        if (h != null) {
            try {
                VpnStateHolderAsync.disconnect(h, SCOPE, new VpnStateHolderAsync.CommandCallback() {
                    @Override
                    public void onResult(CommandResult result) {
                    }

                    @Override
                    public void onError(Throwable t) {
                    }
                });
            } catch (Throwable ignored) {
            }
        }
    }

    private static String msg(Throwable t) {
        if (t == null) return "unknown error";
        String m = t.getMessage();
        return m == null || m.isEmpty() ? t.getClass().getSimpleName() : m;
    }
}
