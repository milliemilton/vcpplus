package com.opentunnel.app.engine;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.RemoteException;

import com.opentunnel.app.model.Profile;
import com.opentunnel.app.util.Prefs;
import com.tim.basevpn.IConnectionStateListener;
import com.tim.basevpn.IVPNService;
import com.tim.basevpn.state.ConnectionState;
import com.tim.openvpn.configuration.OpenVPNConfig;
import com.tim.openvpn.service.OpenVPNService;

/**
 * Live OpenVPN engine: drives the bundled OpenVPN 3 core through the
 * io.github.tim06:openvpn 1.1.3 wrapper (OpenVPNService runs in the ":openvpn" process,
 * libovpn3.so provides the userspace OpenVPN 3 client + TUN builder).
 *
 * Flow: OpenVPNService.Companion.startService(...) sends the OpenVPNConfig to the service;
 * we bind via IVPNService (AIDL) to observe ConnectionState updates.
 */
public final class OpenVpnEngine {

    private final Context appContext;
    private final EngineCallback callback;
    private final Handler main = new Handler(Looper.getMainLooper());

    private volatile IVPNService service;
    private boolean bound = false;
    private boolean stopping = false;
    private boolean sawConnecting = false;
    private boolean sawConnected = false;
    private boolean finished = false;

    private final IConnectionStateListener.Stub stateListener = new IConnectionStateListener.Stub() {
        @Override
        public void stateChanged(ConnectionState state) {
            main.post(() -> handleState(state));
        }

        @Override
        public void trafficUpdate(long rx, long tx, long a, long b) {
            // Not used for the traffic graph yet (no per-second counters exposed).
        }
    };

    private final ServiceConnection connection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            IVPNService svc = IVPNService.Stub.asInterface(binder);
            service = svc;
            if (svc == null) {
                main.post(() -> fail("OpenVPN service binder unavailable"));
                return;
            }
            try {
                svc.registerCallback(stateListener);
                handleState(svc.getState());
            } catch (RemoteException e) {
                main.post(() -> fail("OpenVPN service error: " + e.getMessage()));
            }
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            service = null;
            if (!stopping) main.post(() -> fail("OpenVPN service process ended"));
        }
    };

    public OpenVpnEngine(Context context, EngineCallback callback) {
        this.appContext = context.getApplicationContext();
        this.callback = callback;
    }

    /** Starts the OpenVPN tunnel. Call from a worker/background thread is fine. */
    public void connect(Profile p) throws Exception {
        String configText = OpenVpnConfigBuilder.buildConfigText(p, Prefs.effectiveDnsOverride(appContext));
        String type = OpenVpnConfigBuilder.transport(p);
        int port = OpenVpnConfigBuilder.remotePort(p);
        OpenVPNConfig config = new OpenVPNConfig(
                p.displayName(),
                OpenVpnConfigBuilder.remoteHost(p),
                port,
                type,
                null, null, null, null, null, null,
                configText);
        String[] allowed = OpenVpnConfigBuilder.allowedApplications(p, appContext.getPackageName(), Prefs.getSettings(appContext));

        Intent bind = new Intent(appContext, OpenVPNService.class);
        try {
            bound = appContext.bindService(bind, connection, Context.BIND_AUTO_CREATE);
        } catch (Exception ignored) {
            bound = false;
        }
        OpenVPNService.Companion.startService(appContext, config, null, allowed);
    }

    private void handleState(ConnectionState state) {
        if (state == null || stopping || finished) return;
        switch (state) {
            case CONNECTING:
            case READYFORCONNECT:
                sawConnecting = true;
                break;
            case CONNECTED:
                if (!sawConnected) {
                    sawConnected = true;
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
                    callback.onDisconnected("OpenVPN tunnel went down");
                } else if (sawConnecting) {
                    fail("OpenVPN connection failed");
                }
                break;
            default:
                break;
        }
    }

    private void fail(String message) {
        if (stopping || finished) return;
        finished = true;
        callback.onError(message);
    }

    public void disconnect() {
        stopping = true;
        try {
            OpenVPNService.Companion.stopService(appContext);
        } catch (Exception ignored) {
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
