package com.opentunnel.app;

import android.app.Application;

import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.engine.Ikev2CrashLog;
import com.opentunnel.app.engine.SstpEngine;
import com.opentunnel.app.engine.StrongSwanBootstrap;
import com.opentunnel.app.engine.VpnManager;

public class App extends Application {

    @Override
    public void onCreate() {
        super.onCreate();
        // In the ":ikev2" process keep init minimal: that process only hosts
        // strongSwan's CharonVpnService/VpnStateService. Initialising the profile
        // store / VPN manager there too is unnecessary cross-process interference
        // (shared files, executors) in the process that was dying within 1s.
        String proc = Ikev2CrashLog.currentProcessName(this);
        boolean ikev2Process = proc != null && proc.endsWith(":ikev2");
        if (!ikev2Process) {
            // Initialise the persisted profile store and the VPN manager eagerly so
            // the service always sees the same singleton instances.
            ProfileStore.get(this);
            VpnManager.get(this);
        }
        // Initialise the 3.x VPNProtocols runtime used by the SSTP engine (main + ":sstp"
        // process only; the legacy OpenVPN/IKEv2 processes are left untouched).
        SstpEngine.initInApplication(this);
        // strongSwan's LocalCertificateStore reads its static application context from
        // StrongSwanApplication.mContext; provide it in every process (main + ":ikev2").
        StrongSwanBootstrap.ensureContext(this);
        // Capture uncaught Java crashes in the main process (files/main_crash.txt) and
        // the ":ikev2" process (files/ikev2_crash.txt) so a connect that dies silently
        // still leaves a stack trace Ikev2Engine/VpnManager can surface in the log.
        Ikev2CrashLog.installAll(this);
    }
}
