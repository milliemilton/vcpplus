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
        // Initialise the persisted profile store and the VPN manager eagerly so the
        // service always sees the same singleton instances.
        ProfileStore.get(this);
        VpnManager.get(this);
        // Initialise the 3.x VPNProtocols runtime used by the SSTP engine (main + ":sstp"
        // process only; the legacy OpenVPN/IKEv2 processes are left untouched).
        SstpEngine.initInApplication(this);
        // strongSwan's LocalCertificateStore reads its static application context from
        // StrongSwanApplication.mContext; provide it in every process (main + ":ikev2").
        StrongSwanBootstrap.ensureContext(this);
        // Capture uncaught Java crashes of the ":ikev2" process to files/ikev2_crash.txt so
        // Ikev2Engine can append the stack trace to the connect log (no-op in other processes).
        Ikev2CrashLog.installIfIkev2Process(this);
    }
}
