package com.opentunnel.app.engine;

import android.content.Context;

import org.strongswan.android.logic.StrongSwanApplication;

/**
 * strongSwan (vendored Android 2.7.0 Java layer + 6.2.0 native core, replacing
 * io.github.tim06:ikev2 1.1.3 / strongSwan 5.9.11) keeps a static application
 * context, database helper and instance in StrongSwanApplication, normally set
 * by StrongSwanApplication.onCreate(). OpenTunnel uses its own App class, so
 * we initialise those statics via StrongSwanApplication.init(Context) once per
 * process; LocalCertificateStore / TrustedCertificateManager / the profile
 * data source need them in both the main process and the ":ikev2" process.
 *
 * Failures are recorded (not swallowed): IKEv2 connect fails fast with the
 * recorded reason instead of dying later inside strongSwan with no trace.
 */
public final class StrongSwanBootstrap {

    private static volatile boolean done = false;
    private static volatile String lastFailure = null;

    private StrongSwanBootstrap() {
    }

    /** Ensures the strongSwan statics are initialised. Returns true on success. */
    public static synchronized boolean ensureContext(Context context) {
        if (done) return true;
        if (context == null) {
            lastFailure = "no context";
            return false;
        }
        try {
            StrongSwanApplication.init(context);
            if (StrongSwanApplication.getContext() == null
                    || StrongSwanApplication.getInstance() == null
                    || StrongSwanApplication.getInstance().getDatabaseHelper() == null) {
                lastFailure = "StrongSwanApplication statics still null after init";
                return false;
            }
            done = true;
            lastFailure = null;
            return true;
        } catch (Throwable t) {
            lastFailure = t.getClass().getSimpleName()
                    + (t.getMessage() != null ? ": " + t.getMessage() : "");
            return false;
        }
    }

    public static boolean isReady() {
        return done;
    }

    /** Recorded bootstrap failure reason, or null when ready/never attempted. */
    public static String lastFailure() {
        return lastFailure;
    }
}
