package com.opentunnel.app.engine;

import android.content.Context;

import java.lang.reflect.Field;

/**
 * The bundled strongSwan fork (io.github.tim06:ikev2 1.1.3) keeps a static application
 * context in StrongSwanApplication.mContext, normally set by StrongSwanApplication.onCreate().
 * OpenTunnel uses its own App class, so we set that field reflectively once per process;
 * LocalCertificateStore / TrustedCertificateManager need it to read the app's certificate
 * files in both the main process and the ":ikev2" service process.
 */
public final class StrongSwanBootstrap {

    private static volatile boolean done = false;

    private StrongSwanBootstrap() {
    }

    public static synchronized void ensureContext(Context context) {
        if (done || context == null) return;
        try {
            Class<?> cls = Class.forName("org.strongswan.android.logic.StrongSwanApplication");
            Field f = cls.getDeclaredField("mContext");
            f.setAccessible(true);
            if (f.get(null) == null) {
                f.set(null, context.getApplicationContext());
            }
            done = true;
        } catch (Throwable ignored) {
            // If reflection fails the CA import logs an honest error; nothing else breaks.
        }
    }
}
