package com.opentunnel.app.engine;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.service.quicksettings.TileService;

/**
 * Tells the home-screen widget and the Quick Settings tile that VPN state or profile data
 * changed. Used by VpnManager on every state transition and by the UI after profile edits.
 */
public final class VpnStateNotifier {

    public static final String ACTION_WIDGET_REFRESH = "com.opentunnel.app.action.WIDGET_REFRESH";
    public static final String QS_TILE_CLASS = "com.opentunnel.app.service.VpnQuickTileService";

    private VpnStateNotifier() {
    }

    public static void notifyChanged(Context context) {
        if (context == null) return;
        Context app = context.getApplicationContext();
        try {
            Intent i = new Intent(ACTION_WIDGET_REFRESH);
            i.setPackage(app.getPackageName());
            app.sendBroadcast(i);
        } catch (Throwable ignored) {
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            try {
                TileService.requestListeningState(app, new ComponentName(app.getPackageName(), QS_TILE_CLASS));
            } catch (Throwable ignored) {
            }
        }
    }
}
