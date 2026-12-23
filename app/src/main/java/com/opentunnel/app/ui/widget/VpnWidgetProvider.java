package com.opentunnel.app.ui.widget;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.view.View;
import android.widget.RemoteViews;

import com.opentunnel.app.R;
import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.engine.VpnManager;
import com.opentunnel.app.model.Profile;
import com.opentunnel.app.ui.ProfileListActivity;
import com.opentunnel.app.ui.TileConnectActivity;
import com.opentunnel.app.util.AppIconManager;
import com.opentunnel.app.util.CountryFlag;
import com.opentunnel.app.util.Prefs;

import java.util.List;

/**
 * Home-screen widget (matte dark #262626 / #3B3B3B card with #76C7C0 accent, matching the app).
 * Shows the profile name, protocol/host line, live status (Connected / Connecting / Disconnected)
 * and a toggle button that connects/disconnects via the TileConnectActivity trampoline.
 * Refreshed automatically on every VpnManager state change (VpnStateNotifier broadcast).
 */
public class VpnWidgetProvider extends AppWidgetProvider {

    public static final String ACTION_WIDGET_REFRESH = "com.opentunnel.app.action.WIDGET_REFRESH";

    @Override
    public void onUpdate(Context context, AppWidgetManager appWidgetManager, int[] appWidgetIds) {
        for (int id : appWidgetIds) {
            updateWidget(context, appWidgetManager, id);
        }
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        super.onReceive(context, intent);
        if (intent != null && ACTION_WIDGET_REFRESH.equals(intent.getAction())) {
            AppWidgetManager mgr = AppWidgetManager.getInstance(context);
            int[] ids = mgr.getAppWidgetIds(new ComponentName(context, VpnWidgetProvider.class));
            for (int id : ids) updateWidget(context, mgr, id);
        }
    }

    /** Refreshes every placed widget immediately (alias used by the icon switcher). */
    public static void updateAll(Context context) {
        refreshAll(context);
    }

    /** Refreshes every placed widget immediately. */
    public static void refreshAll(Context context) {
        try {
            AppWidgetManager mgr = AppWidgetManager.getInstance(context);
            int[] ids = mgr.getAppWidgetIds(new ComponentName(context, VpnWidgetProvider.class));
            for (int id : ids) updateWidget(context, mgr, id);
        } catch (Throwable ignored) {
        }
    }

    private static int piFlags() {
        return PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? PendingIntent.FLAG_IMMUTABLE : 0);
    }

    private static void updateWidget(Context context, AppWidgetManager mgr, int widgetId) {
        VpnManager vm = VpnManager.get(context);
        ProfileStore store = ProfileStore.get(context);
        RemoteViews rv = new RemoteViews(context.getPackageName(), R.layout.widget_vpn);

        try {
            rv.setImageViewResource(R.id.widget_icon, AppIconManager.getWidgetIconRes(context));
        } catch (Throwable ignored) {
        }

        VpnManager.Status st = vm.getStatus();
        boolean connected = st == VpnManager.Status.CONNECTED;
        boolean connecting = st == VpnManager.Status.CONNECTING;
        Profile shown = null;
        String statusText;
        if (connected || connecting) {
            shown = store.get(vm.getActiveProfileId());
            if (shown == null) {
                List<Profile> all = store.all();
                shown = all.isEmpty() ? null : all.get(0);
            }
            statusText = connecting ? "Connecting" : "Connected";
        } else {
            shown = store.get(Prefs.getLastProfileId(context));
            if (shown == null) {
                List<Profile> all = store.all();
                shown = all.isEmpty() ? null : all.get(0);
            }
            statusText = store.all().isEmpty() ? "No profiles" : "Disconnected";
        }

        if (shown != null) {
            String name = vm.getActiveProfileName();
            if (name == null || name.trim().isEmpty() || shown.id.equals(vm.getActiveProfileId())) {
                name = shown.displayName();
            }
            rv.setTextViewText(R.id.widget_name, CountryFlag.withFlag(name));
            rv.setTextViewText(R.id.widget_detail, shown.subtitle());
        } else {
            rv.setTextViewText(R.id.widget_name, "VPN Client Pro+");
            rv.setTextViewText(R.id.widget_detail, "Tap to open the app and add a profile");
        }
        rv.setTextViewText(R.id.widget_status, statusText);
        try {
            int color = com.opentunnel.app.util.ThemeManager.color(context, connected ? R.color.accent
                    : connecting ? R.color.star : R.color.text_secondary);
            rv.setTextColor(R.id.widget_status, color);
        } catch (Throwable ignored) {
        }

        if (shown == null) {
            rv.setTextViewText(R.id.widget_toggle, "OPEN");
            rv.setViewVisibility(R.id.widget_toggle, View.VISIBLE);
            Intent open = new Intent(context, ProfileListActivity.class);
            open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            rv.setOnClickPendingIntent(R.id.widget_toggle, PendingIntent.getActivity(context, 2, open, piFlags()));
        } else {
            rv.setTextViewText(R.id.widget_toggle, (connected || connecting) ? "STOP" : "START");
            rv.setViewVisibility(R.id.widget_toggle, View.VISIBLE);
            Intent toggle = new Intent(context, TileConnectActivity.class);
            toggle.setAction(TileConnectActivity.ACTION_TOGGLE);
            toggle.putExtra(TileConnectActivity.EXTRA_PROFILE_ID, shown.id);
            toggle.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            rv.setOnClickPendingIntent(R.id.widget_toggle, PendingIntent.getActivity(context, 1, toggle, piFlags()));
        }

        // Tapping the card body (outside the button) opens the app.
        Intent open = new Intent(context, ProfileListActivity.class);
        open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        rv.setOnClickPendingIntent(R.id.widget_root, PendingIntent.getActivity(context, 3, open, piFlags()));

        mgr.updateAppWidget(widgetId, rv);
    }
}
