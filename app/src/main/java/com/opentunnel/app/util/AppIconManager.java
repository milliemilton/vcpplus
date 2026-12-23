package com.opentunnel.app.util;

import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.service.quicksettings.TileService;

import com.opentunnel.app.R;
import com.opentunnel.app.engine.VpnManager;
import com.opentunnel.app.service.VpnQuickTileService;
import com.opentunnel.app.ui.widget.VpnWidgetProvider;

/**
 * Switches the launcher icon between the four selectable white-background adaptive round icons
 * by toggling the four MAIN/LAUNCHER activity-aliases, and keeps the status bar notification,
 * Quick Settings tile and home-screen widget in sync with the chosen icon.
 *
 * Safe switching order: the chosen alias is ENABLED first, then the other three are disabled,
 * so there is never a moment with all launcher aliases disabled.
 */
public final class AppIconManager {

    private static final int[] MONO_ICONS = {
            R.drawable.ic_stat_shield,
            R.drawable.ic_stat_tunnel,
            R.drawable.ic_stat_lock,
            R.drawable.ic_stat_routing,
    };

    private static final int[] FOREGROUND_ICONS = {
            R.drawable.ic_launcher_foreground,
            R.drawable.ic_tunnel_foreground,
            R.drawable.ic_lock_foreground,
            R.drawable.ic_routing_foreground,
    };

    private static final int[] WIDGET_ICONS = {
            R.drawable.ic_widget_shield,
            R.drawable.ic_widget_tunnel,
            R.drawable.ic_widget_lock,
            R.drawable.ic_widget_routing,
    };

    private AppIconManager() {
    }

    private static SharedPreferences sp(Context c) {
        return c.getApplicationContext().getSharedPreferences(AppIconCatalog.PREFS_NAME, Context.MODE_PRIVATE);
    }

    /** Currently selected icon index (defaults to Shield +). */
    public static int currentIcon(Context c) {
        int v = sp(c).getInt(AppIconCatalog.PREF_KEY, AppIconCatalog.DEFAULT_ICON);
        return AppIconCatalog.isValid(v) ? v : AppIconCatalog.DEFAULT_ICON;
    }

    private static void saveChoice(Context c, int index) {
        sp(c).edit().putInt(AppIconCatalog.PREF_KEY, index).apply();
    }

    /** Crisp single-color status bar / tile icon for the selected icon. */
    public static int getMonoIconRes(Context c) {
        return monoIconResFor(currentIcon(c));
    }

    /** Full-color foreground drawable (for preview badges). */
    public static int getForegroundIconRes(Context c) {
        return foregroundIconResFor(currentIcon(c));
    }

    /** Zoomed foreground drawable used inside the widget's white circular badge. */
    public static int getWidgetIconRes(Context c) {
        return widgetIconResFor(currentIcon(c));
    }

    public static int monoIconResFor(int index) {
        if (!AppIconCatalog.isValid(index)) index = AppIconCatalog.DEFAULT_ICON;
        return MONO_ICONS[index];
    }

    public static int foregroundIconResFor(int index) {
        if (!AppIconCatalog.isValid(index)) index = AppIconCatalog.DEFAULT_ICON;
        return FOREGROUND_ICONS[index];
    }

    public static int widgetIconResFor(int index) {
        if (!AppIconCatalog.isValid(index)) index = AppIconCatalog.DEFAULT_ICON;
        return WIDGET_ICONS[index];
    }

    /** Index of the launcher alias currently enabled, or -1 when none could be determined. */
    public static int enabledAliasIndex(Context context) {
        PackageManager pm = context.getPackageManager();
        String pkg = context.getPackageName();
        for (int i = 0; i < AppIconCatalog.COUNT; i++) {
            ComponentName cn = new ComponentName(pkg, AppIconCatalog.aliasClassName(pkg, i));
            try {
                int state = pm.getComponentEnabledSetting(cn);
                if (state == PackageManager.COMPONENT_ENABLED_STATE_ENABLED) return i;
            } catch (Throwable ignored) {
            }
        }
        return -1;
    }

    /**
     * Switches the launcher icon: enables the chosen alias FIRST, then disables the other three
     * (both with DONT_KILL_APP so the running process is not killed), persists the choice and
     * refreshes the status bar notification, Quick Settings tile and widget.
     */
    public static void applyIcon(Context context, int index) {
        if (!AppIconCatalog.isValid(index)) index = AppIconCatalog.DEFAULT_ICON;
        Context app = context.getApplicationContext();
        PackageManager pm = app.getPackageManager();
        String pkg = app.getPackageName();

        ComponentName chosen = new ComponentName(pkg, AppIconCatalog.aliasClassName(pkg, index));
        // 1) Enable the chosen alias FIRST — never leave all four disabled.
        try {
            int state = pm.getComponentEnabledSetting(chosen);
            if (state != PackageManager.COMPONENT_ENABLED_STATE_ENABLED) {
                pm.setComponentEnabledSetting(chosen,
                        PackageManager.COMPONENT_ENABLED_STATE_ENABLED, PackageManager.DONT_KILL_APP);
            }
        } catch (Throwable ignored) {
        }
        // 2) Disable the other three.
        for (int i = 0; i < AppIconCatalog.COUNT; i++) {
            if (i == index) continue;
            ComponentName other = new ComponentName(pkg, AppIconCatalog.aliasClassName(pkg, i));
            try {
                int state = pm.getComponentEnabledSetting(other);
                if (state != PackageManager.COMPONENT_ENABLED_STATE_DISABLED) {
                    pm.setComponentEnabledSetting(other,
                            PackageManager.COMPONENT_ENABLED_STATE_DISABLED, PackageManager.DONT_KILL_APP);
                }
            } catch (Throwable ignored) {
            }
        }
        saveChoice(app, index);
        refreshSurfaces(app);
    }

    /** Re-posts every surface that shows the app icon: widget, QS tile, active notification. */
    public static void refreshSurfaces(Context context) {
        Context app = context.getApplicationContext();
        try {
            VpnWidgetProvider.updateAll(app);
        } catch (Throwable ignored) {
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            try {
                TileService.requestListeningState(app, new ComponentName(app, VpnQuickTileService.class));
            } catch (Throwable ignored) {
            }
        }
        try {
            VpnManager.refreshActiveNotification(app);
        } catch (Throwable ignored) {
        }
    }
}
