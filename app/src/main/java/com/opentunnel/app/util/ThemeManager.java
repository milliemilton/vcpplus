package com.opentunnel.app.util;

import android.app.Activity;
import android.content.Context;
import android.content.res.Configuration;
import android.util.TypedValue;

import com.opentunnel.app.R;
import com.opentunnel.app.model.GlobalSettings;

/**
 * App theme manager: 5 persisted modes —
 *   DEFAULT (System default: light system -> Light, dark system -> Dark),
 *   LIGHT, GRAY (classic 0.5.0 matte gray), DARK (0.5.1 cool slate), AMOLED (true black).
 *
 * Pure helper methods (normalize/labels/resolve/isLight) are unit-tested on the JVM; the
 * Android helpers apply the chosen theme before super.onCreate() and resolve palette colors
 * from theme attributes so every screen follows the active theme.
 */
public final class ThemeManager {

    public static final String DEFAULT = GlobalSettings.THEME_DEFAULT;
    public static final String LIGHT = GlobalSettings.THEME_LIGHT;
    public static final String GRAY = GlobalSettings.THEME_GRAY;
    public static final String DARK = GlobalSettings.THEME_DARK;
    public static final String AMOLED = GlobalSettings.THEME_AMOLED;

    public static final String[] MODES = GlobalSettings.THEME_MODES;
    public static final String[] LABELS = GlobalSettings.THEME_LABELS;

    private ThemeManager() {
    }

    public static String normalize(String mode) {
        return GlobalSettings.normalizeThemeMode(mode);
    }

    public static String labelFor(String mode) {
        String m = normalize(mode);
        for (int i = 0; i < MODES.length; i++) {
            if (MODES[i].equals(m)) return LABELS[i];
        }
        return LABELS[0];
    }

    /** Position of a mode in {@link #MODES} (for single-choice dialogs). */
    public static int indexOf(String mode) {
        String m = normalize(mode);
        for (int i = 0; i < MODES.length; i++) {
            if (MODES[i].equals(m)) return i;
        }
        return 0;
    }

    /**
     * Resolves a persisted mode to a concrete palette name (LIGHT / GRAY / DARK / AMOLED).
     * DEFAULT follows the system night mode: dark -> DARK, light -> LIGHT.
     */
    public static String resolveConcrete(String mode, boolean systemNight) {
        String m = normalize(mode);
        if (DEFAULT.equals(m)) return systemNight ? DARK : LIGHT;
        return m;
    }

    /** True when the concrete palette is the light one (dark system bar icons). */
    public static boolean isLightConcrete(String concrete) {
        return LIGHT.equals(normalizeConcrete(concrete));
    }

    private static String normalizeConcrete(String mode) {
        String m = normalize(mode);
        if (DEFAULT.equals(m) || GRAY.equals(m) || DARK.equals(m) || AMOLED.equals(m)) return m;
        return m;
    }

    // ------------------------------------------------------------------
    // Android helpers
    // ------------------------------------------------------------------

    public static boolean isSystemNight(Context ctx) {
        if (ctx == null) return true;
        try {
            Configuration c = ctx.getResources().getConfiguration();
            return (c.uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        } catch (Throwable t) {
            return true;
        }
    }

    /** Concrete palette currently active for this context. */
    public static String currentConcrete(Context ctx) {
        String mode = DEFAULT;
        try {
            mode = Prefs.getSettings(ctx).themeMode;
        } catch (Throwable ignored) {
        }
        return resolveConcrete(mode, isSystemNight(ctx));
    }

    public static boolean isLight(Context ctx) {
        return isLightConcrete(currentConcrete(ctx));
    }

    public static int themeResFor(String concrete) {
        switch (normalize(concrete)) {
            case LIGHT:
                return R.style.Theme_OpenTunnel_Light;
            case GRAY:
                return R.style.Theme_OpenTunnel_Gray;
            case AMOLED:
                return R.style.Theme_OpenTunnel_Amoled;
            case DARK:
            default:
                return R.style.Theme_OpenTunnel;
        }
    }

    /** Call BEFORE super.onCreate() in every Activity. */
    public static void applyTheme(Activity activity) {
        if (activity == null) return;
        activity.setTheme(themeResFor(currentConcrete(activity)));
    }

    public static void setMode(Context ctx, String mode) {
        GlobalSettings s = Prefs.getSettings(ctx);
        s.themeMode = normalize(mode);
        Prefs.saveSettings(ctx, s);
    }

    /**
     * Resolves a palette color (R.color.bg, R.color.text_primary, ...) from the active theme
     * attribute (?attr/ot_&lt;name&gt;); falls back to the raw dark-palette resource when the
     * context theme does not define the attribute (e.g. home-screen widget RemoteViews).
     */
    public static int color(Context ctx, int colorResId) {
        if (ctx == null) return 0;
        try {
            String name = ctx.getResources().getResourceEntryName(colorResId);
            int attrId = ctx.getResources().getIdentifier("ot_" + name, "attr", ctx.getPackageName());
            if (attrId != 0) {
                TypedValue tv = new TypedValue();
                if (ctx.getTheme().resolveAttribute(attrId, tv, true)) return tv.data;
            }
        } catch (Throwable ignored) {
        }
        try {
            return ctx.getResources().getColor(colorResId);
        } catch (Throwable t) {
            return 0;
        }
    }
}
