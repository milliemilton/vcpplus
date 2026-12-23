package com.opentunnel.app.util;

/**
 * Pure-Java catalog of the four selectable launcher icons (all white-background adaptive round
 * icons). Kept free of Android imports so it can be unit tested on the JVM.
 */
public final class AppIconCatalog {

    public static final int ICON_SHIELD = 0;
    public static final int ICON_TUNNEL = 1;
    public static final int ICON_LOCK = 2;
    public static final int ICON_ROUTING = 3;
    public static final int COUNT = 4;
    public static final int DEFAULT_ICON = ICON_SHIELD;

    public static final String PREFS_NAME = "opentunnel_icon";
    public static final String PREF_KEY = "app_icon";

    /** Stable identifiers (persisted in prefs). */
    public static final String[] IDS = {"shield", "tunnel", "lock", "routing"};

    /** Short human labels shown in the App icon picker. */
    public static final String[] LABELS = {"Shield +", "Tunnel arches", "Hex padlock", "Routing bypass"};

    /** Relative activity-alias class names declared in AndroidManifest.xml. */
    public static final String[] ALIASES = {".LauncherShield", ".LauncherTunnel", ".LauncherLock", ".LauncherRouting"};

    private AppIconCatalog() {
    }

    public static boolean isValid(int index) {
        return index >= 0 && index < COUNT;
    }

    public static int indexOfId(String id) {
        if (id == null) return -1;
        for (int i = 0; i < IDS.length; i++) {
            if (IDS[i].equalsIgnoreCase(id)) return i;
        }
        return -1;
    }

    /** Fully-qualified component class name of the launcher alias for the given icon. */
    public static String aliasClassName(String packageName, int index) {
        if (!isValid(index)) index = DEFAULT_ICON;
        return packageName + ALIASES[index];
    }

    public static String label(int index) {
        if (!isValid(index)) index = DEFAULT_ICON;
        return LABELS[index];
    }
}
