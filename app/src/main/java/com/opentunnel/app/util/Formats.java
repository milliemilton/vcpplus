package com.opentunnel.app.util;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** Small formatting helpers used across UI and logs. */
public final class Formats {

    private Formats() {
    }

    public static String bytes(long b) {
        if (b < 1024) return b + " B";
        double kb = b / 1024.0;
        if (kb < 1024) return String.format(Locale.US, "%.2f kB", kb);
        double mb = kb / 1024.0;
        if (mb < 1024) return String.format(Locale.US, "%.2f MB", mb);
        return String.format(Locale.US, "%.2f GB", mb / 1024.0);
    }

    /** Speed label as in the mockup: "0.00 kB/s" below 1 MB/s, "1.25 MB/s" above. */
    public static String speed(long bytesPerSecond) {
        if (bytesPerSecond < 0) bytesPerSecond = 0;
        double kb = bytesPerSecond / 1024.0;
        if (kb < 1024) return String.format(Locale.US, "%.2f kB/s", kb);
        return String.format(Locale.US, "%.2f MB/s", kb / 1024.0);
    }

    public static String duration(long ms) {
        if (ms < 0) ms = 0;
        long totalSec = ms / 1000;
        long h = totalSec / 3600;
        long m = (totalSec % 3600) / 60;
        long s = totalSec % 60;
        if (h > 0) return String.format(Locale.US, "%d:%02d:%02d", h, m, s);
        return String.format(Locale.US, "%02d:%02d", m, s);
    }

    public static String time() {
        return new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
    }
}
