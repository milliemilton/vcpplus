package com.opentunnel.app.engine;

import android.app.ActivityManager;
import android.app.Application;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.os.Build;
import android.os.Process;

import java.io.File;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.io.RandomAccessFile;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Diagnostics for the strongSwan ":ikev2" process.
 *
 * The ":ikev2" process runs our Application class too, so an UncaughtExceptionHandler
 * installed there writes any uncaught Java crash stack trace to a shared app-files file
 * ({@code getFilesDir()/ikev2_crash.txt}) that the main-process {@link Ikev2Engine} can read
 * and append to the connect log. Native crashes (SIGSEGV/SIGABRT) cannot be caught by a Java
 * handler; those are covered by {@code ActivityManager.getHistoricalProcessExitReasons()}
 * (Android 11 / API 30+), which reports REASON_CRASH, REASON_CRASH_NATIVE, REASON_ANR and the
 * exit status/signal plus description.
 */
public final class Ikev2CrashLog {

    public static final String FILE_NAME = "ikev2_crash.txt";
    public static final String MAIN_FILE_NAME = "main_crash.txt";
    private static final String IKEV2_PROCESS_SUFFIX = ":ikev2";
    private static final int MAX_FILE_BYTES = 16384;
    private static final int MAX_FORMAT_CHARS = 8192;

    private Ikev2CrashLog() {
    }

    public static File file(Context context) {
        return new File(context.getApplicationContext().getFilesDir(), FILE_NAME);
    }

    /**
     * Installs the crash handler when the current process is ":ikev2". Safe to call from every
     * process (main / :ikev2 / :sstp) — it does nothing outside :ikev2.
     */
    public static void installIfIkev2Process(Context context) {
        install(context, true);
    }

    /**
     * Installs the crash handler in the main process too (files/main_crash.txt) as
     * well as ":ikev2" (files/ikev2_crash.txt). A main-process crash during an IKEv2
     * connect previously vanished with no trace — the click just bounced back to
     * the main page. Other processes (":sstp") are left alone.
     */
    public static void installAll(Context context) {
        install(context, false);
    }

    private static void install(Context context, boolean ikev2Only) {
        try {
            if (context == null) return;
            String proc = currentProcessName(context);
            boolean isIkev2 = proc != null && proc.endsWith(IKEV2_PROCESS_SUFFIX);
            boolean isMain = proc != null && !proc.contains(":");
            if (ikev2Only && !isIkev2) return;
            if (!ikev2Only && !isIkev2 && !isMain) return;
            final File crashFile = new File(context.getApplicationContext().getFilesDir(),
                    isIkev2 ? FILE_NAME : MAIN_FILE_NAME);
            final Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
            Thread.setDefaultUncaughtExceptionHandler((thread, throwable) -> {
                try {
                    append(crashFile, formatCrash(thread, throwable));
                } catch (Throwable ignored) {
                }
                if (previous != null) {
                    previous.uncaughtException(thread, throwable);
                }
            });
        } catch (Throwable ignored) {
        }
    }

    public static String currentProcessName(Context context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                String n = Application.getProcessName();
                if (n != null && !n.isEmpty()) return n;
            } catch (Throwable ignored) {
            }
        }
        try {
            ActivityManager am = (ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE);
            if (am != null) {
                List<ActivityManager.RunningAppProcessInfo> list = am.getRunningAppProcesses();
                if (list != null) {
                    int pid = Process.myPid();
                    for (ActivityManager.RunningAppProcessInfo pi : list) {
                        if (pi.pid == pid) return pi.processName;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    /** Formats an uncaught exception (redacted, bounded) for ikev2_crash.txt. */
    public static String formatCrash(Thread thread, Throwable throwable) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== crash ")
                .append(new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(new Date()))
                .append(" ===\n");
        sb.append("thread: ").append(thread == null ? "?" : thread.getName()).append('\n');
        if (throwable != null) {
            StringWriter sw = new StringWriter();
            throwable.printStackTrace(new PrintWriter(sw));
            for (String line : sw.toString().split("\r?\n")) {
                sb.append(redact(line)).append('\n');
                if (sb.length() >= MAX_FORMAT_CHARS) {
                    sb.append("... (truncated)\n");
                    break;
                }
            }
        }
        return sb.toString();
    }

    /** Short redacted stack summary (exception + first frames) for connect logs. */
    public static String stackSummary(Throwable t) {
        if (t == null) return "(no exception)";
        StringBuilder sb = new StringBuilder();
        sb.append(t.getClass().getName());
        if (t.getMessage() != null && !t.getMessage().isEmpty()) {
            sb.append(": ").append(redact(t.getMessage()));
        }
        StackTraceElement[] frames = t.getStackTrace();
        int n = Math.min(frames.length, 6);
        for (int i = 0; i < n; i++) {
            sb.append(" | at ").append(frames[i].getClassName())
                    .append('.').append(frames[i].getMethodName())
                    .append('(').append(frames[i].getFileName())
                    .append(':').append(frames[i].getLineNumber()).append(')');
        }
        if (t.getCause() != null && t.getCause() != t) {
            sb.append(" | caused by ").append(t.getCause().getClass().getName());
            if (t.getCause().getMessage() != null) {
                sb.append(": ").append(redact(t.getCause().getMessage()));
            }
        }
        return sb.toString();
    }

    /** Redacted tail of the main-process crash file, or "" when empty/absent. */
    public static String mainTail(Context context, int maxLines) {
        try {
            return tail(new File(context.getApplicationContext().getFilesDir(), MAIN_FILE_NAME), maxLines);
        } catch (Throwable t) {
            return "";
        }
    }

    /** Redacts common secret markers from a log/stack line. */
    public static String redact(String line) {
        if (line == null) return "";
        String lower = line.toLowerCase(Locale.ROOT);
        for (String key : new String[]{"password", "secret", "token", "private-key", "privatekey", "presharedkey", "psk"}) {
            int idx = lower.indexOf(key);
            if (idx >= 0) return line.substring(0, idx) + key + "=<redacted>";
        }
        return line;
    }

    public static synchronized void append(File f, String text) {
        if (f == null || text == null || text.isEmpty()) return;
        try {
            File parent = f.getParentFile();
            if (parent != null && !parent.exists()) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            if (f.exists() && f.length() > MAX_FILE_BYTES) {
                //noinspection ResultOfMethodCallIgnored
                f.delete();
            }
            try (FileOutputStream out = new FileOutputStream(f, true)) {
                out.write(text.getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
        } catch (Throwable ignored) {
        }
    }

    /** Removes any previous crash record (called at the start of each IKEv2 connect). */
    public static void clear(Context context) {
        try {
            File f = file(context);
            if (f.exists()) {
                //noinspection ResultOfMethodCallIgnored
                f.delete();
            }
        } catch (Throwable ignored) {
        }
    }

    /** Redacted tail (last maxLines lines) of ikev2_crash.txt, or "" when empty/absent. */
    public static String tail(Context context, int maxLines) {
        try {
            return tail(file(context), maxLines);
        } catch (Throwable t) {
            return "";
        }
    }

    public static String tail(File f, int maxLines) {
        if (f == null || !f.exists() || f.length() == 0) return "";
        try (RandomAccessFile raf = new RandomAccessFile(f, "r")) {
            long len = raf.length();
            int n = (int) Math.min(len, 6144);
            byte[] buf = new byte[n];
            raf.seek(len - n);
            raf.readFully(buf);
            String[] lines = new String(buf, StandardCharsets.UTF_8).split("\r?\n");
            int from = Math.max(0, lines.length - maxLines);
            StringBuilder sb = new StringBuilder();
            for (int i = from; i < lines.length; i++) {
                String l = redact(lines[i].trim());
                if (l.isEmpty()) continue;
                if (l.length() > 220) l = l.substring(0, 220) + "…";
                if (sb.length() > 0) sb.append(" | ");
                sb.append(l);
            }
            return sb.toString();
        } catch (Throwable t) {
            return "(could not read " + FILE_NAME + ": " + t.getClass().getSimpleName() + ")";
        }
    }

    /**
     * Formats Android's historical process exit reasons for this app's ":ikev2" process
     * (API 30+). Includes Java crashes (REASON_CRASH), native crashes (REASON_CRASH_NATIVE,
     * status = signal), ANRs, low memory kills, etc.
     *
     * @param sinceMs only include records at/after this timestamp (0 = any).
     */
    public static String exitReasons(Context context, long sinceMs) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return "(exit reasons need Android 11+)";
        }
        try {
            return exitReasonsApi30(context, sinceMs);
        } catch (Throwable t) {
            return "(could not query exit reasons: " + t.getClass().getSimpleName()
                    + (t.getMessage() != null ? ": " + t.getMessage() : "") + ")";
        }
    }

    private static String exitReasonsApi30(Context context, long sinceMs) {
        ActivityManager am = (ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE);
        if (am == null) return "(ActivityManager unavailable)";
        List<ApplicationExitInfo> list = am.getHistoricalProcessExitReasons(
                context.getPackageName(), 0, 20);
        if (list == null || list.isEmpty()) return "(no historical exit record yet)";
        StringBuilder sb = new StringBuilder();
        SimpleDateFormat fmt = new SimpleDateFormat("HH:mm:ss", Locale.US);
        for (ApplicationExitInfo info : list) {
            if (info == null) continue;
            String proc = info.getProcessName();
            if (proc != null && !proc.isEmpty() && !proc.endsWith(IKEV2_PROCESS_SUFFIX)) continue;
            long ts = info.getTimestamp();
            if (sinceMs > 0 && ts < sinceMs) continue;
            if (sb.length() > 0) sb.append(" | ");
            sb.append("[reason=").append(reasonName(info.getReason()))
                    .append(" status=").append(info.getStatus())
                    .append(" ts=").append(fmt.format(new Date(ts)))
                    .append(" importance=").append(info.getImportance());
            String desc = info.getDescription();
            if (desc != null && !desc.trim().isEmpty()) {
                String d = redact(desc.trim());
                if (d.length() > 160) d = d.substring(0, 160) + "…";
                sb.append(" desc=").append(d);
            }
            sb.append("]");
        }
        return sb.length() == 0 ? "(no :ikev2 exit record since connect)" : sb.toString();
    }

    /** Human-readable ApplicationExitInfo.REASON_* name (pure Java, unit-testable). */
    public static String reasonName(int reason) {
        switch (reason) {
            case ApplicationExitInfo.REASON_EXIT_SELF:
                return "REASON_EXIT_SELF";
            case ApplicationExitInfo.REASON_SIGNALED:
                return "REASON_SIGNALED";
            case ApplicationExitInfo.REASON_LOW_MEMORY:
                return "REASON_LOW_MEMORY";
            case ApplicationExitInfo.REASON_CRASH:
                return "REASON_CRASH";
            case ApplicationExitInfo.REASON_CRASH_NATIVE:
                return "REASON_CRASH_NATIVE";
            case ApplicationExitInfo.REASON_ANR:
                return "REASON_ANR";
            case ApplicationExitInfo.REASON_INITIALIZATION_FAILURE:
                return "REASON_INITIALIZATION_FAILURE";
            case ApplicationExitInfo.REASON_PERMISSION_CHANGE:
                return "REASON_PERMISSION_CHANGE";
            case ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE:
                return "REASON_EXCESSIVE_RESOURCE_USAGE";
            case ApplicationExitInfo.REASON_USER_REQUESTED:
                return "REASON_USER_REQUESTED";
            case ApplicationExitInfo.REASON_USER_STOPPED:
                return "REASON_USER_STOPPED";
            case ApplicationExitInfo.REASON_DEPENDENCY_DIED:
                return "REASON_DEPENDENCY_DIED";
            case ApplicationExitInfo.REASON_OTHER:
                return "REASON_OTHER";
            default:
                return "REASON_" + reason;
        }
    }
}
