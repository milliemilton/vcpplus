package com.opentunnel.app.data;

import android.content.Context;

import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Local JSON persistence for profiles in app-private storage.
 * Writes are atomic: full content goes to a temp file which is fsynced and renamed over the target.
 */
public final class ProfileStore {

    private static final String FILE_NAME = "profiles.json";
    private static final int FORMAT_VERSION = 1;

    private static ProfileStore instance;

    private final Context appContext;
    private final File file;
    private final List<Profile> profiles = new ArrayList<>();

    private ProfileStore(Context context) {
        this.appContext = context.getApplicationContext();
        this.file = new File(appContext.getFilesDir(), FILE_NAME);
        load();
    }

    public static synchronized ProfileStore get(Context context) {
        if (instance == null) {
            instance = new ProfileStore(context);
        }
        return instance;
    }

    // ------------------------------------------------------------------
    // Load / persist
    // ------------------------------------------------------------------

    private synchronized void load() {
        profiles.clear();
        if (!file.exists()) return;
        try {
            String text = readFile(file);
            if (text.trim().isEmpty()) return;
            JSONObject root = new JSONObject(text);
            JSONArray arr = root.optJSONArray("profiles");
            if (arr == null) arr = new JSONArray(text); // tolerate plain array
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o != null) profiles.add(Profile.fromJson(o));
            }
        } catch (Exception e) {
            // Keep the corrupted file for recovery rather than silently losing data.
            File backup = new File(appContext.getFilesDir(), FILE_NAME + ".corrupt");
            //noinspection ResultOfMethodCallIgnored
            file.renameTo(backup);
        }
    }

    private void persistLocked() {
        try {
            JSONObject root = new JSONObject();
            root.put("format", "opentunnel-profiles");
            root.put("version", FORMAT_VERSION);
            JSONArray arr = new JSONArray();
            for (Profile p : profiles) arr.put(p.toJson());
            root.put("profiles", arr);
            writeAtomically(file, root.toString(2));
        } catch (Exception e) {
            throw new RuntimeException("Failed to save profiles", e);
        }
    }

    public static void writeAtomically(File target, String content) throws IOException {
        File dir = target.getParentFile();
        if (dir != null && !dir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
        }
        File tmp = new File(dir, target.getName() + ".tmp");
        byte[] data = content.getBytes(StandardCharsets.UTF_8);
        try (FileOutputStream fos = new FileOutputStream(tmp)) {
            fos.write(data);
            fos.flush();
            try {
                fos.getFD().sync();
            } catch (IOException ignored) {
            }
        }
        // renameTo replaces the target atomically on POSIX filesystems (same directory).
        if (!tmp.renameTo(target)) {
            try (FileOutputStream fos = new FileOutputStream(target)) {
                fos.write(data);
                fos.flush();
            }
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }
    }

    private static String readFile(File f) throws IOException {
        try (FileInputStream in = new FileInputStream(f)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
            return new String(bos.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    // ------------------------------------------------------------------
    // CRUD
    // ------------------------------------------------------------------

    public synchronized List<Profile> all() {
        return new ArrayList<>(profiles);
    }

    public synchronized Profile get(String id) {
        if (id == null) return null;
        for (Profile p : profiles) {
            if (id.equals(p.id)) return p;
        }
        return null;
    }

    public synchronized void save(Profile profile) {
        if (profile == null) return;
        if (profile.id == null || profile.id.isEmpty()) {
            profile.id = java.util.UUID.randomUUID().toString();
        }
        for (int i = 0; i < profiles.size(); i++) {
            if (profiles.get(i).id.equals(profile.id)) {
                profiles.set(i, profile);
                persistLocked();
                return;
            }
        }
        profile.orderIndex = profiles.size();
        profiles.add(profile);
        persistLocked();
    }

    /**
     * Persists a manual drag-to-reorder: the list order (and every profile's orderIndex) is
     * rewritten atomically in a single write. Unknown ids are ignored; profiles not mentioned
     * keep their relative order at the end. Returns true when the order changed.
     */
    public synchronized boolean reorder(java.util.List<String> orderedIds) {
        boolean changed = BatchOps.applyOrder(profiles, orderedIds);
        if (changed) persistLocked();
        return changed;
    }

    public synchronized boolean delete(String id) {
        for (int i = 0; i < profiles.size(); i++) {
            if (profiles.get(i).id.equals(id)) {
                profiles.remove(i);
                persistLocked();
                return true;
            }
        }
        return false;
    }

    public synchronized void addUsage(String id, long rx, long tx, long durationMs) {
        for (Profile p : profiles) {
            if (p.id.equals(id)) {
                p.usageRx += Math.max(0, rx);
                p.usageTx += Math.max(0, tx);
                p.usageMs += Math.max(0, durationMs);
                persistLocked();
                return;
            }
        }
    }

    public synchronized void resetUsage(String id) {
        for (Profile p : profiles) {
            if (p.id.equals(id)) {
                p.usageRx = 0;
                p.usageTx = 0;
                p.usageMs = 0;
                persistLocked();
                return;
            }
        }
    }

    public synchronized Set<String> groups() {
        Set<String> g = new LinkedHashSet<>();
        for (Profile p : profiles) {
            if (p.group != null && !p.group.trim().isEmpty()) g.add(p.group.trim());
        }
        return g;
    }

    // ------------------------------------------------------------------
    // Multi-select batch operations (persisted atomically in one write)
    // ------------------------------------------------------------------

    public synchronized int updateGroup(java.util.Collection<String> ids, String group) {
        int n = BatchOps.applyGroup(profiles, ids, group);
        if (n > 0) persistLocked();
        return n;
    }

    public synchronized int deleteAll(java.util.Collection<String> ids) {
        int n = BatchOps.removeSelected(profiles, ids);
        if (n > 0) persistLocked();
        return n;
    }

    public synchronized int setOpenVpnCredentials(java.util.Collection<String> ids, String username, String password) {
        int n = BatchOps.applyOpenVpnCredentials(profiles, ids, username, password);
        if (n > 0) persistLocked();
        return n;
    }

    // ------------------------------------------------------------------
    // Import / export
    // ------------------------------------------------------------------

    public synchronized String exportJson() {
        try {
            JSONObject root = new JSONObject();
            root.put("format", "opentunnel-profiles");
            root.put("version", FORMAT_VERSION);
            JSONArray arr = new JSONArray();
            for (Profile p : profiles) arr.put(p.toJson());
            root.put("profiles", arr);
            return root.toString(2);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * Imports profiles from an exported JSON document (object with "profiles", a plain array,
     * or a single profile object). Every imported profile gets a fresh id when its id already exists.
     * Returns the number of imported profiles.
     */
    /** Full backup JSON: every profile (credentials, certs, groups, stars, usage) + global settings. */
    public synchronized String exportBackupJson(GlobalSettings settings) {
        return BackupCodec.exportBackup(profiles, settings, System.currentTimeMillis());
    }

    /**
     * Restores profiles from a full backup (or legacy profile-only JSON).
     * replaceAll=false merges (adds new profiles, skips duplicates by id); replaceAll=true
     * discards current profiles first. The resulting list is persisted atomically in one write.
     * The returned RestoreResult.settings is non-null when the backup contained global settings.
     */
    public synchronized BackupCodec.RestoreResult restoreBackup(String json, boolean replaceAll) {
        BackupCodec.BackupData data = BackupCodec.parse(json);
        BackupCodec.RestoreResult result = replaceAll
                ? BackupCodec.replace(profiles, data)
                : BackupCodec.merge(profiles, data);
        boolean changed = replaceAll || result.added > 0;
        if (changed) {
            profiles.clear();
            for (Profile p : result.profiles) profiles.add(p);
            persistLocked();
        }
        return result;
    }

    public synchronized int importJson(String json) {
        if (json == null || json.trim().isEmpty()) return 0;
        try {
            List<Profile> incoming = new ArrayList<>();
            String t = json.trim();
            if (t.startsWith("[")) {
                JSONArray arr = new JSONArray(t);
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject o = arr.optJSONObject(i);
                    if (o != null) incoming.add(Profile.fromJson(o));
                }
            } else {
                JSONObject root = new JSONObject(t);
                JSONArray arr = root.optJSONArray("profiles");
                if (arr != null) {
                    for (int i = 0; i < arr.length(); i++) {
                        JSONObject o = arr.optJSONObject(i);
                        if (o != null) incoming.add(Profile.fromJson(o));
                    }
                } else if (root.has("protocol") || root.has("xrayType") || root.has("privateKey")) {
                    incoming.add(Profile.fromJson(root));
                } else {
                    throw new IllegalArgumentException("No \"profiles\" array found in JSON");
                }
            }
            int count = 0;
            for (Profile p : incoming) {
                if (get(p.id) != null) p.id = java.util.UUID.randomUUID().toString();
                profiles.add(p);
                count++;
            }
            if (count > 0) persistLocked();
            return count;
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid profiles JSON: " + e.getMessage());
        }
    }
}
