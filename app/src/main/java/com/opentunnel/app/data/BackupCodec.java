package com.opentunnel.app.data;

import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Full backup / restore codec: profiles (including credentials, certificates, groups, stars and
 * usage) plus all global settings in one JSON document.
 *
 * Backward compatible with legacy profile-only JSON exports:
 *   - {"format":"opentunnel-profiles","version":1,"profiles":[...]}
 *   - a plain JSON array of profiles
 *   - a single profile object
 *
 * Pure Java (org.json only) so merge/replace logic is unit-tested on the JVM.
 */
public final class BackupCodec {

    public static final String FORMAT_BACKUP = "opentunnel-backup";
    public static final String FORMAT_PROFILES = "opentunnel-profiles";
    public static final int VERSION = 2;

    private BackupCodec() {
    }

    /** Parsed backup document. */
    public static final class BackupData {
        public final List<Profile> profiles;
        public final GlobalSettings settings; // null when the document has no settings section
        public final boolean hasSettings;
        public final boolean legacy;
        public final String format;

        BackupData(List<Profile> profiles, GlobalSettings settings, boolean hasSettings,
                   boolean legacy, String format) {
            this.profiles = profiles;
            this.settings = settings;
            this.hasSettings = hasSettings;
            this.legacy = legacy;
            this.format = format;
        }
    }

    /** Result of a merge or replace restore. */
    public static final class RestoreResult {
        public final List<Profile> profiles;
        public final GlobalSettings settings; // settings to persist, or null to leave unchanged
        public final int added;
        public final int skipped;
        public final int replaced;

        RestoreResult(List<Profile> profiles, GlobalSettings settings, int added, int skipped, int replaced) {
            this.profiles = profiles;
            this.settings = settings;
            this.added = added;
            this.skipped = skipped;
            this.replaced = replaced;
        }
    }

    // ------------------------------------------------------------------
    // Export
    // ------------------------------------------------------------------

    public static String exportBackup(List<Profile> profiles, GlobalSettings settings, long exportedAtMs) {
        try {
            JSONObject root = new JSONObject();
            root.put("format", FORMAT_BACKUP);
            root.put("version", VERSION);
            root.put("exportedAt", exportedAtMs);
            root.put("settings", (settings == null ? new GlobalSettings() : settings).toJson());
            JSONArray arr = new JSONArray();
            if (profiles != null) {
                for (Profile p : profiles) arr.put(p.toJson());
            }
            root.put("profiles", arr);
            return root.toString(2);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /** Legacy profile-only export (kept for "Export Profiles JSON"). */
    public static String exportProfilesOnly(List<Profile> profiles) {
        try {
            JSONObject root = new JSONObject();
            root.put("format", FORMAT_PROFILES);
            root.put("version", 1);
            JSONArray arr = new JSONArray();
            if (profiles != null) {
                for (Profile p : profiles) arr.put(p.toJson());
            }
            root.put("profiles", arr);
            return root.toString(2);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    // ------------------------------------------------------------------
    // Parse
    // ------------------------------------------------------------------

    public static BackupData parse(String json) {
        if (json == null || json.trim().isEmpty()) {
            throw new IllegalArgumentException("Backup file is empty");
        }
        String t = json.trim();
        try {
            if (t.startsWith("[")) {
                JSONArray arr = new JSONArray(t);
                List<Profile> list = parseProfiles(arr);
                return new BackupData(list, null, false, true, "array");
            }
            JSONObject root = new JSONObject(t);
            String format = root.optString("format", "");
            JSONArray arr = root.optJSONArray("profiles");
            if (arr != null) {
                List<Profile> list = parseProfiles(arr);
                JSONObject settingsObj = root.optJSONObject("settings");
                boolean hasSettings = settingsObj != null;
                GlobalSettings settings = hasSettings ? GlobalSettings.fromJson(settingsObj) : null;
                boolean legacy = !hasSettings && !FORMAT_BACKUP.equalsIgnoreCase(format);
                return new BackupData(list, settings, hasSettings, legacy, format);
            }
            if (root.has("protocol") || root.has("xrayType") || root.has("privateKey")) {
                List<Profile> single = new ArrayList<>();
                single.add(Profile.fromJson(root));
                return new BackupData(single, null, false, true, FORMAT_PROFILES);
            }
            throw new IllegalArgumentException("No \"profiles\" array found in JSON");
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid backup JSON: " + e.getMessage());
        }
    }

    private static List<Profile> parseProfiles(JSONArray arr) {
        List<Profile> out = new ArrayList<>();
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o != null) out.add(Profile.fromJson(o));
        }
        return out;
    }

    // ------------------------------------------------------------------
    // Merge / Replace
    // ------------------------------------------------------------------

    /**
     * Merge: add incoming profiles whose id is not present yet, skip duplicates by id.
     * The settings section is applied when the document has one.
     */
    public static RestoreResult merge(List<Profile> existing, BackupData data) {
        List<Profile> out = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        if (existing != null) {
            for (Profile p : existing) {
                out.add(p);
                ids.add(p.id);
            }
        }
        int added = 0;
        int skipped = 0;
        for (Profile p : data.profiles) {
            if (p.id == null || p.id.isEmpty() || ids.contains(p.id)) {
                skipped++;
                continue;
            }
            out.add(p);
            ids.add(p.id);
            added++;
        }
        GlobalSettings settings = data.hasSettings ? data.settings : null;
        return new RestoreResult(out, settings, added, skipped, 0);
    }

    /**
     * Replace all: discard existing profiles and keep only the backup's profiles (deduplicated
     * by id, first occurrence wins). The settings section is applied when present.
     */
    public static RestoreResult replace(List<Profile> existing, BackupData data) {
        int oldCount = existing == null ? 0 : existing.size();
        List<Profile> out = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        int added = 0;
        int skipped = 0;
        for (Profile p : data.profiles) {
            if (p.id == null || p.id.isEmpty() || ids.contains(p.id)) {
                skipped++;
                continue;
            }
            out.add(p);
            ids.add(p.id);
            added++;
        }
        GlobalSettings settings = data.hasSettings ? data.settings : null;
        return new RestoreResult(out, settings, added, skipped, oldCount);
    }
}
