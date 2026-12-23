package com.opentunnel.app.data;

import com.opentunnel.app.model.Profile;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Pure helpers for multi-select batch operations on profiles (unit-testable on the JVM).
 * ProfileStore persists the result atomically in a single write.
 */
public final class BatchOps {

    private BatchOps() {
    }

    private static Set<String> idSet(Collection<String> ids) {
        Set<String> out = new HashSet<>();
        if (ids != null) {
            for (String id : ids) {
                if (id != null && !id.isEmpty()) out.add(id);
            }
        }
        return out;
    }

    /** Sets the group on every profile whose id is selected. Returns how many changed. */
    public static int applyGroup(List<Profile> profiles, Collection<String> ids, String group) {
        Set<String> selected = idSet(ids);
        String g = group == null ? "" : group.trim();
        int changed = 0;
        for (Profile p : profiles) {
            if (p != null && selected.contains(p.id)) {
                p.group = g;
                changed++;
            }
        }
        return changed;
    }

    /** The selected profiles that are OpenVPN profiles (batch credential target set). */
    public static List<Profile> openVpnProfiles(List<Profile> profiles, Collection<String> ids) {
        Set<String> selected = idSet(ids);
        List<Profile> out = new ArrayList<>();
        for (Profile p : profiles) {
            if (p != null && selected.contains(p.id) && p.protocol == Profile.Protocol.OPENVPN) {
                out.add(p);
            }
        }
        return out;
    }

    /**
     * Saves username + password on every selected OpenVPN profile. Non-OpenVPN profiles in the
     * selection are left completely untouched. Returns how many profiles were updated.
     */
    public static int applyOpenVpnCredentials(List<Profile> profiles, Collection<String> ids,
                                              String username, String password) {
        List<Profile> targets = openVpnProfiles(profiles, ids);
        String u = username == null ? "" : username.trim();
        String pw = password == null ? "" : password;
        for (Profile p : targets) {
            p.username = u;
            p.password = pw;
        }
        return targets.size();
    }

    /** Removes every selected profile from the list in place. Returns how many were removed. */
    public static int removeSelected(List<Profile> profiles, Collection<String> ids) {
        Set<String> selected = idSet(ids);
        int before = profiles.size();
        for (int i = profiles.size() - 1; i >= 0; i--) {
            Profile p = profiles.get(i);
            if (p == null || selected.contains(p.id)) profiles.remove(i);
        }
        return before - profiles.size();
    }

    /**
     * Reorders {@code profiles} in place to follow {@code orderedIds}. Ids not present in the
     * list keep their existing relative order after the listed ones. Every profile gets its new
     * {@code orderIndex} (0-based). Returns true when the resulting id sequence differs from the
     * previous one.
     */
    public static boolean applyOrder(List<Profile> profiles, List<String> orderedIds) {
        if (profiles == null) return false;
        List<String> before = new ArrayList<>();
        for (Profile p : profiles) before.add(p == null ? null : p.id);

        java.util.Map<String, Profile> byId = new java.util.HashMap<>();
        for (Profile p : profiles) {
            if (p != null && p.id != null) byId.put(p.id, p);
        }
        List<Profile> out = new ArrayList<>();
        Set<String> used = new HashSet<>();
        if (orderedIds != null) {
            for (String id : orderedIds) {
                if (id == null || used.contains(id)) continue;
                Profile p = byId.get(id);
                if (p != null) {
                    out.add(p);
                    used.add(id);
                }
            }
        }
        for (Profile p : profiles) {
            if (p != null && !used.contains(p.id)) {
                out.add(p);
                used.add(p.id);
            }
        }
        profiles.clear();
        profiles.addAll(out);
        for (int i = 0; i < profiles.size(); i++) {
            if (profiles.get(i) != null) profiles.get(i).orderIndex = i;
        }
        List<String> after = new ArrayList<>();
        for (Profile p : profiles) after.add(p == null ? null : p.id);
        return !before.equals(after);
    }

    /** True when the active profile id is among the selected ids. */
    public static boolean selectionContainsId(Collection<String> ids, String activeId) {
        return activeId != null && ids != null && ids.contains(activeId);
    }
}
