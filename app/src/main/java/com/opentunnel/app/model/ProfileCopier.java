package com.opentunnel.app.model;

/**
 * Pure-Java helper for "Copy VPN profile": clones a profile with a fresh id, a " (copy)" name,
 * zeroed usage counters, not favorited, and optionally a new group. Unit-testable on the JVM.
 */
public final class ProfileCopier {

    public static final String COPY_SUFFIX = " (copy)";

    private ProfileCopier() {
    }

    /** Name for the copy: "<display name> (copy)". */
    public static String copyName(String sourceDisplayName) {
        String base = sourceDisplayName == null ? "" : sourceDisplayName.trim();
        if (base.isEmpty()) base = "(unnamed)";
        return base + COPY_SUFFIX;
    }

    /**
     * Clones src with a new id, name "&lt;display name&gt; (copy)", favorite=false, usage reset and
     * protocol settings preserved. When group is non-empty the copy is placed in that group;
     * otherwise the source's group is kept.
     */
    public static Profile copy(Profile src, String group) {
        if (src == null) throw new IllegalArgumentException("Source profile is required");
        Profile copy = src.copyWithNewId();
        copy.name = copyName(src.displayName());
        copy.favorite = false;
        copy.usageRx = 0L;
        copy.usageTx = 0L;
        copy.usageMs = 0L;
        if (group != null && !group.trim().isEmpty()) copy.group = group.trim();
        return copy;
    }
}
