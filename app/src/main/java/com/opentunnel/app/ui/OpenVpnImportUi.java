package com.opentunnel.app.ui;

import android.app.Activity;
import android.widget.EditText;
import android.widget.LinearLayout;

import androidx.appcompat.app.AlertDialog;

import com.opentunnel.app.R;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Shared group-picker dialog for zip OpenVPN imports (used by the profile list drawer and
 * the Add profile file picker).
 */
public final class OpenVpnImportUi {

    public interface GroupCallback {
        void onGroup(String group);
    }

    private OpenVpnImportUi() {
    }

    public static void showZipGroupPicker(final Activity activity, Set<String> existingGroups,
                                          final String zipName, int count, final GroupCallback cb) {
        final List<String> existing = new ArrayList<>();
        if (existingGroups != null) existing.addAll(existingGroups);
        String base = com.opentunnel.app.parsing.OpenVpnBulkImporter.defaultGroupName(zipName);
        if (base.isEmpty()) base = "OpenVPN";

        final List<String> labels = new ArrayList<>();
        labels.add("Create group \"" + base + "\" (recommended)");
        for (String g : existing) labels.add("Add to existing group \"" + g + "\"");
        labels.add("New group…");
        labels.add("No group");

        final String[] opts = labels.toArray(new String[0]);
        final String baseFinal = base;
        new AlertDialog.Builder(activity)
                .setTitle("Import from zip")
                .setMessage("Found " + count + " OpenVPN config" + (count == 1 ? "" : "s") + " in " + zipName + ".\nChoose a group:")
                .setSingleChoiceItems(opts, 0, (dialog, which) -> {
                    dialog.dismiss();
                    if (which == 0) {
                        cb.onGroup(baseFinal);
                    } else if (which >= 1 && which <= existing.size()) {
                        cb.onGroup(existing.get(which - 1));
                    } else if (which == existing.size() + 1) {
                        promptNewGroup(activity, cb);
                    } else {
                        cb.onGroup("");
                    }
                })
                .setNegativeButton("CANCEL", (d, w) -> cb.onGroup(null))
                .show();
    }

    private static void promptNewGroup(final Activity activity, final GroupCallback cb) {
        final EditText et = new EditText(activity);
        et.setBackgroundResource(R.drawable.edit_underline);
        et.setHint("Group name");
        et.setTextColor(com.opentunnel.app.util.ThemeManager.color(activity, R.color.text_primary));
        et.setHintTextColor(com.opentunnel.app.util.ThemeManager.color(activity, R.color.text_hint));
        et.setTextSize(13);
        int pad = (int) (20 * activity.getResources().getDisplayMetrics().density);
        LinearLayout box = new LinearLayout(activity);
        box.setPadding(pad, pad / 2, pad, 0);
        box.addView(et);
        new AlertDialog.Builder(activity)
                .setTitle("New group")
                .setView(box)
                .setNegativeButton("CANCEL", (d, w) -> cb.onGroup(null))
                .setPositiveButton("OK", (d, w) -> cb.onGroup(et.getText().toString().trim()))
                .show();
    }
}
