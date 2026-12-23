package com.opentunnel.app.ui;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.InputMethodManager;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.view.GravityCompat;
import androidx.drawerlayout.widget.DrawerLayout;
import androidx.recyclerview.widget.ItemTouchHelper;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.opentunnel.app.BuildConfig;
import com.opentunnel.app.R;
import com.opentunnel.app.data.BackupCodec;
import com.opentunnel.app.data.BatchOps;
import com.opentunnel.app.data.EncryptedBackupCrypto;
import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.engine.VpnManager;
import com.opentunnel.app.model.GlobalSettings;
import com.opentunnel.app.model.Profile;
import com.opentunnel.app.parsing.ClipboardImporter;
import com.opentunnel.app.parsing.OpenVpnBulkImporter;
import com.opentunnel.app.parsing.Parsers;
import com.opentunnel.app.util.AppIconCatalog;
import com.opentunnel.app.util.AppIconManager;
import com.opentunnel.app.util.EdgeToEdgeHelper;
import com.opentunnel.app.util.Prefs;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public class ProfileListActivity extends AppCompatActivity implements VpnManager.Listener, ProfileAdapter.Callback {

    private static final int REQ_ADD_PROFILE = 9101;
    private static final int REQ_EXPORT_JSON = 9102;
    private static final int REQ_BACKUP_EXPORT = 9103;
    private static final int REQ_RESTORE_OPEN = 9104;
    private static final int REQ_IMPORT_FILES = 9105;

    private static final String[] SORT_OPTIONS = {"Manual", "Name", "Protocol", "Group", "Favorite"};
    private static final String[] TYPE_OPTIONS = {"*all*", "Xray/V2Ray", "Shadowsocks", "AmneziaWG", "WireGuard", "OpenVPN", "OpenConnect", "IKEv2", "SSTP", "SSH"};

    private DrawerLayout drawer;
    private RecyclerView listView;
    private TextView emptyView;
    private TextView sortValue;
    private TextView typeValue;
    private TextView groupValue;
    private TextView drawerCount;
    private EditText searchInput;
    private TextView tvTitle;
    private View btnSearch;
    private View btnSearchClose;
    private boolean searchMode = false;
    private ProfileAdapter adapter;
    private ItemTouchHelper itemTouchHelper;

    // Encrypted backup / restore state
    private char[] pendingBackupPassphrase;
    private boolean pendingRestoreLegacy = false;

    // Multi-select
    private View selectionBar;
    private View filterHeader;
    private TextView tvSelCount;
    private boolean selectionMode = false;
    private final LinkedHashSet<String> selectedIds = new LinkedHashSet<>();
    private List<Profile> visibleProfiles = new ArrayList<>();

    private ProfileStore store;
    private VpnManager vm;

    private String sortMode = "Name";
    private String typeFilter = "*all*";
    private String groupFilter = "*all*";
    private String query = "";

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        com.opentunnel.app.util.ThemeManager.applyTheme(this);
        super.onCreate(savedInstanceState);
        EdgeToEdgeHelper.enable(this);
        setContentView(R.layout.activity_profile_list);
        store = ProfileStore.get(this);
        vm = VpnManager.get(this);

        drawer = findViewById(R.id.drawer_root);
        listView = findViewById(R.id.profile_list);
        emptyView = findViewById(R.id.empty_view);
        sortValue = findViewById(R.id.filter_sort_value);
        typeValue = findViewById(R.id.filter_type_value);
        groupValue = findViewById(R.id.filter_group_value);
        drawerCount = findViewById(R.id.drawer_count);
        searchInput = findViewById(R.id.search_input);
        tvTitle = findViewById(R.id.tv_title);
        btnSearch = findViewById(R.id.btn_search);
        btnSearchClose = findViewById(R.id.btn_search_close);

        selectionBar = findViewById(R.id.selection_bar);
        filterHeader = findViewById(R.id.filter_header);
        tvSelCount = findViewById(R.id.tv_sel_count);

        // Android 15 edge-to-edge: explicit insets on toolbar, chips, list, FAB and drawer.
        View root = findViewById(R.id.drawer_root);
        EdgeToEdgeHelper.Toolbar toolbar = new EdgeToEdgeHelper.Toolbar(findViewById(R.id.list_toolbar), true);
        EdgeToEdgeHelper.Padding filterRow = new EdgeToEdgeHelper.Padding(findViewById(R.id.filter_header),
                EdgeToEdgeHelper.EDGE_LEFT | EdgeToEdgeHelper.EDGE_RIGHT, false);
        EdgeToEdgeHelper.Padding selectionRow = new EdgeToEdgeHelper.Padding(findViewById(R.id.selection_bar),
                EdgeToEdgeHelper.EDGE_LEFT | EdgeToEdgeHelper.EDGE_RIGHT, false);
        EdgeToEdgeHelper.Padding listPadding = new EdgeToEdgeHelper.Padding(listView,
                EdgeToEdgeHelper.EDGE_LEFT | EdgeToEdgeHelper.EDGE_RIGHT | EdgeToEdgeHelper.EDGE_BOTTOM, false);
        EdgeToEdgeHelper.Padding contentKeyboardPadding = new EdgeToEdgeHelper.Padding(findViewById(R.id.list_content),
                0, true); // IME only
        EdgeToEdgeHelper.Margins fabMargins = new EdgeToEdgeHelper.Margins(findViewById(R.id.fab_add),
                EdgeToEdgeHelper.EDGE_LEFT | EdgeToEdgeHelper.EDGE_RIGHT | EdgeToEdgeHelper.EDGE_BOTTOM);
        EdgeToEdgeHelper.Padding drawerPadding = new EdgeToEdgeHelper.Padding(findViewById(R.id.drawer_panel),
                EdgeToEdgeHelper.EDGE_TOP | EdgeToEdgeHelper.EDGE_BOTTOM | EdgeToEdgeHelper.EDGE_LEFT | EdgeToEdgeHelper.EDGE_RIGHT, false);
        EdgeToEdgeHelper.listen(root, (top, bottom, left, right, imeBottom) -> {
            toolbar.apply(top, left, right);
            filterRow.apply(top, bottom, left, right, imeBottom);
            selectionRow.apply(top, bottom, left, right, imeBottom);
            listPadding.apply(top, bottom, left, right, imeBottom);
            contentKeyboardPadding.apply(top, bottom, left, right, imeBottom);
            fabMargins.apply(top, bottom, left, right);
            drawerPadding.apply(top, bottom, left, right, imeBottom);
        });

        adapter = new ProfileAdapter(this);
        listView.setLayoutManager(new LinearLayoutManager(this));
        listView.setAdapter(adapter);

        // Drag-to-reorder (Manual sort only): started from the row's drag handle on ACTION_DOWN,
        // so it never conflicts with long-press multi-select.
        ItemTouchHelper.SimpleCallback dragCallback = new ItemTouchHelper.SimpleCallback(
                ItemTouchHelper.UP | ItemTouchHelper.DOWN, 0) {
            @Override
            public boolean isLongPressDragEnabled() {
                return false;
            }

            @Override
            public boolean onMove(RecyclerView recyclerView, RecyclerView.ViewHolder viewHolder,
                                  RecyclerView.ViewHolder target) {
                int from = viewHolder.getAdapterPosition();
                int to = target.getAdapterPosition();
                if (from == RecyclerView.NO_POSITION || to == RecyclerView.NO_POSITION) return false;
                adapter.moveItem(from, to);
                return true;
            }

            @Override
            public void onSwiped(RecyclerView.ViewHolder viewHolder, int direction) {
            }

            @Override
            public void clearView(RecyclerView recyclerView, RecyclerView.ViewHolder viewHolder) {
                super.clearView(recyclerView, viewHolder);
                persistManualOrder();
            }
        };
        itemTouchHelper = new ItemTouchHelper(dragCallback);
        itemTouchHelper.attachToRecyclerView(listView);

        findViewById(R.id.btn_menu).setOnClickListener(v -> drawer.openDrawer(GravityCompat.START));
        btnSearch.setOnClickListener(v -> enterSearchMode());
        btnSearchClose.setOnClickListener(v -> exitSearchMode());
        findViewById(R.id.fab_add).setOnClickListener(v -> {
            if (selectionMode) {
                exitSelectionMode();
                return;
            }
            Intent i = new Intent(this, AddProfileActivity.class);
            startActivityForResult(i, REQ_ADD_PROFILE);
        });

        findViewById(R.id.filter_sort).setOnClickListener(v -> {
            if (selectionMode) return;
            String[] labels = new String[SORT_OPTIONS.length];
            for (int i = 0; i < SORT_OPTIONS.length; i++) labels[i] = sortLabel(SORT_OPTIONS[i]);
            chooseOption("Sort by", labels, sortLabel(sortMode), value -> {
                sortMode = "Type".equals(value) ? "Protocol" : value;
                sortValue.setText(value);
                refresh();
            });
        });

        findViewById(R.id.filter_type).setOnClickListener(v -> {
            if (selectionMode) return;
            chooseOption("Show type", TYPE_OPTIONS, typeFilter, value -> {
                typeFilter = value;
                typeValue.setText("Type: " + value);
                refresh();
            });
        });

        findViewById(R.id.filter_group).setOnClickListener(v -> {
            if (selectionMode) return;
            List<String> opts = new ArrayList<>();
            opts.add("*all*");
            opts.addAll(store.groups());
            chooseOption("Show group", opts.toArray(new String[0]), groupFilter, value -> {
                groupFilter = value;
                groupValue.setText("Group: " + value);
                refresh();
            });
        });

        searchInput.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
                query = s == null ? "" : s.toString().trim().toLowerCase();
                refresh();
            }

            @Override
            public void afterTextChanged(Editable s) {
            }
        });

        // Multi-select bar actions
        findViewById(R.id.btn_sel_exit).setOnClickListener(v -> exitSelectionMode());
        findViewById(R.id.btn_sel_all).setOnClickListener(v -> selectAllVisible());
        findViewById(R.id.btn_sel_clear).setOnClickListener(v -> {
            selectedIds.clear();
            updateSelectionUi();
        });
        findViewById(R.id.btn_sel_group).setOnClickListener(v -> showBatchGroupDialog());
        findViewById(R.id.btn_sel_creds).setOnClickListener(v -> showBatchCredentialsDialog());
        findViewById(R.id.btn_sel_delete).setOnClickListener(v -> confirmBatchDelete());

        // Drawer items
        findViewById(R.id.drawer_clipboard).setOnClickListener(v -> {
            closeDrawer();
            importFromClipboard();
        });
        findViewById(R.id.drawer_import).setOnClickListener(v -> {
            closeDrawer();
            showImportOptionsDialog();
        });
        findViewById(R.id.drawer_export).setOnClickListener(v -> {
            closeDrawer();
            startExportJson();
        });
        findViewById(R.id.drawer_backup).setOnClickListener(v -> {
            closeDrawer();
            startBackupExport();
        });
        findViewById(R.id.drawer_restore).setOnClickListener(v -> {
            closeDrawer();
            startRestorePicker();
        });
        findViewById(R.id.drawer_settings).setOnClickListener(v -> {
            closeDrawer();
            showGlobalSettings();
        });
        findViewById(R.id.drawer_icon).setOnClickListener(v -> {
            closeDrawer();
            showAppIconDialog();
        });
        findViewById(R.id.drawer_theme).setOnClickListener(v -> {
            closeDrawer();
            showThemeDialog();
        });
        findViewById(R.id.drawer_about).setOnClickListener(v -> {
            closeDrawer();
            showAbout();
        });
    }

    private void closeDrawer() {
        if (drawer.isDrawerOpen(GravityCompat.START)) drawer.closeDrawer(GravityCompat.START);
    }

    private static String sortLabel(String key) {
        return "Protocol".equals(key) ? "Type" : key;
    }

    private void enterSearchMode() {
        if (searchMode) return;
        searchMode = true;
        tvTitle.setVisibility(View.GONE);
        btnSearch.setVisibility(View.GONE);
        searchInput.setVisibility(View.VISIBLE);
        btnSearchClose.setVisibility(View.VISIBLE);
        searchInput.requestFocus();
        InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) imm.showSoftInput(searchInput, InputMethodManager.SHOW_IMPLICIT);
    }

    private void exitSearchMode() {
        if (!searchMode) return;
        searchMode = false;
        searchInput.setText("");
        InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) imm.hideSoftInputFromWindow(searchInput.getWindowToken(), 0);
        searchInput.clearFocus();
        searchInput.setVisibility(View.GONE);
        btnSearchClose.setVisibility(View.GONE);
        btnSearch.setVisibility(View.VISIBLE);
        tvTitle.setVisibility(View.VISIBLE);
    }

    private void importFromClipboard() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        CharSequence clip = null;
        if (cm != null && cm.getPrimaryClip() != null && cm.getPrimaryClip().getItemCount() > 0) {
            clip = cm.getPrimaryClip().getItemAt(0).coerceToText(this);
        }
        ClipboardImporter.Result res = ClipboardImporter.importText(clip == null ? null : clip.toString());
        if (res.profiles.isEmpty()) {
            Toast.makeText(this, "No supported VPN config found in clipboard.", Toast.LENGTH_LONG).show();
            return;
        }
        int saved = 0;
        int failed = res.skipped;
        Profile last = null;
        for (Profile p : res.profiles) {
            try {
                if (p.name == null || p.name.trim().isEmpty()) {
                    p.name = p.host().isEmpty() ? p.protocol.title : p.host();
                }
                store.save(p);
                saved++;
                last = p;
            } catch (Exception e) {
                failed++;
            }
        }
        refresh();
        if (saved == 1 && last != null) {
            Toast.makeText(this, "Imported " + last.protocol.title + ": " + last.displayName(), Toast.LENGTH_LONG).show();
        } else {
            Toast.makeText(this, "Imported " + saved + " profile(s) from clipboard (skipped " + failed + ")", Toast.LENGTH_LONG).show();
        }
    }

    @Override
    public void onBackPressed() {
        if (searchMode) {
            exitSearchMode();
            return;
        }
        if (selectionMode) {
            exitSelectionMode();
            return;
        }
        if (drawer.isDrawerOpen(GravityCompat.START)) {
            drawer.closeDrawer(GravityCompat.START);
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onResume() {
        super.onResume();
        vm.addListener(this);
        refresh();
        com.opentunnel.app.engine.VpnStateNotifier.notifyChanged(this);
    }

    @Override
    protected void onPause() {
        super.onPause();
        vm.removeListener(this);
    }

    // ------------------------------------------------------------------
    // Adapter callbacks
    // ------------------------------------------------------------------

    @Override
    public void onOpen(Profile p) {
        if (selectionMode) {
            toggleSelection(p);
            return;
        }
        Intent i = new Intent(this, ProfileDetailActivity.class);
        i.putExtra(ProfileDetailActivity.EXTRA_PROFILE_ID, p.id);
        startActivity(i);
    }

    @Override
    public void onToggleFavorite(Profile p) {
        if (selectionMode) return;
        p.favorite = !p.favorite;
        store.save(p);
        refresh();
    }

    @Override
    public void onToggleConnect(Profile p, boolean wantConnect) {
        if (selectionMode) {
            refresh();
            return;
        }
        if (wantConnect) {
            vm.connect(this, p.id);
        } else {
            vm.disconnect();
        }
        // Snap the switch back to the real state; the listener will refresh again on state change.
        listView.postDelayed(this::refresh, 60);
    }

    @Override
    public void onLongPress(Profile p) {
        if (!selectionMode) {
            selectionMode = true;
            selectedIds.clear();
            selectedIds.add(p.id);
            updateSelectionUi();
            refresh();
        } else {
            toggleSelection(p);
        }
    }

    @Override
    public void onToggleSelect(Profile p) {
        if (selectionMode) toggleSelection(p);
    }

    @Override
    public void onStartDrag(RecyclerView.ViewHolder holder) {
        if (selectionMode || itemTouchHelper == null) return;
        // Dragging while sorted by Name/Protocol/Group/Favorite: automatically switch to
        // Manual, seeded with the current visible order, so the drag actually persists.
        if (!"Manual".equals(sortMode)) {
            List<String> ids = new ArrayList<>();
            for (Profile p : adapter.getItems()) ids.add(p.id);
            store.reorder(ids);
            sortMode = "Manual";
            if (sortValue != null) sortValue.setText(sortLabel("Manual"));
            refresh();
        }
        adapter.setDragEnabled(!selectionMode);
        itemTouchHelper.startDrag(holder);
    }

    /** Persists the adapter's current order (drag drop) atomically in ProfileStore. */
    private void persistManualOrder() {
        List<Profile> ordered = adapter.getItems();
        List<String> ids = new ArrayList<>();
        for (Profile p : ordered) ids.add(p.id);
        boolean changed = store.reorder(ids);
        if (changed) {
            Toast.makeText(this, "Custom order saved", Toast.LENGTH_SHORT).show();
        }
        refresh();
    }

    // ------------------------------------------------------------------
    // Multi-select mode
    // ------------------------------------------------------------------

    private void toggleSelection(Profile p) {
        if (p == null) return;
        if (selectedIds.contains(p.id)) selectedIds.remove(p.id);
        else selectedIds.add(p.id);
        if (selectedIds.isEmpty()) {
            exitSelectionMode();
            return;
        }
        updateSelectionUi();
        refresh();
    }

    private void selectAllVisible() {
        for (Profile p : visibleProfiles) selectedIds.add(p.id);
        updateSelectionUi();
        refresh();
    }

    private void exitSelectionMode() {
        selectionMode = false;
        selectedIds.clear();
        updateSelectionUi();
        refresh();
    }

    private void updateSelectionUi() {
        if (selectionBar != null) selectionBar.setVisibility(selectionMode ? View.VISIBLE : View.GONE);
        if (filterHeader != null) filterHeader.setVisibility(selectionMode ? View.GONE : View.VISIBLE);
        if (tvSelCount != null) {
            tvSelCount.setText(selectedIds.size() + " selected");
        }
        if (adapter != null) adapter.setSelection(selectionMode, selectedIds);
    }

    private void showBatchGroupDialog() {
        if (selectedIds.isEmpty()) return;
        float d = getResources().getDisplayMetrics().density;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding((int) (20 * d), (int) (8 * d), (int) (20 * d), 0);

        final EditText et = new EditText(this);
        et.setBackgroundResource(R.drawable.edit_underline);
        et.setHint("Group name (leave empty to clear)");
        et.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        et.setHintTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        et.setTextSize(13);
        box.addView(et);

        Set<String> groups = store.groups();
        if (!groups.isEmpty()) {
            TextView label = new TextView(this);
            label.setText("Existing groups (tap to use)");
            label.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
            label.setTextSize(10);
            label.setPadding(0, (int) (12 * d), 0, (int) (2 * d));
            box.addView(label);
            for (final String g : groups) {
                TextView tv = new TextView(this);
                tv.setText(g);
                tv.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.accent));
                tv.setTextSize(13);
                tv.setPadding(0, (int) (7 * d), 0, (int) (7 * d));
                tv.setOnClickListener(v -> et.setText(g));
                box.addView(tv);
            }
        }

        new AlertDialog.Builder(this)
                .setTitle("Set group — " + selectedIds.size() + " selected")
                .setView(box)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("APPLY", (dialog, which) -> {
                    String group = et.getText().toString().trim();
                    int n = store.updateGroup(new ArrayList<>(selectedIds), group);
                    Toast.makeText(this, "Group updated for " + n + (n == 1 ? " profile" : " profiles"), Toast.LENGTH_SHORT).show();
                    exitSelectionMode();
                })
                .show();
    }

    private void showBatchCredentialsDialog() {
        if (selectedIds.isEmpty()) return;
        final List<Profile> openVpn = BatchOps.openVpnProfiles(store.all(), selectedIds);
        int total = selectedIds.size();
        if (openVpn.isEmpty()) {
            new AlertDialog.Builder(this)
                    .setTitle("Set OpenVPN credentials")
                    .setMessage("None of the " + total + " selected profile(s) is OpenVPN. Credentials can only be saved to OpenVPN profiles.")
                    .setPositiveButton("OK", null)
                    .show();
            return;
        }
        float d = getResources().getDisplayMetrics().density;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding((int) (20 * d), (int) (8 * d), (int) (20 * d), 0);

        String note;
        if (openVpn.size() == total) {
            note = "Applies to " + openVpn.size() + " OpenVPN profile(s).";
        } else {
            note = openVpn.size() + " of the " + total + " selected profiles are OpenVPN. Only these "
                    + openVpn.size() + " will be updated; the other " + (total - openVpn.size())
                    + " profile(s) stay untouched.";
        }
        TextView tvNote = new TextView(this);
        tvNote.setText(note);
        tvNote.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_secondary));
        tvNote.setTextSize(11);
        tvNote.setPadding(0, 0, 0, (int) (8 * d));
        box.addView(tvNote);

        TextView l1 = new TextView(this);
        l1.setText("Username");
        l1.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        l1.setTextSize(10);
        box.addView(l1);
        final EditText etUser = new EditText(this);
        etUser.setBackgroundResource(R.drawable.edit_underline);
        etUser.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        etUser.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        etUser.setTextSize(13);
        box.addView(etUser);

        TextView l2 = new TextView(this);
        l2.setText("Password");
        l2.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        l2.setTextSize(10);
        l2.setPadding(0, (int) (10 * d), 0, 0);
        box.addView(l2);
        final EditText etPass = new EditText(this);
        etPass.setBackgroundResource(R.drawable.edit_underline);
        etPass.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        etPass.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        etPass.setTextSize(13);
        box.addView(etPass);

        new AlertDialog.Builder(this)
                .setTitle("Set OpenVPN credentials")
                .setView(box)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("SAVE", (dialog, which) -> {
                    String u = etUser.getText().toString().trim();
                    String pw = etPass.getText().toString();
                    if (u.isEmpty()) {
                        Toast.makeText(this, "Username is required", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    int n = store.setOpenVpnCredentials(new ArrayList<>(selectedIds), u, pw);
                    Toast.makeText(this, "Credentials saved to " + n + " OpenVPN " + (n == 1 ? "profile" : "profiles"), Toast.LENGTH_SHORT).show();
                    exitSelectionMode();
                })
                .show();
    }

    private void confirmBatchDelete() {
        if (selectedIds.isEmpty()) return;
        final List<String> ids = new ArrayList<>(selectedIds);
        int n = ids.size();
        boolean activeSelected = vm.getActiveProfileId() != null && ids.contains(vm.getActiveProfileId())
                && vm.getStatus() != VpnManager.Status.DISCONNECTED;
        String msg = "Delete " + n + " selected " + (n == 1 ? "profile" : "profiles") + "? This cannot be undone."
                + (activeSelected ? "\n\nThe active tunnel will be disconnected." : "");
        new AlertDialog.Builder(this)
                .setTitle("Delete profiles")
                .setMessage(msg)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("DELETE", (d, w) -> {
                    if (activeSelected) vm.disconnect();
                    int deleted = store.deleteAll(ids);
                    Toast.makeText(this, "Deleted " + deleted + (deleted == 1 ? " profile" : " profiles"), Toast.LENGTH_SHORT).show();
                    exitSelectionMode();
                })
                .show();
    }

    // ------------------------------------------------------------------
    // VpnManager.Listener
    // ------------------------------------------------------------------

    @Override
    public void onVpnState(VpnManager.Status status, String profileId, String profileName, String message) {
        runOnUiThread(() -> {
            refresh();
            if (status == VpnManager.Status.ERROR && message != null && !message.isEmpty()) {
                Toast.makeText(this, message, Toast.LENGTH_LONG).show();
            } else if (status == VpnManager.Status.DISCONNECTED && message != null
                    && (message.contains("Phase 2") || message.contains("not bundled") || message.contains("Proxy mode"))) {
                Toast.makeText(this, message, Toast.LENGTH_LONG).show();
            }
        });
    }

    @Override
    public void onVpnLog(String profileId, String line) {
    }

    @Override
    public void onVpnTraffic(String profileId) {
    }

    // ------------------------------------------------------------------
    // Filtering / sorting
    // ------------------------------------------------------------------

    private interface ValueCallback {
        void onValue(String value);
    }

    private void chooseOption(String title, String[] options, String current, ValueCallback cb) {
        int checked = 0;
        for (int i = 0; i < options.length; i++) {
            if (options[i].equals(current)) checked = i;
        }
        new AlertDialog.Builder(this)
                .setTitle(title)
                .setSingleChoiceItems(options, checked, (dialog, which) -> {
                    dialog.dismiss();
                    cb.onValue(options[which]);
                })
                .show();
    }

    private void refresh() {
        List<Profile> all = store.all();
        // Drop any selection ids whose profile no longer exists.
        if (!selectedIds.isEmpty()) {
            Set<String> existing = new LinkedHashSet<>();
            for (Profile p : all) existing.add(p.id);
            selectedIds.retainAll(existing);
            if (selectionMode && selectedIds.isEmpty()) selectionMode = false;
        }
        List<Profile> filtered = new ArrayList<>();
        for (Profile p : all) {
            if (!matchesType(p)) continue;
            if (!matchesGroup(p)) continue;
            if (!matchesQuery(p)) continue;
            filtered.add(p);
        }
        final String sort = sortMode;
        if (!"Manual".equals(sort)) {
            Collections.sort(filtered, new Comparator<Profile>() {
            @Override
            public int compare(Profile a, Profile b) {
                switch (sort) {
                    case "Protocol": {
                        int c = a.protocol.title.compareToIgnoreCase(b.protocol.title);
                        return c != 0 ? c : a.displayName().compareToIgnoreCase(b.displayName());
                    }
                    case "Group": {
                        String ga = a.group == null ? "" : a.group;
                        String gb = b.group == null ? "" : b.group;
                        int c = ga.compareToIgnoreCase(gb);
                        return c != 0 ? c : a.displayName().compareToIgnoreCase(b.displayName());
                    }
                    case "Favorite": {
                        int c = Boolean.compare(b.favorite, a.favorite);
                        return c != 0 ? c : a.displayName().compareToIgnoreCase(b.displayName());
                    }
                    case "Name":
                    default:
                        return a.displayName().compareToIgnoreCase(b.displayName());
                }
            }
            });
        }
        visibleProfiles = filtered;
        adapter.setData(filtered, vm.getActiveProfileId(), vm.getStatus());
        boolean dragAllowed = !selectionMode;
        adapter.setDragEnabled(dragAllowed);
        adapter.setSelection(selectionMode, selectedIds);
        emptyView.setVisibility(filtered.isEmpty() ? View.VISIBLE : View.GONE);
        drawerCount.setText(all.size() + (all.size() == 1 ? " profile" : " profiles"));

        Set<String> groups = store.groups();
        if (!"*all*".equals(groupFilter) && !groups.contains(groupFilter)) {
            groupFilter = "*all*";
            groupValue.setText("Group: *all*");
        }
        updateSelectionUi();
    }

    private boolean matchesType(Profile p) {
        if ("*all*".equals(typeFilter)) return true;
        switch (typeFilter) {
            case "Xray/V2Ray":
                return p.protocol == Profile.Protocol.XRAY;
            case "Shadowsocks":
                return p.protocol == Profile.Protocol.SHADOWSOCKS;
            case "AmneziaWG":
                return p.protocol == Profile.Protocol.AMNEZIAWG;
            case "WireGuard":
                return p.protocol == Profile.Protocol.WIREGUARD;
            case "OpenVPN":
                return p.protocol == Profile.Protocol.OPENVPN;
            case "OpenConnect":
                return p.protocol == Profile.Protocol.OPENCONNECT;
            case "IKEv2":
                return p.protocol == Profile.Protocol.IKEV2;
            case "SSTP":
                return p.protocol == Profile.Protocol.SSTP;
            case "SSH":
                return p.protocol == Profile.Protocol.SSH;
            default:
                return true;
        }
    }

    private boolean matchesGroup(Profile p) {
        if ("*all*".equals(groupFilter)) return true;
        return p.group != null && p.group.trim().equals(groupFilter);
    }

    private boolean matchesQuery(Profile p) {
        if (query.isEmpty()) return true;
        String hay = (p.displayName() + " " + p.subtitle() + " " + (p.group == null ? "" : p.group) + " " + p.server).toLowerCase();
        return hay.contains(query);
    }

    // ------------------------------------------------------------------
    // Drawer actions
    // ------------------------------------------------------------------

    private void showImportOptionsDialog() {
        String[] options = {
                "Pick file(s) — .ovpn, .conf, .zip",
                "Paste URI or config text"
        };
        new AlertDialog.Builder(this)
                .setTitle("Import")
                .setItems(options, (dialog, which) -> {
                    if (which == 0) pickImportFiles();
                    else showImportDialog();
                })
                .show();
    }

    private void pickImportFiles() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        i.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{
                "application/zip", "application/x-zip-compressed", "application/octet-stream",
                "text/plain", "application/x-openvpn-profile", "*/*"
        });
        try {
            startActivityForResult(i, REQ_IMPORT_FILES);
        } catch (Exception e) {
            Toast.makeText(this, "No file picker available", Toast.LENGTH_SHORT).show();
        }
    }

    private List<OpenVpnBulkImporter.InputFile> readSelectedFiles(Intent data) throws Exception {
        List<Uri> uris = new ArrayList<>();
        ClipData clip = data.getClipData();
        if (clip != null && clip.getItemCount() > 0) {
            for (int i = 0; i < clip.getItemCount(); i++) {
                Uri u = clip.getItemAt(i).getUri();
                if (u != null) uris.add(u);
            }
        } else if (data.getData() != null) {
            uris.add(data.getData());
        }
        List<OpenVpnBulkImporter.InputFile> out = new ArrayList<>();
        for (Uri u : uris) {
            String name = displayNameForUri(u);
            byte[] bytes;
            try (InputStream in = getContentResolver().openInputStream(u)) {
                if (in == null) throw new java.io.IOException("Cannot open " + name);
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[16384];
                int n;
                int total = 0;
                while ((n = in.read(buf)) > 0) {
                    bos.write(buf, 0, n);
                    total += n;
                    if (total > OpenVpnBulkImporter.MAX_TOTAL_BYTES) {
                        throw new java.io.IOException("File too large (>16 MB): " + name);
                    }
                }
                bytes = bos.toByteArray();
            }
            out.add(new OpenVpnBulkImporter.InputFile(name, bytes));
        }
        return out;
    }

    private String displayNameForUri(Uri uri) {
        try (android.database.Cursor c = getContentResolver().query(uri,
                new String[]{android.provider.OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                String n = c.getString(0);
                if (n != null && !n.isEmpty()) return n;
            }
        } catch (Exception ignored) {
        }
        String last = uri.getLastPathSegment();
        return last == null ? "file" : last;
    }

    private void handleBulkImport(List<OpenVpnBulkImporter.InputFile> files) {
        if (files == null || files.isEmpty()) {
            Toast.makeText(this, "No files selected", Toast.LENGTH_SHORT).show();
            return;
        }
        List<OpenVpnBulkImporter.InputFile> plain = new ArrayList<>();
        List<OpenVpnBulkImporter.InputFile> zips = new ArrayList<>();
        for (OpenVpnBulkImporter.InputFile f : files) {
            if (OpenVpnBulkImporter.isZipName(f.name) || OpenVpnBulkImporter.isZipBytes(f.data)) zips.add(f);
            else plain.add(f);
        }
        int imported = 0;
        int skipped = 0;
        StringBuilder errors = new StringBuilder();
        if (!plain.isEmpty()) {
            OpenVpnBulkImporter.ImportResult res = OpenVpnBulkImporter.importPlainFiles(plain);
            for (Profile p : res.profiles) {
                if (p.name == null || p.name.trim().isEmpty()) p.name = p.host().isEmpty() ? "OpenVPN" : p.host();
                store.save(p);
                imported++;
            }
            skipped += res.skipped;
            for (String e : res.errors) errors.append(e).append("\n");
        }
        final int importedBase = imported;
        final int skippedBase = skipped;
        processZipQueue(zips, 0, importedBase, skippedBase, errors);
    }

    private void processZipQueue(final List<OpenVpnBulkImporter.InputFile> zips, final int index,
                                 final int importedSoFar, final int skippedSoFar, final StringBuilder errors) {
        if (index >= zips.size()) {
            refresh();
            String msg = "Imported " + importedSoFar + " profile(s), skipped " + skippedSoFar;
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            if (importedSoFar > 0 && skippedSoFar > 0 && errors.length() > 0) {
                new AlertDialog.Builder(this)
                        .setTitle("Import finished with warnings")
                        .setMessage(msg + "\n\n" + errors.toString().trim())
                        .setPositiveButton("OK", null)
                        .show();
            }
            return;
        }
        final OpenVpnBulkImporter.InputFile zf = zips.get(index);
        final OpenVpnBulkImporter.ZipImport zi;
        try {
            zi = OpenVpnBulkImporter.readZip(zf.name, zf.data);
        } catch (Exception e) {
            Toast.makeText(this, OpenVpnBulkImporter.baseName(zf.name) + ": " + e.getMessage(), Toast.LENGTH_LONG).show();
            processZipQueue(zips, index + 1, importedSoFar, skippedSoFar + 1, errors);
            return;
        }
        if (zi.configs.isEmpty()) {
            processZipQueue(zips, index + 1, importedSoFar, skippedSoFar + Math.max(1, zi.skipped), errors);
            return;
        }
        for (String w : zi.warnings) errors.append("zip: ").append(w).append("\n");
        OpenVpnImportUi.showZipGroupPicker(this, store.groups(), OpenVpnBulkImporter.baseName(zf.name),
                zi.configs.size(), group -> {
                    if (group == null) {
                        processZipQueue(zips, index + 1, importedSoFar, skippedSoFar, errors);
                        return;
                    }
                    int added = 0;
                    for (Profile p : OpenVpnBulkImporter.profilesFromZip(zi, group)) {
                        store.save(p);
                        added++;
                    }
                    processZipQueue(zips, index + 1, importedSoFar + added,
                            skippedSoFar + zi.skipped, errors);
                });
    }

    private void showImportDialog() {
        final EditText input = new EditText(this);
        input.setBackgroundResource(R.drawable.edit_underline);
        input.setHint("vless://… / vmess://… / trojan://… / ss://… / .conf / .ovpn / Xray JSON");
        input.setMinLines(4);
        input.setGravity(Gravity.TOP);
        input.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        input.setHintTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        input.setTextSize(12);
        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);

        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        android.widget.FrameLayout container = new android.widget.FrameLayout(this);
        container.setPadding(pad, pad / 2, pad, 0);
        container.addView(input);

        new AlertDialog.Builder(this)
                .setTitle("Import URI/Config")
                .setView(container)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("IMPORT", (d, w) -> {
                    String text = input.getText().toString();
                    try {
                        Profile p = Parsers.autoDetect(text, null);
                        if (p.name == null || p.name.trim().isEmpty()) p.name = p.host().isEmpty() ? "Imported profile" : p.host();
                        store.save(p);
                        refresh();
                        Toast.makeText(this, "Imported: " + p.displayName(), Toast.LENGTH_SHORT).show();
                    } catch (Exception e) {
                        Toast.makeText(this, e.getMessage() == null ? "Import failed" : e.getMessage(), Toast.LENGTH_LONG).show();
                    }
                })
                .show();
    }

    private void startExportJson() {
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("application/json");
        i.putExtra(Intent.EXTRA_TITLE, "VPNClientProPlus-profiles.json");
        try {
            startActivityForResult(i, REQ_EXPORT_JSON);
        } catch (Exception e) {
            Toast.makeText(this, "No file picker available", Toast.LENGTH_SHORT).show();
        }
    }

    private void startBackupExport() {
        // Passphrase dialog first: backups are always encrypted (.vcpbak, AES-256-GCM).
        float d = getResources().getDisplayMetrics().density;
        int pad = (int) (20 * d);

        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(pad, (int) (8 * d), pad, 0);

        TextView note = new TextView(this);
        note.setText("Backups are encrypted with AES-256-GCM (PBKDF2 key derivation).");
        note.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_secondary));
        note.setTextSize(12);
        note.setPadding(0, 0, 0, (int) (6 * d));
        box.addView(note);

        TextView l1 = new TextView(this);
        l1.setText("Passphrase");
        l1.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        l1.setTextSize(10);
        box.addView(l1);
        final EditText etPass = makePassphraseField("Passphrase");
        box.addView(etPass);

        TextView l2 = new TextView(this);
        l2.setText("Confirm passphrase");
        l2.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        l2.setTextSize(10);
        l2.setPadding(0, (int) (10 * d), 0, 0);
        box.addView(l2);
        final EditText etConfirm = makePassphraseField("Confirm passphrase");
        box.addView(etConfirm);

        TextView warn = new TextView(this);
        warn.setText("Save this passphrase—without it the backup cannot be restored.");
        warn.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.star));
        warn.setTextSize(11);
        warn.setPadding(0, (int) (12 * d), 0, 0);
        box.addView(warn);

        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Encrypted backup")
                .setView(box)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("ENCRYPT & SAVE", null)
                .create();
        dialog.setOnShowListener(unused -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String p1 = etPass.getText().toString();
            String p2 = etConfirm.getText().toString();
            if (p1.isEmpty()) {
                Toast.makeText(this, "Passphrase is required", Toast.LENGTH_SHORT).show();
                return;
            }
            if (!p1.equals(p2)) {
                Toast.makeText(this, "Passphrases do not match", Toast.LENGTH_SHORT).show();
                return;
            }
            pendingBackupPassphrase = p1.toCharArray();
            dialog.dismiss();
            launchBackupSavePicker();
        }));
        dialog.show();
    }

    private EditText makePassphraseField(String hint) {
        EditText et = new EditText(this);
        et.setBackgroundResource(R.drawable.edit_underline);
        et.setHint(hint);
        et.setSingleLine(true);
        et.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
                | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        et.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        et.setHintTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        et.setTextSize(14);
        return et;
    }

    private void launchBackupSavePicker() {
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType(EncryptedBackupCrypto.MIME_TYPE);
        String date = new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date());
        i.putExtra(Intent.EXTRA_TITLE, "VPNClientProPlus-backup-" + date + EncryptedBackupCrypto.FILE_EXTENSION);
        try {
            startActivityForResult(i, REQ_BACKUP_EXPORT);
        } catch (Exception e) {
            pendingBackupPassphrase = null;
            Toast.makeText(this, "No file picker available", Toast.LENGTH_SHORT).show();
        }
    }

    private void startRestorePicker() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        try {
            startActivityForResult(i, REQ_RESTORE_OPEN);
        } catch (Exception e) {
            Toast.makeText(this, "No file picker available", Toast.LENGTH_SHORT).show();
        }
    }

    private void handleRestoreBytes(byte[] data) {
        if (data == null || data.length == 0) {
            Toast.makeText(this, "Backup file is empty", Toast.LENGTH_LONG).show();
            return;
        }
        if (EncryptedBackupCrypto.isEncrypted(data)) {
            promptRestorePassphrase(data, null);
        } else if (EncryptedBackupCrypto.looksLikeLegacyJson(data)) {
            handleRestoreText(new String(data, StandardCharsets.UTF_8), true);
        } else {
            Toast.makeText(this, "Unrecognized backup file.", Toast.LENGTH_LONG).show();
        }
    }

    private void promptRestorePassphrase(final byte[] data, String error) {
        float d = getResources().getDisplayMetrics().density;
        int pad = (int) (20 * d);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(pad, (int) (8 * d), pad, 0);

        if (error != null) {
            TextView tvErr = new TextView(this);
            tvErr.setText(error);
            tvErr.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.star));
            tvErr.setTextSize(12);
            tvErr.setPadding(0, 0, 0, (int) (6 * d));
            box.addView(tvErr);
        }
        TextView l1 = new TextView(this);
        l1.setText("Backup passphrase");
        l1.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        l1.setTextSize(10);
        box.addView(l1);
        final EditText etPass = makePassphraseField("Passphrase");
        box.addView(etPass);

        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Encrypted backup")
                .setView(box)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("DECRYPT", null)
                .create();
        dialog.setOnShowListener(unused -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            char[] pass = etPass.getText().toString().toCharArray();
            if (pass.length == 0) {
                Toast.makeText(this, "Enter the backup passphrase", Toast.LENGTH_SHORT).show();
                return;
            }
            try {
                String json = EncryptedBackupCrypto.decryptText(data, pass);
                dialog.dismiss();
                handleRestoreText(json, false);
            } catch (EncryptedBackupCrypto.AuthException ae) {
                dialog.dismiss();
                promptRestorePassphrase(data, "Wrong passphrase or corrupted backup.");
            } catch (EncryptedBackupCrypto.FormatException fe) {
                dialog.dismiss();
                Toast.makeText(this, fe.getMessage() == null ? "Unrecognized backup file." : fe.getMessage(), Toast.LENGTH_LONG).show();
            } catch (Exception e) {
                dialog.dismiss();
                Toast.makeText(this, "Wrong passphrase or corrupted backup.", Toast.LENGTH_LONG).show();
            }
        }));
        dialog.show();
    }

    private void handleRestoreText(String json, boolean legacyJson) {
        pendingRestoreLegacy = legacyJson;
        BackupCodec.BackupData parsed;
        try {
            parsed = BackupCodec.parse(json);
        } catch (Exception e) {
            Toast.makeText(this, e.getMessage() == null ? "Invalid backup file" : e.getMessage(), Toast.LENGTH_LONG).show();
            return;
        }
        String summary = "Backup contains " + parsed.profiles.size() + " profile(s)"
                + (parsed.hasSettings ? " and global settings" : " (legacy profile-only backup)")
                + ".\n\nMerge: add new profiles, skip duplicates by id."
                + "\nReplace all: delete all current profiles first.";
        new AlertDialog.Builder(this)
                .setTitle("Restore backup")
                .setMessage(summary)
                .setNeutralButton("CANCEL", null)
                .setNegativeButton("MERGE", (d, w) -> applyRestore(json, false, parsed))
                .setPositiveButton("REPLACE ALL", (d, w) -> confirmReplace(json, parsed))
                .show();
    }

    private void confirmReplace(String json, BackupCodec.BackupData parsed) {
        int current = store.all().size();
        new AlertDialog.Builder(this)
                .setTitle("Replace all profiles?")
                .setMessage("This deletes all " + current + " current profile(s) and replaces them with "
                        + parsed.profiles.size() + " from the backup. This cannot be undone.")
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("REPLACE", (d, w) -> applyRestore(json, true, parsed))
                .show();
    }

    private void applyRestore(String json, boolean replaceAll, BackupCodec.BackupData parsed) {
        try {
            if (vm.getStatus() != VpnManager.Status.DISCONNECTED) vm.disconnect();
            BackupCodec.RestoreResult res = store.restoreBackup(json, replaceAll);
            if (res.settings != null) {
                Prefs.saveSettings(this, res.settings);
            }
            String msg;
            if (replaceAll) {
                msg = "Restored: " + res.profiles.size() + " profiles" + (res.settings != null ? " + global settings" : "");
            } else {
                msg = "Merge complete: " + res.added + " added, " + res.skipped + " skipped"
                        + (res.settings != null ? " + global settings" : "");
            }
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            if (pendingRestoreLegacy) {
                Toast.makeText(this, "Restored from unencrypted legacy JSON backup", Toast.LENGTH_SHORT).show();
            }
            pendingRestoreLegacy = false;
            if (selectionMode) exitSelectionMode();
            refresh();
        } catch (Exception e) {
            Toast.makeText(this, "Restore failed: " + (e.getMessage() == null ? "invalid backup" : e.getMessage()), Toast.LENGTH_LONG).show();
        }
    }

    private void showGlobalSettings() {
        GlobalSettings settings = Prefs.getSettings(this);
        float d = getResources().getDisplayMetrics().density;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding((int) (20 * d), (int) (8 * d), (int) (20 * d), (int) (4 * d));

        // ---- Connection mode ----
        TextView modeLabel = sectionLabel("Connection mode");
        box.addView(modeLabel);
        final RadioGroup rgMode = new RadioGroup(this);
        rgMode.setOrientation(RadioGroup.VERTICAL);
        final RadioButton rbVpn = new RadioButton(this);
        rbVpn.setText("VPN mode (TUN)");
        rbVpn.setId(View.generateViewId());
        rbVpn.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        rbVpn.setTextSize(13);
        rbVpn.setButtonTintList(android.content.res.ColorStateList.valueOf(com.opentunnel.app.util.ThemeManager.color(this, R.color.accent)));
        final RadioButton rbProxy = new RadioButton(this);
        rbProxy.setText("Proxy mode (local SOCKS5/HTTP)");
        rbProxy.setId(View.generateViewId());
        rbProxy.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        rbProxy.setTextSize(13);
        rbProxy.setButtonTintList(android.content.res.ColorStateList.valueOf(com.opentunnel.app.util.ThemeManager.color(this, R.color.accent)));
        rgMode.addView(rbVpn);
        rgMode.addView(rbProxy);
        rgMode.check(settings.isProxyMode() ? rbProxy.getId() : rbVpn.getId());
        box.addView(rgMode);
        box.addView(note("Proxy mode is live for every protocol (SOCKS5 + HTTP on 127.0.0.1, no VpnService/TUN, no VPN consent). Xray/V2Ray, Shadowsocks, WireGuard and SSH use their native proxy paths; OpenVPN, OpenConnect, IKEv2, SSTP and AmneziaWG run through a local socks2tun bridge (always 127.0.0.1 only, even if the localhost-only option below is off)."));

        // ---- Proxy ports ----
        LinearLayout portRow = new LinearLayout(this);
        portRow.setOrientation(LinearLayout.HORIZONTAL);
        portRow.setPadding(0, (int) (8 * d), 0, 0);
        portRow.addView(weightedField("Local SOCKS5 port", String.valueOf(settings.proxySocksPort), true, 1f));
        LinearLayout passCol = weightedField("Local HTTP port", String.valueOf(settings.proxyHttpPort), true, 1f);
        passCol.setPadding((int) (14 * d), 0, 0, 0);
        portRow.addView(passCol);
        box.addView(portRow);
        final EditText etSocks = (EditText) ((LinearLayout) portRow.getChildAt(0)).getChildAt(1);
        final EditText etHttp = (EditText) ((LinearLayout) portRow.getChildAt(1)).getChildAt(1);

        final CheckBox cbLocalhost = new CheckBox(this);
        cbLocalhost.setText("Listen on 127.0.0.1 only (safe default)");
        cbLocalhost.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        cbLocalhost.setTextSize(12);
        cbLocalhost.setButtonTintList(android.content.res.ColorStateList.valueOf(com.opentunnel.app.util.ThemeManager.color(this, R.color.accent)));
        cbLocalhost.setChecked(settings.proxyLocalhostOnly);
        box.addView(cbLocalhost);

        // ---- Global DNS ----
        box.addView(divider(d, 12));
        box.addView(sectionLabel("Global DNS (applied to all configs)"));
        LinearLayout dnsRow = new LinearLayout(this);
        dnsRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout dns1Col = weightedField("Primary DNS", settings.globalDnsPrimary, false, 1f);
        dnsRow.addView(dns1Col);
        LinearLayout dns2Col = weightedField("Secondary DNS", settings.globalDnsSecondary, false, 1f);
        dns2Col.setPadding((int) (14 * d), 0, 0, 0);
        dnsRow.addView(dns2Col);
        box.addView(dnsRow);
        final EditText etDns1 = (EditText) dns1Col.getChildAt(1);
        final EditText etDns2 = (EditText) dns2Col.getChildAt(1);

        final CheckBox cbApplyDns = new CheckBox(this);
        cbApplyDns.setText("Apply global DNS to all configs");
        cbApplyDns.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        cbApplyDns.setTextSize(12);
        cbApplyDns.setButtonTintList(android.content.res.ColorStateList.valueOf(com.opentunnel.app.util.ThemeManager.color(this, R.color.accent)));
        cbApplyDns.setChecked(settings.applyGlobalDns);
        box.addView(cbApplyDns);
        box.addView(note("When enabled and set, every live engine (Xray, WireGuard, OpenVPN, SSTP, IKEv2 where supported) uses these DNS servers instead of each profile's own DNS. If the global DNS fields are left empty, each profile's own DNS is used."));

        // ---- Global split tunneling ----
        box.addView(divider(d, 12));
        box.addView(sectionLabel("Global split tunneling (applied to all configs)"));
        final CheckBox cbGlobalSplit = new CheckBox(this);
        cbGlobalSplit.setText("Apply global split tunneling to all configs");
        cbGlobalSplit.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        cbGlobalSplit.setTextSize(12);
        cbGlobalSplit.setButtonTintList(android.content.res.ColorStateList.valueOf(com.opentunnel.app.util.ThemeManager.color(this, R.color.accent)));
        cbGlobalSplit.setChecked(settings.applyGlobalSplitTunnel);
        box.addView(cbGlobalSplit);

        final RadioGroup rgGlobalSplit = new RadioGroup(this);
        rgGlobalSplit.setOrientation(RadioGroup.VERTICAL);
        final RadioButton rbSplitOff = new RadioButton(this);
        rbSplitOff.setText("Off");
        rbSplitOff.setId(View.generateViewId());
        rbSplitOff.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        rbSplitOff.setTextSize(12);
        rbSplitOff.setButtonTintList(android.content.res.ColorStateList.valueOf(com.opentunnel.app.util.ThemeManager.color(this, R.color.accent)));
        final RadioButton rbSplitAllow = new RadioButton(this);
        rbSplitAllow.setText("Allow only selected apps");
        rbSplitAllow.setId(View.generateViewId());
        rbSplitAllow.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        rbSplitAllow.setTextSize(12);
        rbSplitAllow.setButtonTintList(android.content.res.ColorStateList.valueOf(com.opentunnel.app.util.ThemeManager.color(this, R.color.accent)));
        final RadioButton rbSplitDisallow = new RadioButton(this);
        rbSplitDisallow.setText("Disallow selected apps");
        rbSplitDisallow.setId(View.generateViewId());
        rbSplitDisallow.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        rbSplitDisallow.setTextSize(12);
        rbSplitDisallow.setButtonTintList(android.content.res.ColorStateList.valueOf(com.opentunnel.app.util.ThemeManager.color(this, R.color.accent)));
        rgGlobalSplit.addView(rbSplitOff);
        rgGlobalSplit.addView(rbSplitAllow);
        rgGlobalSplit.addView(rbSplitDisallow);
        String gsm = GlobalSettings.normalizeSplitMode(settings.globalSplitMode);
        rgGlobalSplit.check(GlobalSettings.SPLIT_ALLOW.equals(gsm) ? rbSplitAllow.getId()
                : GlobalSettings.SPLIT_DISALLOW.equals(gsm) ? rbSplitDisallow.getId() : rbSplitOff.getId());
        box.addView(rgGlobalSplit);

        final List<String> pendingGlobalSplitApps = new ArrayList<>(settings.globalSplitApps);
        final Button btnPickGlobalApps = new Button(this);
        btnPickGlobalApps.setText("Select apps (" + pendingGlobalSplitApps.size() + ")");
        btnPickGlobalApps.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.accent));
        btnPickGlobalApps.setTextSize(12);
        btnPickGlobalApps.setBackgroundResource(R.drawable.bg_button_flat);
        btnPickGlobalApps.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        btnPickGlobalApps.setPadding((int) (8 * d), (int) (6 * d), (int) (8 * d), (int) (6 * d));
        btnPickGlobalApps.setOnClickListener(v -> pickSplitApps(pendingGlobalSplitApps, apps -> {
            pendingGlobalSplitApps.clear();
            pendingGlobalSplitApps.addAll(apps);
            btnPickGlobalApps.setText("Select apps (" + pendingGlobalSplitApps.size() + ")");
            if (!apps.isEmpty() && rgGlobalSplit.getCheckedRadioButtonId() == rbSplitOff.getId()) {
                rgGlobalSplit.check(rbSplitAllow.getId());
            }
        }));
        box.addView(btnPickGlobalApps);
        box.addView(note("When enabled and set to Allow/Disallow, every engine that supports per-app split tunneling (Xray, SSH VPN, WireGuard, AmneziaWG, OpenVPN, OpenConnect, SSTP allow-list) uses these apps instead of each profile's own split rule. IKEv2 (strongSwan 1.1.3) does not expose per-app split tunneling and logs a note."));

        // ---- Defaults ----
        box.addView(divider(d, 12));
        box.addView(sectionLabel("Defaults for new profiles"));
        LinearLayout defRow = new LinearLayout(this);
        defRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout mtuCol = weightedField("Default MTU", settings.defaultMtu, true, 1f);
        defRow.addView(mtuCol);
        LinearLayout defDnsCol = weightedField("Default DNS", settings.defaultDns, false, 1.4f);
        defDnsCol.setPadding((int) (14 * d), 0, 0, 0);
        defRow.addView(defDnsCol);
        box.addView(defRow);
        final EditText etMtu = (EditText) mtuCol.getChildAt(1);
        final EditText etDefaultDns = (EditText) defDnsCol.getChildAt(1);

        ScrollView sv = new ScrollView(this);
        sv.addView(box);

        new AlertDialog.Builder(this)
                .setTitle("Global Settings")
                .setView(sv)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("SAVE", (dialog, which) -> {
                    GlobalSettings out = new GlobalSettings();
                    out.connectionMode = (rgMode.getCheckedRadioButtonId() == rbProxy.getId())
                            ? GlobalSettings.MODE_PROXY : GlobalSettings.MODE_VPN;
                    int socksPort = parseInt(etSocks.getText().toString(), 0);
                    int httpPort = parseInt(etHttp.getText().toString(), 0);
                    if (socksPort <= 0 || socksPort > 65535) socksPort = GlobalSettings.DEFAULT_SOCKS_PORT;
                    if (httpPort <= 0 || httpPort > 65535) httpPort = GlobalSettings.DEFAULT_HTTP_PORT;
                    if (socksPort == httpPort) httpPort = socksPort == 65535 ? 65534 : socksPort + 1;
                    out.proxySocksPort = socksPort;
                    out.proxyHttpPort = httpPort;
                    out.proxyLocalhostOnly = cbLocalhost.isChecked();
                    out.globalDnsPrimary = etDns1.getText().toString().trim();
                    out.globalDnsSecondary = etDns2.getText().toString().trim();
                    out.applyGlobalDns = cbApplyDns.isChecked();
                    out.applyGlobalSplitTunnel = cbGlobalSplit.isChecked();
                    int checkedSplit = rgGlobalSplit.getCheckedRadioButtonId();
                    out.globalSplitMode = checkedSplit == rbSplitAllow.getId() ? GlobalSettings.SPLIT_ALLOW
                            : checkedSplit == rbSplitDisallow.getId() ? GlobalSettings.SPLIT_DISALLOW : GlobalSettings.SPLIT_OFF;
                    out.globalSplitApps = new ArrayList<>(pendingGlobalSplitApps);
                    out.lastProfileId = settings.lastProfileId;
                    String mtu = etMtu.getText().toString().trim();
                    try {
                        int m = Integer.parseInt(mtu);
                        if (m < 576 || m > 65535) throw new NumberFormatException();
                    } catch (NumberFormatException ex) {
                        mtu = "1500";
                    }
                    String defDns = etDefaultDns.getText().toString().trim();
                    if (defDns.isEmpty()) defDns = "1.1.1.1";
                    out.defaultMtu = mtu;
                    out.defaultDns = defDns;
                    Prefs.saveSettings(this, out);
                    Toast.makeText(this, "Settings saved", Toast.LENGTH_SHORT).show();
                })
                .show();
    }

    private TextView sectionLabel(String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.accent));
        tv.setTextSize(12);
        tv.setPadding(0, (int) (8 * getResources().getDisplayMetrics().density), 0, (int) (2 * getResources().getDisplayMetrics().density));
        return tv;
    }

    private TextView note(String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        tv.setTextSize(10);
        tv.setPadding(0, (int) (4 * getResources().getDisplayMetrics().density), 0, 0);
        return tv;
    }

    private View divider(float d, int topDp) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 1));
        v.setBackgroundColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.divider));
        v.setPadding(0, (int) (topDp * d), 0, 0);
        return v;
    }

    private LinearLayout weightedField(String label, String value, boolean numeric, float weight) {
        float d = getResources().getDisplayMetrics().density;
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, weight));
        TextView tv = new TextView(this);
        tv.setText(label);
        tv.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        tv.setTextSize(10);
        tv.setPadding(0, (int) (6 * d), 0, 0);
        col.addView(tv);
        EditText et = new EditText(this);
        et.setBackgroundResource(R.drawable.edit_underline);
        et.setText(value);
        et.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        et.setTextSize(13);
        if (numeric) et.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        col.addView(et);
        return col;
    }

    private static int parseInt(String s, int def) {
        try {
            return Integer.parseInt(s == null ? "" : s.trim());
        } catch (Exception e) {
            return def;
        }
    }

    private interface SplitAppsCallback {
        void onPicked(List<String> apps);
    }

    /** Launchable-app multi-choice picker (same list as the profile Routing tab). */
    private void pickSplitApps(List<String> preselected, SplitAppsCallback cb) {
        PackageManager pm = getPackageManager();
        Intent main = new Intent(Intent.ACTION_MAIN, null);
        main.addCategory(Intent.CATEGORY_LAUNCHER);
        List<ResolveInfo> ris = pm.queryIntentActivities(main, 0);
        Map<String, String> labelByPkg = new HashMap<>();
        for (ResolveInfo ri : ris) {
            if (ri.activityInfo == null) continue;
            String pkg = ri.activityInfo.packageName;
            if (pkg.equals(getPackageName())) continue;
            if (!labelByPkg.containsKey(pkg)) labelByPkg.put(pkg, String.valueOf(ri.loadLabel(pm)));
        }
        if (labelByPkg.isEmpty()) {
            Toast.makeText(this, "No launchable apps found", Toast.LENGTH_SHORT).show();
            return;
        }
        final List<String> pkgs = new ArrayList<>(labelByPkg.keySet());
        Collections.sort(pkgs, (a, b) -> labelByPkg.get(a).compareToIgnoreCase(labelByPkg.get(b)));
        final String[] labelArr = new String[pkgs.size()];
        final String[] pkgArr = new String[pkgs.size()];
        final boolean[] checked = new boolean[pkgs.size()];
        for (int i = 0; i < pkgs.size(); i++) {
            pkgArr[i] = pkgs.get(i);
            labelArr[i] = labelByPkg.get(pkgs.get(i));
            checked[i] = preselected != null && preselected.contains(pkgArr[i]);
        }
        new AlertDialog.Builder(this)
                .setTitle("Choose apps")
                .setMultiChoiceItems(labelArr, checked, (dialog, which, isChecked) -> checked[which] = isChecked)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("OK", (dialog, which) -> {
                    List<String> picked = new ArrayList<>();
                    for (int i = 0; i < pkgArr.length; i++) {
                        if (checked[i]) picked.add(pkgArr[i]);
                    }
                    cb.onPicked(picked);
                })
                .show();
    }

    private void showThemeDialog() {
        final String currentMode = com.opentunnel.app.util.Prefs.getSettings(this).themeMode;
        int checked = com.opentunnel.app.util.ThemeManager.indexOf(currentMode);
        new AlertDialog.Builder(this)
                .setTitle("Theme")
                .setSingleChoiceItems(com.opentunnel.app.util.ThemeManager.LABELS, checked, (d, which) -> {
                    String mode = com.opentunnel.app.util.ThemeManager.MODES[which];
                    com.opentunnel.app.util.ThemeManager.setMode(this, mode);
                    d.dismiss();
                    recreate();
                })
                .setNegativeButton("CANCEL", null)
                .show();
    }

    private void showAppIconDialog() {
        final int current = AppIconManager.currentIcon(this);
        float d = getResources().getDisplayMetrics().density;
        int badge = (int) (54 * d);
        int preview = (int) (84 * d);

        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding((int) (8 * d), (int) (4 * d), (int) (8 * d), (int) (4 * d));

        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("App icon")
                .setView(box)
                .setNegativeButton("CLOSE", null)
                .create();

        for (int i = 0; i < AppIconCatalog.COUNT; i++) {
            final int index = i;
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding((int) (8 * d), (int) (8 * d), (int) (8 * d), (int) (8 * d));
            row.setBackgroundResource(android.R.drawable.list_selector_background);
            row.setClickable(true);

            // White circular badge showing the actual icon foreground (cropped like a launcher).
            FrameLayout badgeView = new FrameLayout(this);
            badgeView.setBackgroundResource(R.drawable.bg_icon_badge);
            badgeView.setClipToOutline(true);
            LinearLayout.LayoutParams badgeLp = new LinearLayout.LayoutParams(badge, badge);
            row.addView(badgeView, badgeLp);

            ImageView iv = new ImageView(this);
            iv.setImageResource(AppIconManager.foregroundIconResFor(index));
            iv.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
            FrameLayout.LayoutParams ivLp = new FrameLayout.LayoutParams(preview, preview, Gravity.CENTER);
            badgeView.addView(iv, ivLp);

            TextView label = new TextView(this);
            label.setText(AppIconCatalog.label(index));
            label.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
            label.setTextSize(15);
            LinearLayout.LayoutParams labelLp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            labelLp.setMarginStart((int) (14 * d));
            row.addView(label, labelLp);

            RadioButton rb = new RadioButton(this);
            rb.setClickable(false);
            rb.setFocusable(false);
            rb.setChecked(index == current);
            rb.setButtonTintList(android.content.res.ColorStateList.valueOf(com.opentunnel.app.util.ThemeManager.color(this, R.color.accent)));
            row.addView(rb);

            row.setOnClickListener(v -> {
                dialog.dismiss();
                switchAppIcon(index);
            });
            box.addView(row);
        }
        dialog.show();
    }

    private void switchAppIcon(int index) {
        AppIconManager.applyIcon(this, index);
        Toast.makeText(this, "App icon changed to " + AppIconCatalog.label(index)
                + " (launcher may take a second to refresh)", Toast.LENGTH_LONG).show();
    }

    private void showAbout() {
        if (isFinishing() || isDestroyed()) return;
        // IMPORTANT: zero native library loading here — no engine/core classes are touched.
        // Loading Go .so files on the UI thread can abort the process outside Java try/catch.
        // Static bundled version strings only — instant, crash-free dialog.
        String msg = "VPN Client Pro+ " + BuildConfig.VERSION_NAME + " (build " + BuildConfig.VERSION_CODE + ")\n"
                + "Open-source multi-protocol VPN client (package com.opentunnel.app).\n\n"
                + "Live engines (all 9 protocols):\n"
                + "• Xray/V2Ray — VLESS, VMess, Trojan, Shadowsocks, XHTTP (bundled Xray/libv2ray core)\n"
                + "• Shadowsocks — dedicated profile type on the live Xray core (AES-GCM/ChaCha20 + 2022 ciphers)\n"
                + "• AmneziaWG — AmneziaWG Go backend, arm64-v8a (libawg-go.so: Jc/Jmin/Jmax/S1/S2/H1–H4); Proxy mode via native awgTurnOn + socks2tun bridge\n"
                + "• WireGuard — wg-go (com.wireguard.android:tunnel 1.0.20260102); Proxy mode via Xray-core's built-in wireguard outbound\n"
                + "• OpenVPN — OpenVPN 2.7 bundle (libopenvpn-xor.so: XOR scramble + real auth-user-pass + obfs3/obfs4 via libobfs4proxy.so); Proxy mode via socks2tun bridge\n"
                + "• OpenConnect — libopenconnect.so + libstoken.so JNI (AnyConnect SSL-VPN); Proxy mode via socks2tun bridge\n"
                + "• IKEv2 — strongSwan Charon (vendored 6.2.0); Proxy mode via socks2tun bridge\n"
                + "• SSTP — io.github.tim06:vpnprotocols-sstp 3.0.4 (pure Kotlin, patched Builder); Proxy mode via socks2tun bridge\n"
                + "• SSH — com.github.mwiede:jsch 0.2.25 (password / private key, local SOCKS5, VPN or Proxy mode)\n\n"
                + "0.5.7 fixes:\n"
                + "• OpenVPN XOR: tunnel-up-but-no-data fixed — default route fallback, route normalisation, DNS fallback, global-point config placement, async PROTECTFD, verb>=4 + PUSH/route/DNS/bytecount logging\n"
                + "• Xray v26.12.22: flat outbound settings (SS incl. SS2022, VLESS/VMess/Trojan/SOCKS/HTTP), settings.multiplex, h2→xhttp, raw JSON migrated\n"
                + "• IKEv2: no more silent bounce — bind-first Charon start, stale-state generation guard, 8s grace window, full diagnostics in log/dialog, persisted last-connect log\n\n"
                + "0.5.5 changes:\n"
                + "• WireGuard Proxy mode: local SOCKS5/HTTP listeners backed by Xray-core's built-in wireguard outbound (no VpnService/TUN; PSK, IPv4/IPv6, MTU, keepalive, optional Reserved bytes)\n"
                + "• OpenVPN: host/port in the list, header and connect log now stay synced with the first remote line of the raw .ovpn (including <connection> blocks)\n"
                + "• IKEv2: :ikev2 process crashes are captured to ikev2_crash.txt and the connect log now includes the crash stack + Android exit reason (REASON_CRASH / REASON_CRASH_NATIVE / REASON_ANR, status/signal, description)\n"
                + "• (0.5.5 note superseded in 0.6.1: AmneziaWG Proxy mode now works via native awgTurnOn + socks2tun)\n\n"
                + "0.5.4 changes:\n"
                + "• Left drawer redesigned: deep-slate panel with outlined pill buttons (left icon + label), small section headers and thin dividers\n"
                + "• OpenVPN XOR diagnostics: PROTECTFD logs protect(fd) result / missing fd; tls-auth & key-direction sizes; scramble method/mask length (no secrets)\n"
                + "• OpenVPN XOR: verb raised to 6 during the handshake so the next log shows UDPv4 WRITE/READ lines (restored on CONNECTED)\n\n"
                + "0.5.3 fixes:\n"
                + "• Xray/V2Ray/Shadowsocks/SSH-VPN: fixed XUDP base key (32-byte base64url) — all Xray cores start again\n"
                + "• OpenConnect: disconnect no longer deadlocks — VPN key icon clears promptly\n"
                + "• IKEv2: Android 14+ foreground service type fixed — connects again; CA/client cert controls always visible (CA also valid in EAP mode)\n"
                + "• SSTP: foreground service type fixed for Android 14+\n"
                + "• OpenVPN: main-list transport label now reflects UDP/TCP; scramble/key-direction placement verified & logged\n"
                + "• Drag-to-reorder: ≡ handle always visible on the main list; dragging auto-switches to Manual sort\n\n"
                + "0.5.2 additions:\n"
                + "• OpenVPN: UDP/TCP transport switch (rewrites proto + remote inside <connection> blocks)\n"
                + "• OpenVPN: XOR / obfs3 / obfs4 obfuscation selector always visible in the editor\n"
                + "• OpenVPN: XOR scramble now placed before and INSIDE every <connection> block; trailing tls-auth/key-direction hoisted\n"
                + "• OpenVPN advanced: cipher, auth, TLS min, compression, mssfix, ping/ping-restart, remote-cert-tls, redirect-gateway, block-ipv6, custom directives\n"
                + "• Advanced options for all 9 protocols (Xray MUX/fragment/allow-insecure/HTTP2, OpenConnect flavor/group/UA/cert pin, IKEv2 local/remote ID/subnets/MTU, SSTP SNI, SSH compression/host-key pin, WireGuard ListenPort, AmneziaWG randomize mimic)\n"
                + "• Country flags: full country names (Germany, United Kingdom, ...) + case-insensitive 2-letter codes (de, de1, DE-01, de berlin)\n"
                + "• 5 themes: System default, Light, Gray (classic 0.5.0), Dark (0.5.1 slate), AMOLED\n\n"
                + "0.5.1 additions:\n"
                + "• Edge-to-edge insets fixed on every screen (status bar, cutout, navigation bar, keyboard)\n"
                + "• Refreshed slate dark theme, inline toolbar search, compact filter chips\n"
                + "• New profile screen: VPN group picker, Shadowsocks profile, Copy VPN profile\n"
                + "• Universal Import from clipboard (all protocols) + dedicated Shadowsocks ss:// support\n"
                + "• Encrypted backups (.vcpbak: AES-256-GCM + PBKDF2, legacy JSON still restorable)\n"
                + "• 4 selectable adaptive round app icons (App icon in menu) synced to status bar, tile and widget\n\n"
                + "0.5.0 additions:\n"
                + "• SSH tunnel (JSch): real SSH session + local dynamic SOCKS5; Proxy mode or Xray TUN chain\n"
                + "• OpenConnect legacy TLS option (setAllowInsecureCrypto / setPFS for old servers)\n"
                + "• Global split tunneling for all configs (Allow / Disallow selected apps)\n"
                + "• Country flag emoji from ISO code in profile name\n"
                + "• Drag-to-reorder with Manual sort (persisted)\n"
                + "• Robust OpenVPN multi-file + .zip import with group picker\n"
                + "• Quick Settings tile + home-screen widget\n\n"
                + "ABI: arm64-v8a";
        if (isFinishing() || isDestroyed()) return;
        new AlertDialog.Builder(this)
                .setTitle("About VPN Client Pro+")
                .setMessage(msg)
                .setPositiveButton("CLOSE", null)
                .show();
    }

    // ------------------------------------------------------------------
    // Activity results
    // ------------------------------------------------------------------

    private byte[] readBytesFromUri(Uri uri) throws Exception {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) throw new java.io.IOException("Cannot open file");
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            int total = 0;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
                total += n;
                if (total > 8 * 1024 * 1024) throw new java.io.IOException("File too large (>8 MB)");
            }
            return bos.toByteArray();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, @Nullable Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == VpnManager.REQUEST_VPN_CONSENT) {
            vm.onConsentResult(requestCode, resultCode);
            refresh();
            return;
        }
        if (requestCode == REQ_ADD_PROFILE) {
            refresh();
            return;
        }
        if (requestCode == REQ_IMPORT_FILES) {
            if (resultCode == RESULT_OK && data != null) {
                try {
                    handleBulkImport(readSelectedFiles(data));
                } catch (Exception e) {
                    Toast.makeText(this, "Could not read file(s): " + e.getMessage(), Toast.LENGTH_LONG).show();
                }
            }
            return;
        }
        if (requestCode == REQ_EXPORT_JSON && resultCode == RESULT_OK && data != null && data.getData() != null) {
            Uri uri = data.getData();
            try (OutputStream os = getContentResolver().openOutputStream(uri)) {
                if (os == null) throw new java.io.IOException("Cannot open output stream");
                String json = store.exportJson();
                os.write(json.getBytes(StandardCharsets.UTF_8));
                os.flush();
                Toast.makeText(this, "Exported " + store.all().size() + " profiles", Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                Toast.makeText(this, "Export failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
            return;
        }
        if (requestCode == REQ_BACKUP_EXPORT) {
            final char[] pass = pendingBackupPassphrase;
            pendingBackupPassphrase = null;
            if (resultCode != RESULT_OK || data == null || data.getData() == null) {
                if (pass != null) java.util.Arrays.fill(pass, '\0');
                return;
            }
            if (pass == null || pass.length == 0) {
                Toast.makeText(this, "Backup cancelled: passphrase was lost", Toast.LENGTH_LONG).show();
                return;
            }
            Uri uri = data.getData();
            try (OutputStream os = getContentResolver().openOutputStream(uri)) {
                if (os == null) throw new java.io.IOException("Cannot open output stream");
                String json = store.exportBackupJson(Prefs.getSettings(this));
                // Only the encrypted container is written to disk — never plaintext JSON.
                byte[] encrypted = EncryptedBackupCrypto.encryptText(json, pass);
                os.write(encrypted);
                os.flush();
                Toast.makeText(this, "Encrypted backup saved: " + store.all().size() + " profiles + global settings (.vcpbak)", Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                Toast.makeText(this, "Backup failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
            } finally {
                java.util.Arrays.fill(pass, '\0');
            }
            return;
        }
        if (requestCode == REQ_RESTORE_OPEN && resultCode == RESULT_OK && data != null && data.getData() != null) {
            try {
                handleRestoreBytes(readBytesFromUri(data.getData()));
            } catch (Exception e) {
                Toast.makeText(this, "Could not read backup: " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
        }
    }
}
