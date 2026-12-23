package com.opentunnel.app.ui;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.view.Gravity;
import android.view.View;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.RadioGroup;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import com.opentunnel.app.R;
import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.model.Profile;
import com.opentunnel.app.model.ProfileCopier;
import com.opentunnel.app.parsing.ClipboardImporter;
import com.opentunnel.app.parsing.OpenVpnBulkImporter;
import com.opentunnel.app.parsing.Parsers;
import com.opentunnel.app.parsing.XrayUriParser;
import com.opentunnel.app.util.EdgeToEdgeHelper;
import com.opentunnel.app.util.Prefs;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class AddProfileActivity extends AppCompatActivity {

    private static final int REQ_PICK_FILE = 9301;
    private static final Pattern REMOTE = Pattern.compile("(?im)^\\s*remote\\s+(\\S+)(?:\\s+(\\d+))?");

    private RadioGroup typeGroup;
    private Profile.Protocol pendingProtocol;
    private TextView tvGroupLabel;
    private String selectedGroup = "";

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        com.opentunnel.app.util.ThemeManager.applyTheme(this);
        super.onCreate(savedInstanceState);
        EdgeToEdgeHelper.enable(this);
        setContentView(R.layout.activity_add_profile);
        typeGroup = findViewById(R.id.type_group);
        typeGroup.check(R.id.type_openvpn); // default selection, as in the New profile screen
        tvGroupLabel = findViewById(R.id.tv_group_label);

        View root = findViewById(R.id.add_root);
        EdgeToEdgeHelper.Padding rootPad = new EdgeToEdgeHelper.Padding(root,
                EdgeToEdgeHelper.EDGE_LEFT | EdgeToEdgeHelper.EDGE_RIGHT | EdgeToEdgeHelper.EDGE_BOTTOM, true);
        EdgeToEdgeHelper.Toolbar toolbar = new EdgeToEdgeHelper.Toolbar(findViewById(R.id.add_toolbar), false);
        EdgeToEdgeHelper.listen(root, (top, bottom, left, right, imeBottom) -> {
            rootPad.apply(top, bottom, left, right, imeBottom);
            toolbar.apply(top, left, right);
        });

        findViewById(R.id.btn_close).setOnClickListener(v -> finish());
        findViewById(R.id.group_dropdown).setOnClickListener(v -> showGroupPicker());
        findViewById(R.id.btn_next).setOnClickListener(v -> onNext());
    }

    // ------------------------------------------------------------------
    // VPN group dropdown
    // ------------------------------------------------------------------

    private void showGroupPicker() {
        final List<String> groups = new ArrayList<>(ProfileStore.get(this).groups());
        final String[] options = new String[groups.size() + 2];
        options[0] = "None";
        for (int i = 0; i < groups.size(); i++) options[i + 1] = groups.get(i);
        options[options.length - 1] = "New group…";
        new AlertDialog.Builder(this)
                .setTitle("VPN group")
                .setItems(options, (dialog, which) -> {
                    if (which == 0) setSelectedGroup("");
                    else if (which == options.length - 1) promptNewGroup();
                    else setSelectedGroup(options[which]);
                })
                .setNegativeButton("CANCEL", null)
                .show();
    }

    private void promptNewGroup() {
        final EditText et = new EditText(this);
        et.setBackgroundResource(R.drawable.edit_underline);
        et.setHint("Group name");
        et.setSingleLine(true);
        et.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        et.setHintTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        et.setTextSize(14);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        FrameLayout container = new FrameLayout(this);
        container.setPadding(pad, pad / 2, pad, 0);
        container.addView(et);
        new AlertDialog.Builder(this)
                .setTitle("New VPN group")
                .setView(container)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("OK", (d, w) -> setSelectedGroup(et.getText().toString().trim()))
                .show();
    }

    private void setSelectedGroup(String group) {
        selectedGroup = group == null ? "" : group.trim();
        if (tvGroupLabel == null) return;
        if (selectedGroup.isEmpty()) {
            tvGroupLabel.setText("VPN group (optional)");
            tvGroupLabel.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_secondary));
        } else {
            tvGroupLabel.setText("VPN group: " + selectedGroup);
            tvGroupLabel.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        }
    }

    private void applyGroup(Profile p) {
        if (p != null && selectedGroup != null && !selectedGroup.isEmpty()) p.group = selectedGroup;
    }

    private void onNext() {
        int checked = typeGroup.getCheckedRadioButtonId();
        if (checked == R.id.type_copy) {
            showCopyDialog();
            return;
        }
        if (checked == R.id.type_amneziawg) pendingProtocol = Profile.Protocol.AMNEZIAWG;
        else if (checked == R.id.type_wireguard) pendingProtocol = Profile.Protocol.WIREGUARD;
        else if (checked == R.id.type_openvpn) pendingProtocol = Profile.Protocol.OPENVPN;
        else if (checked == R.id.type_openconnect) pendingProtocol = Profile.Protocol.OPENCONNECT;
        else if (checked == R.id.type_ikev2) pendingProtocol = Profile.Protocol.IKEV2;
        else if (checked == R.id.type_sstp) pendingProtocol = Profile.Protocol.SSTP;
        else if (checked == R.id.type_ssh) pendingProtocol = Profile.Protocol.SSH;
        else if (checked == R.id.type_shadowsocks) pendingProtocol = Profile.Protocol.SHADOWSOCKS;
        else pendingProtocol = Profile.Protocol.XRAY;

        String[] options = {"Import from file", "Paste URI or config", "Import from clipboard", "Blank manual profile"};
        new AlertDialog.Builder(this)
                .setTitle(pendingProtocol.title + " — choose source")
                .setItems(options, (dialog, which) -> {
                    if (which == 0) pickFile();
                    else if (which == 1) showPasteDialog();
                    else if (which == 2) importFromClipboard(pendingProtocol);
                    else openEditor(blankProfile(pendingProtocol));
                })
                .show();
    }

    private void importFromClipboard(Profile.Protocol expected) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        CharSequence clip = cm == null ? null : cm.getPrimaryClip() != null && cm.getPrimaryClip().getItemCount() > 0
                ? cm.getPrimaryClip().getItemAt(0).coerceToText(this) : null;
        ClipboardImporter.Result res = ClipboardImporter.importText(clip == null ? null : clip.toString());
        List<Profile> found = new ArrayList<>();
        for (Profile p : res.profiles) {
            if (expected != null && p.protocol != expected && !(expected == Profile.Protocol.SHADOWSOCKS && p.protocol == Profile.Protocol.XRAY)) {
                continue;
            }
            if (expected == Profile.Protocol.SHADOWSOCKS && p.protocol == Profile.Protocol.XRAY) {
                p.protocol = Profile.Protocol.SHADOWSOCKS;
                p.xrayType = "ss";
            }
            found.add(p);
        }
        if (found.isEmpty()) {
            String msg = expected == Profile.Protocol.SHADOWSOCKS
                    ? "No Shadowsocks ss:// config found in clipboard."
                    : "No supported VPN config found in clipboard.";
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            return;
        }
        if (found.size() == 1) {
            openEditor(found.get(0));
            return;
        }
        ProfileStore store = ProfileStore.get(this);
        int saved = 0;
        for (Profile p : found) {
            applyGroup(p);
            store.save(p);
            saved++;
        }
        Toast.makeText(this, "Imported " + saved + " profile(s) from clipboard"
                + (res.skipped > 0 ? " (skipped " + res.skipped + ")" : ""), Toast.LENGTH_LONG).show();
        setResult(RESULT_OK);
        finish();
    }

    private void showCopyDialog() {
        final List<Profile> all = ProfileStore.get(this).all();
        if (all.isEmpty()) {
            Toast.makeText(this, "No profiles to copy yet", Toast.LENGTH_SHORT).show();
            return;
        }
        String[] names = new String[all.size()];
        for (int i = 0; i < all.size(); i++) names[i] = all.get(i).displayName();
        new AlertDialog.Builder(this)
                .setTitle("Copy VPN profile")
                .setItems(names, (dialog, which) -> {
                    Profile src = all.get(which);
                    Profile copy = ProfileCopier.copy(src, selectedGroup);
                    ProfileStore.get(this).save(copy);
                    Toast.makeText(this, "Copied: " + copy.displayName(), Toast.LENGTH_SHORT).show();
                    Intent i = new Intent(this, ProfileDetailActivity.class);
                    i.putExtra(ProfileDetailActivity.EXTRA_PROFILE_ID, copy.id);
                    startActivity(i);
                    setResult(RESULT_OK);
                    finish();
                })
                .setNegativeButton("CANCEL", null)
                .show();
    }

    private void pickFile() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        i.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{
                "application/zip", "application/x-zip-compressed", "application/octet-stream",
                "text/plain", "application/x-openvpn-profile", "*/*"
        });
        try {
            startActivityForResult(i, REQ_PICK_FILE);
        } catch (Exception e) {
            Toast.makeText(this, "No file picker available", Toast.LENGTH_SHORT).show();
        }
    }

    private void showPasteDialog() {
        final EditText input = new EditText(this);
        input.setBackgroundResource(R.drawable.edit_underline);
        input.setGravity(Gravity.TOP);
        input.setMinLines(5);
        input.setHint("Paste URI or config text");
        input.setTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_primary));
        input.setHintTextColor(com.opentunnel.app.util.ThemeManager.color(this, R.color.text_hint));
        input.setTextSize(12);
        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);

        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        FrameLayout container = new FrameLayout(this);
        container.setPadding(pad, pad / 2, pad, 0);
        container.addView(input);

        new AlertDialog.Builder(this)
                .setTitle(pendingProtocol.title + " — paste URI or config")
                .setView(container)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("PARSE", (d, w) -> handleText(input.getText().toString(), null))
                .show();
    }

    private void handleText(String text, String hintName) {
        if (text == null || text.trim().isEmpty()) {
            Toast.makeText(this, "Nothing pasted", Toast.LENGTH_SHORT).show();
            return;
        }
        try {
            Profile p = buildFromText(text, hintName);
            openEditor(p);
        } catch (Exception e) {
            Toast.makeText(this, e.getMessage() == null ? "Could not parse" : e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private Profile buildFromText(String text, String hintName) {
        if (pendingProtocol == Profile.Protocol.SHADOWSOCKS) {
            String t = text == null ? "" : text.trim();
            int nl = t.indexOf('\n');
            if (nl > 0) t = t.substring(0, nl).trim();
            if (!t.toLowerCase(java.util.Locale.ROOT).startsWith("ss://")) {
                throw new IllegalArgumentException("Shadowsocks profile expects an ss:// share link");
            }
            Profile p = XrayUriParser.parseShadowsocksProfile(t);
            if (hintName != null && !hintName.isEmpty()
                    && (p.name == null || p.name.isEmpty() || p.name.equals(p.server))) {
                p.name = Parsers.stripExtension(hintName);
            }
            return p;
        }
        try {
            return Parsers.autoDetect(text, hintName);
        } catch (IllegalArgumentException e) {
            // Phase 2 protocols accept a raw config even when auto-detection cannot classify it.
            String name = hintName != null && !hintName.isEmpty() ? Parsers.stripExtension(hintName) : "";
            if (pendingProtocol == Profile.Protocol.OPENVPN) {
                Profile p = new Profile();
                p.protocol = Profile.Protocol.OPENVPN;
                p.rawConfig = text.trim();
                Matcher m = REMOTE.matcher(text);
                if (m.find()) {
                    p.server = m.group(1);
                    if (m.group(2) != null) {
                        try {
                            p.port = Integer.parseInt(m.group(2));
                        } catch (NumberFormatException ignored) {
                        }
                    }
                }
                p.name = name.isEmpty() ? (p.server.isEmpty() ? "OpenVPN" : p.server) : name;
                com.opentunnel.app.engine.OpenVpnObfs.applyFromConfigText(text, p);
                return p;
            }
            if (pendingProtocol == Profile.Protocol.OPENCONNECT || pendingProtocol == Profile.Protocol.IKEV2
                    || pendingProtocol == Profile.Protocol.SSTP) {
                Profile p = new Profile();
                p.protocol = pendingProtocol;
                p.rawConfig = text.trim();
                if (text.trim().length() < 200 && !text.contains("\n")) p.server = text.trim();
                p.name = name.isEmpty() ? pendingProtocol.title : name;
                return p;
            }
            throw e;
        }
    }

    private Profile blankProfile(Profile.Protocol protocol) {
        Profile p = new Profile();
        p.protocol = protocol;
        p.tunnelMtu = Prefs.defaultMtu(this);
        p.wgMtu = Prefs.defaultMtu(this);
        p.dnsOverride = "";
        if (protocol == Profile.Protocol.WIREGUARD || protocol == Profile.Protocol.AMNEZIAWG) {
            p.port = 51820;
        } else if (protocol == Profile.Protocol.XRAY) {
            p.port = 443;
            p.xrayType = "vless";
            p.network = "tcp";
            p.security = "none";
        } else if (protocol == Profile.Protocol.SSH) {
            p.port = 22;
            p.sshKeepalive = "30";
            p.sshSocksPort = "0";
        } else if (protocol == Profile.Protocol.SSTP || protocol == Profile.Protocol.OPENVPN
                || protocol == Profile.Protocol.OPENCONNECT || protocol == Profile.Protocol.IKEV2) {
            p.port = 443;
        } else if (protocol == Profile.Protocol.SHADOWSOCKS) {
            p.port = 8388;
            p.method = "aes-256-gcm";
            p.xrayType = "ss";
        }
        return p;
    }

    private void openEditor(Profile p) {
        applyGroup(p);
        if (p.name == null || p.name.trim().isEmpty()) {
            p.name = p.host().isEmpty() ? "" : p.host();
        }
        Intent i = new Intent(this, ProfileEditorActivity.class);
        i.putExtra(ProfileEditorActivity.EXTRA_PROFILE_JSON, p.toJson().toString());
        startActivity(i);
        finish();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, @Nullable Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK_FILE && resultCode == RESULT_OK && data != null) {
            try {
                List<OpenVpnBulkImporter.InputFile> files = readSelectedFiles(data);
                if (files.isEmpty()) return;
                boolean anyZip = false;
                for (OpenVpnBulkImporter.InputFile f : files) {
                    if (OpenVpnBulkImporter.isZipName(f.name) || OpenVpnBulkImporter.isZipBytes(f.data)) anyZip = true;
                }
                if (files.size() == 1 && !anyZip) {
                    OpenVpnBulkImporter.InputFile f = files.get(0);
                    String text = new String(f.data, StandardCharsets.UTF_8);
                    if (pendingProtocol == Profile.Protocol.OPENVPN) {
                        // Robust OpenVPN single-file parse (BOM/CRLF tolerant) then review in editor.
                        Profile p = OpenVpnBulkImporter.parseOpenVpn(text, f.name);
                        openEditor(p);
                    } else {
                        handleText(text, f.name);
                    }
                    return;
                }
                importMultiple(files);
            } catch (Exception e) {
                Toast.makeText(this, "Could not read file(s): " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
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
            byte[] bytes = readBytes(u, (int) OpenVpnBulkImporter.MAX_TOTAL_BYTES);
            out.add(new OpenVpnBulkImporter.InputFile(displayName(u), bytes));
        }
        return out;
    }

    private byte[] readBytes(Uri uri, int maxBytes) throws Exception {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) throw new java.io.IOException("Cannot open file");
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            int total = 0;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
                total += n;
                if (total > maxBytes) throw new java.io.IOException("File too large (>16 MB)");
            }
            return bos.toByteArray();
        }
    }

    private void importMultiple(List<OpenVpnBulkImporter.InputFile> files) {
        List<OpenVpnBulkImporter.InputFile> plain = new ArrayList<>();
        List<OpenVpnBulkImporter.InputFile> zips = new ArrayList<>();
        for (OpenVpnBulkImporter.InputFile f : files) {
            if (OpenVpnBulkImporter.isZipName(f.name) || OpenVpnBulkImporter.isZipBytes(f.data)) zips.add(f);
            else plain.add(f);
        }
        final int[] counts = {0, 0};
        if (!plain.isEmpty()) {
            OpenVpnBulkImporter.ImportResult res = OpenVpnBulkImporter.importPlainFiles(plain);
            com.opentunnel.app.data.ProfileStore store = com.opentunnel.app.data.ProfileStore.get(this);
            for (Profile p : res.profiles) {
                store.save(p);
                counts[0]++;
            }
            counts[1] += res.skipped;
        }
        processZipImport(zips, 0, counts);
    }

    private void processZipImport(List<OpenVpnBulkImporter.InputFile> zips, int index, int[] counts) {
        if (index >= zips.size()) {
            Toast.makeText(this, "Imported " + counts[0] + " profile(s), skipped " + counts[1], Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        OpenVpnBulkImporter.InputFile zf = zips.get(index);
        final OpenVpnBulkImporter.ZipImport zi;
        try {
            zi = OpenVpnBulkImporter.readZip(zf.name, zf.data);
        } catch (Exception e) {
            Toast.makeText(this, e.getMessage(), Toast.LENGTH_LONG).show();
            processZipImport(zips, index + 1, counts);
            return;
        }
        if (zi.configs.isEmpty()) {
            counts[1] += Math.max(1, zi.skipped);
            processZipImport(zips, index + 1, counts);
            return;
        }
        OpenVpnImportUi.showZipGroupPicker(this, com.opentunnel.app.data.ProfileStore.get(this).groups(),
                OpenVpnBulkImporter.baseName(zf.name), zi.configs.size(), group -> {
                    if (group != null) {
                        com.opentunnel.app.data.ProfileStore store = com.opentunnel.app.data.ProfileStore.get(this);
                        for (Profile p : OpenVpnBulkImporter.profilesFromZip(zi, group)) {
                            store.save(p);
                            counts[0]++;
                        }
                        counts[1] += zi.skipped;
                    }
                    processZipImport(zips, index + 1, counts);
                });
    }

    private String readText(Uri uri) throws Exception {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) throw new java.io.IOException("Cannot open file");
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            int total = 0;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
                total += n;
                if (total > 4 * 1024 * 1024) throw new java.io.IOException("File too large (>4 MB)");
            }
            return new String(bos.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private String displayName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                String n = c.getString(0);
                if (n != null && !n.isEmpty()) return n;
            }
        } catch (Exception ignored) {
        }
        String last = uri.getLastPathSegment();
        return last == null ? "" : last;
    }
}
