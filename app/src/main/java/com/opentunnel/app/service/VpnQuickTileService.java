package com.opentunnel.app.service;

import android.app.PendingIntent;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.net.VpnService;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

import com.opentunnel.app.R;
import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.engine.VpnManager;
import com.opentunnel.app.model.Profile;
import com.opentunnel.app.ui.ProfileListActivity;
import com.opentunnel.app.ui.TileConnectActivity;
import com.opentunnel.app.util.AppIconManager;
import com.opentunnel.app.util.Prefs;

import java.util.List;

/**
 * Quick Settings tile for VPN Client Pro+.
 *
 *   - STATE_ACTIVE when connected/connecting (subtitle = active profile name)
 *   - STATE_UNAVAILABLE when no profiles exist
 *   - STATE_INACTIVE otherwise (subtitle = last-used profile name)
 *
 * A single tap disconnects the active tunnel, or connects the last-used (fallback: first)
 * profile. If VPN permission has not been granted yet, the translucent TileConnectActivity
 * trampoline is launched so the system consent dialog can be shown.
 */
public class VpnQuickTileService extends TileService {

    @Override
    public void onStartListening() {
        super.onStartListening();
        updateTile();
    }

    @Override
    public void onTileAdded() {
        super.onTileAdded();
        updateTile();
    }

    @Override
    public void onClick() {
        super.onClick();
        VpnManager vm = VpnManager.get(this);
        VpnManager.Status st = vm.getStatus();
        boolean active = st == VpnManager.Status.CONNECTED || st == VpnManager.Status.CONNECTING;
        if (active) {
            vm.disconnect();
            updateTile();
            return;
        }
        ProfileStore store = ProfileStore.get(this);
        List<Profile> all = store.all();
        if (all.isEmpty()) {
            // Nothing to connect — open the app.
            Intent open = new Intent(this, ProfileListActivity.class);
            open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            startActivityAndCollapseCompat(open);
            return;
        }
        Profile p = store.get(Prefs.getLastProfileId(this));
        if (p == null) p = all.get(0);
        if (VpnService.prepare(this) == null) {
            vm.connectGranted(p.id);
            updateTile();
        } else {
            Intent i = new Intent(this, TileConnectActivity.class);
            i.setAction(TileConnectActivity.ACTION_TOGGLE);
            i.putExtra(TileConnectActivity.EXTRA_PROFILE_ID, p.id);
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivityAndCollapseCompat(i);
        }
    }

    private void startActivityAndCollapseCompat(Intent intent) {
        if (Build.VERSION.SDK_INT >= 34) {
            PendingIntent pi = PendingIntent.getActivity(this, 0, intent,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            startActivityAndCollapse(pi);
        } else {
            //noinspection deprecation
            startActivityAndCollapse(intent);
        }
    }

    private void updateTile() {
        Tile tile = getQsTile();
        if (tile == null) return;
        VpnManager vm = VpnManager.get(this);
        ProfileStore store = ProfileStore.get(this);
        List<Profile> all = store.all();
        VpnManager.Status st = vm.getStatus();
        boolean active = st == VpnManager.Status.CONNECTED || st == VpnManager.Status.CONNECTING;

        if (Build.VERSION.SDK_INT >= 29) {
            try {
                tile.setIcon(Icon.createWithResource(this, AppIconManager.getMonoIconRes(this)));
            } catch (Throwable ignored) {
            }
        }
        if (all.isEmpty()) {
            tile.setState(Tile.STATE_UNAVAILABLE);
            tile.setLabel("VPN Client Pro+");
            if (Build.VERSION.SDK_INT >= 29) tile.setSubtitle("No profiles");
            tile.updateTile();
            return;
        }
        if (active) {
            tile.setState(Tile.STATE_ACTIVE);
            String name = vm.getActiveProfileName();
            if (name == null || name.trim().isEmpty()) {
                Profile ap = store.get(vm.getActiveProfileId());
                name = ap == null ? "VPN Client Pro+" : ap.displayName();
            }
            String sub = (st == VpnManager.Status.CONNECTING ? "Connecting · " : "Connected · ") + name;
            if (Build.VERSION.SDK_INT >= 29) {
                tile.setLabel("VPN Client Pro+");
                tile.setSubtitle(sub);
            } else {
                tile.setLabel(sub);
            }
            tile.updateTile();
            return;
        }
        Profile last = store.get(Prefs.getLastProfileId(this));
        if (last == null) last = all.get(0);
        tile.setState(Tile.STATE_INACTIVE);
        String sub = last.displayName();
        if (Build.VERSION.SDK_INT >= 29) {
            tile.setLabel("VPN Client Pro+");
            tile.setSubtitle(sub);
        } else {
            tile.setLabel(sub);
        }
        tile.updateTile();
    }

}
