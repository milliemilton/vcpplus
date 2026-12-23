package com.opentunnel.app.ui;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;

import com.opentunnel.app.data.ProfileStore;
import com.opentunnel.app.engine.VpnManager;
import com.opentunnel.app.model.Profile;
import com.opentunnel.app.util.Prefs;

import java.util.List;

/**
 * Tiny translucent trampoline used by the Quick Settings tile and the home-screen widget to
 * connect/disconnect. It exists because VPN consent (VpnService.prepare) needs an Activity to
 * show the system dialog and receive its result, which TileService/BroadcastReceiver cannot do.
 */
public class TileConnectActivity extends Activity {

    public static final String ACTION_TOGGLE = "com.opentunnel.app.action.TILE_TOGGLE";
    public static final String EXTRA_PROFILE_ID = "profileId";

    private String pendingProfileId;
    private boolean waitForConsent = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        VpnManager vm = VpnManager.get(this);
        VpnManager.Status st = vm.getStatus();
        boolean active = st == VpnManager.Status.CONNECTED || st == VpnManager.Status.CONNECTING;
        if (active) {
            vm.disconnect();
            finish();
            return;
        }
        ProfileStore store = ProfileStore.get(this);
        String id = getIntent() == null ? null : getIntent().getStringExtra(EXTRA_PROFILE_ID);
        Profile p = store.get(id);
        if (p == null) {
            String last = Prefs.getLastProfileId(this);
            p = store.get(last);
        }
        if (p == null) {
            List<Profile> all = store.all();
            if (!all.isEmpty()) p = all.get(0);
        }
        if (p == null) {
            Intent open = new Intent(this, ProfileListActivity.class);
            open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            startActivity(open);
            finish();
            return;
        }
        pendingProfileId = p.id;
        boolean needsConsent = VpnService.prepare(this) != null;
        vm.connect(this, pendingProfileId);
        if (!needsConsent) {
            finish();
        } else {
            waitForConsent = true;
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == VpnManager.REQUEST_VPN_CONSENT) {
            VpnManager.get(this).onConsentResult(requestCode, resultCode);
        }
        waitForConsent = false;
        finish();
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (!waitForConsent) finish();
    }
}
