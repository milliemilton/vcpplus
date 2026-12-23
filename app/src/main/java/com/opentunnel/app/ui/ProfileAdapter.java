package com.opentunnel.app.ui;

import android.view.LayoutInflater;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CheckBox;
import android.widget.ImageButton;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.appcompat.widget.SwitchCompat;
import androidx.recyclerview.widget.RecyclerView;

import com.opentunnel.app.R;
import com.opentunnel.app.engine.VpnManager;
import com.opentunnel.app.model.Profile;
import com.opentunnel.app.util.CountryFlag;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class ProfileAdapter extends RecyclerView.Adapter<ProfileAdapter.VH> {

    public interface Callback {
        void onOpen(Profile p);

        void onToggleFavorite(Profile p);

        void onToggleConnect(Profile p, boolean wantConnect);

        void onLongPress(Profile p);

        void onToggleSelect(Profile p);

        void onStartDrag(androidx.recyclerview.widget.RecyclerView.ViewHolder holder);
    }

    private final List<Profile> items = new ArrayList<>();
    private final Callback callback;
    private String activeProfileId;
    private VpnManager.Status status = VpnManager.Status.DISCONNECTED;
    private boolean selectionMode = false;
    private boolean dragEnabled = false;
    private Set<String> selectedIds = new HashSet<>();

    public ProfileAdapter(Callback callback) {
        this.callback = callback;
    }

    public void setData(List<Profile> data, String activeProfileId, VpnManager.Status status) {
        items.clear();
        if (data != null) items.addAll(data);
        this.activeProfileId = activeProfileId;
        this.status = status;
        notifyDataSetChanged();
    }

    public void setDragEnabled(boolean enabled) {
        if (this.dragEnabled == enabled) return;
        this.dragEnabled = enabled;
        notifyDataSetChanged();
    }

    public boolean isDragEnabled() {
        return dragEnabled;
    }

    /** Moves an item in the adapter list (drag-to-reorder) and notifies the RecyclerView. */
    public void moveItem(int from, int to) {
        if (from < 0 || to < 0 || from >= items.size() || to >= items.size() || from == to) return;
        Profile p = items.remove(from);
        items.add(to, p);
        notifyItemMoved(from, to);
    }

    public void setSelection(boolean selectionMode, Set<String> selectedIds) {
        this.selectionMode = selectionMode;
        this.selectedIds = selectedIds == null ? new HashSet<String>() : new HashSet<>(selectedIds);
        notifyDataSetChanged();
    }

    public List<Profile> getItems() {
        return new ArrayList<>(items);
    }

    @NonNull
    @Override
    public VH onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View v = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_profile, parent, false);
        return new VH(v);
    }

    @Override
    public void onBindViewHolder(@NonNull VH h, int position) {
        Profile p = items.get(position);
        h.tvName.setText(CountryFlag.withFlag(p.displayName()));
        h.tvSub.setText(p.subtitle());
        h.btnStar.setImageResource(p.favorite ? R.drawable.ic_star_filled : R.drawable.ic_star_outline);

        boolean active = activeProfileId != null && activeProfileId.equals(p.id)
                && (status == VpnManager.Status.CONNECTED || status == VpnManager.Status.CONNECTING);
        h.switchConnect.setOnCheckedChangeListener(null);
        h.switchConnect.setChecked(active);
        h.switchConnect.setOnCheckedChangeListener((buttonView, isChecked) -> callback.onToggleConnect(p, isChecked));

        // Selection mode: checkboxes on rows, star/switch hidden, row click toggles selection.
        h.cbSelect.setVisibility(selectionMode ? View.VISIBLE : View.GONE);
        h.btnStar.setVisibility(selectionMode ? View.GONE : View.VISIBLE);
        h.switchConnect.setVisibility(selectionMode ? View.GONE : View.VISIBLE);
        h.btnDrag.setVisibility((dragEnabled && !selectionMode) ? View.VISIBLE : View.GONE);
        h.btnDrag.setOnTouchListener((v, event) -> {
            if (event.getAction() == MotionEvent.ACTION_DOWN) {
                callback.onStartDrag(h);
            }
            return false;
        });
        h.cbSelect.setChecked(selectedIds.contains(p.id));
        h.itemView.setBackgroundResource(selectionMode && selectedIds.contains(p.id)
                ? R.drawable.card_selected : R.drawable.bg_card);

        h.itemView.setOnClickListener(v -> {
            if (selectionMode) callback.onToggleSelect(p);
            else callback.onOpen(p);
        });
        h.itemView.setOnLongClickListener(v -> {
            callback.onLongPress(p);
            return true;
        });
        h.btnStar.setOnClickListener(v -> callback.onToggleFavorite(p));
        h.cbSelect.setOnClickListener(v -> callback.onToggleSelect(p));
    }

    @Override
    public int getItemCount() {
        return items.size();
    }

    static class VH extends RecyclerView.ViewHolder {
        final CheckBox cbSelect;
        final ImageButton btnStar;
        final TextView tvName;
        final TextView tvSub;
        final SwitchCompat switchConnect;
        final ImageButton btnDrag;

        VH(@NonNull View itemView) {
            super(itemView);
            btnDrag = itemView.findViewById(R.id.btn_drag);
            cbSelect = itemView.findViewById(R.id.cb_select);
            btnStar = itemView.findViewById(R.id.btn_star);
            tvName = itemView.findViewById(R.id.tv_name);
            tvSub = itemView.findViewById(R.id.tv_sub);
            switchConnect = itemView.findViewById(R.id.switch_connect);
        }
    }
}
