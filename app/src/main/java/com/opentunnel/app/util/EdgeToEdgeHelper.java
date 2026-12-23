package com.opentunnel.app.util;

import android.app.Activity;
import android.graphics.Color;
import android.os.Build;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;

import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.core.view.WindowInsetsControllerCompat;

/**
 * Android 15 (targetSdk 35) forced edge-to-edge helper.
 *
 * Instead of relying on android:fitsSystemWindows (which Material/AppCompat views can consume
 * differently across versions), every activity enables edge-to-edge explicitly and applies
 * WindowInsetsCompat padding/margins to its own views using listeners attached to the root.
 * Base padding/margins are captured once when the helper object is constructed, so repeated
 * inset passes never double-pad.
 */
public final class EdgeToEdgeHelper {

    public static final int EDGE_TOP = 1;
    public static final int EDGE_BOTTOM = 2;
    public static final int EDGE_LEFT = 4;
    public static final int EDGE_RIGHT = 8;

    private EdgeToEdgeHelper() {
    }

    /** Receives the combined system bars + display cutout insets and the IME bottom inset. */
    public interface Callback {
        void onInsets(int top, int bottom, int left, int right, int imeBottom);
    }

    /**
     * Draw behind the status bar, navigation bar and display cutout with transparent system bar
     * colors and crisp white system bar icons (dark theme). Call BEFORE setContentView().
     */
    @SuppressWarnings("deprecation")
    public static void enable(Activity activity) {
        Window window = activity.getWindow();
        WindowCompat.setDecorFitsSystemWindows(window, false);
        window.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        window.clearFlags(WindowManager.LayoutParams.FLAG_TRANSLUCENT_STATUS
                | WindowManager.LayoutParams.FLAG_TRANSLUCENT_NAVIGATION);
        window.setStatusBarColor(Color.TRANSPARENT);
        window.setNavigationBarColor(Color.TRANSPARENT);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            window.setStatusBarContrastEnforced(false);
            window.setNavigationBarContrastEnforced(false);
        }
        boolean lightTheme = ThemeManager.isLight(activity);
        WindowInsetsControllerCompat controller = WindowCompat.getInsetsController(window, window.getDecorView());
        // Light theme needs dark system bar icons; Dark / Gray / AMOLED need light (white) icons.
        controller.setAppearanceLightStatusBars(lightTheme);
        controller.setAppearanceLightNavigationBars(lightTheme);
    }

    /** Attach an inset listener to the activity's root view and request an initial dispatch. */
    public static void listen(View root, Callback callback) {
        ViewCompat.setOnApplyWindowInsetsListener(root, (v, insets) -> {
            Insets bars = insets.getInsets(
                    WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout());
            Insets ime = insets.getInsets(WindowInsetsCompat.Type.ime());
            callback.onInsets(bars.top, bars.bottom, bars.left, bars.right, ime.bottom);
            return insets;
        });
        ViewCompat.requestApplyInsets(root);
    }

    /** Adds insets to a view's padding while preserving its original padding. */
    public static final class Padding {
        private final View view;
        private final int baseLeft;
        private final int baseTop;
        private final int baseRight;
        private final int baseBottom;
        private final int edges;
        private final boolean bottomMaxWithIme;

        /**
         * @param edges          combination of EDGE_* flags
         * @param bottomMaxWithIme when true, the bottom inset is max(navBar, IME) so keyboards
         *                         never cover inputs/buttons
         */
        public Padding(View view, int edges, boolean bottomMaxWithIme) {
            this.view = view;
            this.baseLeft = view.getPaddingLeft();
            this.baseTop = view.getPaddingTop();
            this.baseRight = view.getPaddingRight();
            this.baseBottom = view.getPaddingBottom();
            this.edges = edges;
            this.bottomMaxWithIme = bottomMaxWithIme;
        }

        public void apply(int top, int bottom, int left, int right, int imeBottom) {
            int l = baseLeft + ((edges & EDGE_LEFT) != 0 ? left : 0);
            int r = baseRight + ((edges & EDGE_RIGHT) != 0 ? right : 0);
            int t = baseTop + ((edges & EDGE_TOP) != 0 ? top : 0);
            int bInset = (edges & EDGE_BOTTOM) != 0 ? bottom : 0;
            // With no EDGE_BOTTOM flag this becomes "pad for the keyboard only".
            if (bottomMaxWithIme) bInset = Math.max(bInset, imeBottom);
            view.setPadding(l, t, r, baseBottom + bInset);
        }
    }

    /**
     * Toolbar: grows its height and top padding by the status bar inset so the title/icons stay
     * vertically centered below the status bar (never squished). Optionally adds left/right inset
     * to the horizontal padding for landscape cutouts / side navigation bars.
     */
    public static final class Toolbar {
        private final View view;
        private final int baseHeight;
        private final int baseLeft;
        private final int baseTop;
        private final int baseRight;
        private final int baseBottom;
        private final boolean includeSides;

        public Toolbar(View toolbar, boolean includeSides) {
            this.view = toolbar;
            this.baseHeight = toolbar.getLayoutParams() == null ? -1 : toolbar.getLayoutParams().height;
            this.baseLeft = toolbar.getPaddingLeft();
            this.baseTop = toolbar.getPaddingTop();
            this.baseRight = toolbar.getPaddingRight();
            this.baseBottom = toolbar.getPaddingBottom();
            this.includeSides = includeSides;
        }

        public void apply(int top, int left, int right) {
            ViewGroup.LayoutParams lp = view.getLayoutParams();
            if (lp != null && lp.height > 0) {
                lp.height = baseHeight + top;
                view.setLayoutParams(lp);
            }
            view.setPadding(
                    baseLeft + (includeSides ? left : 0),
                    baseTop + top,
                    baseRight + (includeSides ? right : 0),
                    baseBottom);
        }
    }

    /** Adds insets to a view's margins (e.g. the bottom-right FAB). */
    public static final class Margins {
        private final View view;
        private final int baseLeft;
        private final int baseTop;
        private final int baseRight;
        private final int baseBottom;
        private final int edges;

        public Margins(View view, int edges) {
            this.view = view;
            ViewGroup.LayoutParams lp = view.getLayoutParams();
            if (lp instanceof ViewGroup.MarginLayoutParams) {
                ViewGroup.MarginLayoutParams mlp = (ViewGroup.MarginLayoutParams) lp;
                this.baseLeft = mlp.leftMargin;
                this.baseTop = mlp.topMargin;
                this.baseRight = mlp.rightMargin;
                this.baseBottom = mlp.bottomMargin;
            } else {
                this.baseLeft = this.baseTop = this.baseRight = this.baseBottom = 0;
            }
            this.edges = edges;
        }

        public void apply(int top, int bottom, int left, int right) {
            ViewGroup.LayoutParams lp = view.getLayoutParams();
            if (!(lp instanceof ViewGroup.MarginLayoutParams)) return;
            ViewGroup.MarginLayoutParams mlp = (ViewGroup.MarginLayoutParams) lp;
            mlp.leftMargin = baseLeft + ((edges & EDGE_LEFT) != 0 ? left : 0);
            mlp.topMargin = baseTop + ((edges & EDGE_TOP) != 0 ? top : 0);
            mlp.rightMargin = baseRight + ((edges & EDGE_RIGHT) != 0 ? right : 0);
            mlp.bottomMargin = baseBottom + ((edges & EDGE_BOTTOM) != 0 ? bottom : 0);
            view.setLayoutParams(mlp);
        }
    }
}
