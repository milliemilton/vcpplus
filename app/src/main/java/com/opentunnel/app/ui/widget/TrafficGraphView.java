package com.opentunnel.app.ui.widget;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.util.AttributeSet;
import android.view.View;

/**
 * Lightweight grid-lined 60-sample traffic graph drawn on a Canvas.
 * Flat utilitarian look: dark background, grey grid, thin teal line, no gradients.
 */
public class TrafficGraphView extends View {

    private static final int SAMPLES = 60;
    private static final float MIN_SCALE_BPS = 20 * 1024f; // 20 kB/s floor so an idle line stays flat

    private final Paint bgPaint = new Paint();
    private final Paint gridPaint = new Paint();
    private final Paint borderPaint = new Paint();
    private final Paint linePaint = new Paint();
    private final Paint fillPaint = new Paint();

    private final long[] samples = new long[SAMPLES];
    private final Path path = new Path();

    private int cols = 6;
    private int rows = 4;

    public TrafficGraphView(Context context) {
        super(context);
        init();
    }

    public TrafficGraphView(Context context, AttributeSet attrs) {
        super(context, attrs);
        init();
    }

    public TrafficGraphView(Context context, AttributeSet attrs, int defStyleAttr) {
        super(context, attrs, defStyleAttr);
        init();
    }

    private void init() {
        bgPaint.setColor(Color.parseColor("#2B2B2B"));
        bgPaint.setStyle(Paint.Style.FILL);

        gridPaint.setColor(Color.parseColor("#3A3A3A"));
        gridPaint.setStyle(Paint.Style.STROKE);
        gridPaint.setStrokeWidth(dp(1f));
        gridPaint.setAntiAlias(false);

        borderPaint.setColor(Color.parseColor("#4A4A4A"));
        borderPaint.setStyle(Paint.Style.STROKE);
        borderPaint.setStrokeWidth(dp(1f));
        borderPaint.setAntiAlias(false);

        linePaint.setColor(Color.parseColor("#76C7C0"));
        linePaint.setStyle(Paint.Style.STROKE);
        linePaint.setStrokeWidth(dp(1.6f));
        linePaint.setAntiAlias(true);
        linePaint.setStrokeJoin(Paint.Join.ROUND);
        linePaint.setStrokeCap(Paint.Cap.ROUND);

        fillPaint.setColor(Color.parseColor("#2276C7C0"));
        fillPaint.setStyle(Paint.Style.FILL);
    }

    private float dp(float v) {
        return v * getResources().getDisplayMetrics().density;
    }

    /** Sets the 60 newest samples (bytes per second, oldest first, newest last). */
    public void setData(long[] data) {
        if (data == null) {
            for (int i = 0; i < SAMPLES; i++) samples[i] = 0;
        } else {
            int n = Math.min(data.length, SAMPLES);
            int offset = data.length - n;
            for (int i = 0; i < SAMPLES - n; i++) samples[i] = 0;
            for (int i = 0; i < n; i++) samples[SAMPLES - n + i] = Math.max(0, data[offset + i]);
        }
        invalidate();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float w = getWidth();
        float h = getHeight();
        if (w <= 0 || h <= 0) return;

        canvas.drawRect(0, 0, w, h, bgPaint);

        // Grid
        for (int c = 1; c < cols; c++) {
            float x = w * c / (float) cols;
            canvas.drawLine(x, 0, x, h, gridPaint);
        }
        for (int r = 1; r < rows; r++) {
            float y = h * r / (float) rows;
            canvas.drawLine(0, y, w, y, gridPaint);
        }
        canvas.drawRect(0.5f, 0.5f, w - 0.5f, h - 0.5f, borderPaint);

        long max = 0;
        for (long s : samples) if (s > max) max = s;
        float scale = Math.max(minScale(), (float) max * 1.15f);
        if (scale <= 0) scale = MIN_SCALE_BPS;

        float pad = dp(2f);
        float usableH = h - pad * 2;
        float stepX = w / (float) (SAMPLES - 1);

        path.reset();
        for (int i = 0; i < SAMPLES; i++) {
            float x = i * stepX;
            float y = pad + usableH - (samples[i] / scale) * usableH;
            if (i == 0) path.moveTo(x, y);
            else path.lineTo(x, y);
        }
        // subtle fill under the curve (flat color at low alpha, not a gradient)
        canvas.drawPath(path, fillPaint);
        canvas.drawPath(path, linePaint);
    }

    private float minScale() {
        return MIN_SCALE_BPS;
    }
}
