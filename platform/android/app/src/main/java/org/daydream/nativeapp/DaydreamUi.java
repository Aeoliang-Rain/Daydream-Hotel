package org.daydream.nativeapp;

import android.app.Activity;
import android.content.Context;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.ColorFilter;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.LayerDrawable;
import android.graphics.drawable.RippleDrawable;
import android.graphics.drawable.ClipDrawable;
import android.net.Uri;
import android.os.Build;
import android.text.TextUtils;
import android.util.DisplayMetrics;
import android.view.Gravity;
import android.view.View;
import android.view.ViewOutlineProvider;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.view.WindowMetrics;
import android.webkit.WebChromeClient;
import android.webkit.WebView;
import android.widget.FrameLayout;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

/**
 * Shared Daydream Fluent 2 visual palette, typography helpers, edge-to-edge system bar
 * synchronization, and trusted native modal containers for Android activities.
 */
final class DaydreamUi {
    static final int COLOR_DAY_CANVAS = 0xFFF7F9FC;
    static final int COLOR_DAY_SURFACE = 0xFFFCFDFF;
    static final int COLOR_DAY_TINT = 0xFFE8F0FC;
    static final int COLOR_DAY_TEXT = 0xFF1D3358;
    static final int COLOR_DAY_MUTED = 0xFF4A5D7A;
    static final int COLOR_DAY_LINE = 0xFFD7E2F3;
    static final int COLOR_DAY_STROKE = 0xFF7B90AE;
    static final int COLOR_DAY_PRIMARY = 0xFF135CB9;
    static final int COLOR_DAY_ON_PRIMARY = 0xFFFFFFFF;
    static final int COLOR_DAY_RIPPLE = 0x26135CB9;
    static final int COLOR_DAY_DANGER = 0xFFB42336;
    static final int COLOR_DAY_DANGER_BG = 0xFFFDF2F4;
    static final int COLOR_DAY_DANGER_LINE = 0xFFE4B5BE;
    static final int COLOR_DAY_DANGER_RIPPLE = 0x26B42336;
    static final int COLOR_DAY_SUCCESS = 0xFF176747;

    static final int COLOR_NIGHT_CANVAS = 0xFF181E38;
    static final int COLOR_NIGHT_SURFACE = 0xFF202747;
    static final int COLOR_NIGHT_TINT = 0xFF2B355E;
    static final int COLOR_NIGHT_TEXT = 0xFFF5F7FF;
    static final int COLOR_NIGHT_MUTED = 0xFFB8C4E0;
    static final int COLOR_NIGHT_LINE = 0xFF333E64;
    static final int COLOR_NIGHT_STROKE = 0xFF8394BD;
    static final int COLOR_NIGHT_PRIMARY = 0xFFF5D285;
    static final int COLOR_NIGHT_ON_PRIMARY = 0xFF181E38;
    static final int COLOR_NIGHT_RIPPLE = 0x30F5D285;
    static final int COLOR_NIGHT_DANGER = 0xFFFF9AAD;
    static final int COLOR_NIGHT_DANGER_BG = 0xFF342238;
    static final int COLOR_NIGHT_DANGER_LINE = 0xFF6E3D52;
    static final int COLOR_NIGHT_DANGER_RIPPLE = 0x30FF9AAD;
    static final int COLOR_NIGHT_SUCCESS = 0xFF8AE4BC;

    static final int TRUSTED_TOP_BAR_HEIGHT_DP = 48;
    static final int PROGRESS_BAR_HEIGHT_DP = 2;
    static final float MODAL_SHEET_HEIGHT_RATIO = 0.92f;

    private DaydreamUi() {}

    static boolean isNight(Context context) {
        return isNight(context.getResources().getConfiguration());
    }

    static boolean isNight(Configuration config) {
        return config != null
                && (config.uiMode & Configuration.UI_MODE_NIGHT_MASK)
                        == Configuration.UI_MODE_NIGHT_YES;
    }

    static int canvas(boolean night) {
        return night ? COLOR_NIGHT_CANVAS : COLOR_DAY_CANVAS;
    }

    static int surface(boolean night) {
        return night ? COLOR_NIGHT_SURFACE : COLOR_DAY_SURFACE;
    }

    static int tint(boolean night) {
        return night ? COLOR_NIGHT_TINT : COLOR_DAY_TINT;
    }

    static int text(boolean night) {
        return night ? COLOR_NIGHT_TEXT : COLOR_DAY_TEXT;
    }

    static int muted(boolean night) {
        return night ? COLOR_NIGHT_MUTED : COLOR_DAY_MUTED;
    }

    static int line(boolean night) {
        return night ? COLOR_NIGHT_LINE : COLOR_DAY_LINE;
    }

    static int stroke(boolean night) {
        return night ? COLOR_NIGHT_STROKE : COLOR_DAY_STROKE;
    }

    static int primary(boolean night) {
        return night ? COLOR_NIGHT_PRIMARY : COLOR_DAY_PRIMARY;
    }

    static int onPrimary(boolean night) {
        return night ? COLOR_NIGHT_ON_PRIMARY : COLOR_DAY_ON_PRIMARY;
    }

    static int ripple(boolean night) {
        return night ? COLOR_NIGHT_RIPPLE : COLOR_DAY_RIPPLE;
    }

    static int danger(boolean night) {
        return night ? COLOR_NIGHT_DANGER : COLOR_DAY_DANGER;
    }

    static int dangerBg(boolean night) {
        return night ? COLOR_NIGHT_DANGER_BG : COLOR_DAY_DANGER_BG;
    }

    static int dangerLine(boolean night) {
        return night ? COLOR_NIGHT_DANGER_LINE : COLOR_DAY_DANGER_LINE;
    }

    static int dangerRipple(boolean night) {
        return night ? COLOR_NIGHT_DANGER_RIPPLE : COLOR_DAY_DANGER_RIPPLE;
    }

    static int success(boolean night) {
        return night ? COLOR_NIGHT_SUCCESS : COLOR_DAY_SUCCESS;
    }

    static int dp(Context context, int value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }

    static String productDisplayName(String product) {
        if ("admin".equals(product)) {
            return "酒店后台";
        }
        if ("studio".equals(product)) {
            return "造梦空间";
        }
        return "白日梦酒店";
    }

    static String noticeGreeting(String product) {
        if ("admin".equals(product)) {
            return "初次见面，管理员";
        }
        if ("studio".equals(product)) {
            return "初次见面，造梦者";
        }
        return "初次见面，旅者";
    }

    static String splashSubtitle(String product) {
        if ("admin".equals(product)) {
            return "正在启动酒店后台…";
        }
        if ("studio".equals(product)) {
            return "正在启动造梦空间…";
        }
        return "正在打开白日梦酒店…";
    }

    static String formatTrustedOrigin(Uri uri) {
        if (uri == null) {
            return "https://";
        }
        return formatTrustedOriginParts(uri.getScheme(), uri.getEncodedAuthority(), uri.getHost());
    }

    static String formatTrustedOriginParts(String scheme, String authority, String host) {
        String safeScheme = (scheme == null || scheme.isEmpty()) ? "https" : scheme;
        String safeAuthority = (authority != null && !authority.isEmpty()) ? authority : host;
        if (safeAuthority == null || safeAuthority.isEmpty()) {
            return safeScheme + "://";
        }
        return safeScheme + "://" + safeAuthority;
    }

    static int[] screenSizePx(Activity activity) {
        if (Build.VERSION.SDK_INT >= 30) {
            WindowManager wm = activity.getWindowManager();
            if (wm != null) {
                WindowMetrics metrics = wm.getCurrentWindowMetrics();
                Rect bounds = metrics.getBounds();
                if (bounds.width() > 0 && bounds.height() > 0) {
                    return new int[] {bounds.width(), bounds.height()};
                }
            }
        }
        DisplayMetrics dm = activity.getResources().getDisplayMetrics();
        return new int[] {dm.widthPixels, dm.heightPixels};
    }

    static int computeModalHeightPx(int screenHeightPx) {
        return Math.max(1, Math.round(screenHeightPx * MODAL_SHEET_HEIGHT_RATIO));
    }

    static GradientDrawable roundedBox(int fillColor, int strokeColor, int strokePx, float radiusPx) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(fillColor);
        shape.setCornerRadius(radiusPx);
        if (strokePx > 0) {
            shape.setStroke(strokePx, strokeColor);
        }
        return shape;
    }

    static GradientDrawable topRoundedBox(int fillColor, float radiusPx) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(fillColor);
        shape.setCornerRadii(new float[] {radiusPx, radiusPx, radiusPx, radiusPx, 0f, 0f, 0f, 0f});
        return shape;
    }

    static RippleDrawable rippleRounded(
            int fillColor, int strokeColor, int strokePx, float radiusPx, int rippleColor) {
        GradientDrawable content = roundedBox(fillColor, strokeColor, strokePx, radiusPx);
        GradientDrawable mask = roundedBox(Color.WHITE, 0, 0, radiusPx);
        return new RippleDrawable(ColorStateList.valueOf(rippleColor), content, mask);
    }

    static Typeface sansRegular() {
        return Typeface.create(Typeface.DEFAULT, 400, false);
    }

    static Typeface sansSemibold() {
        return Typeface.create(Typeface.DEFAULT, 600, false);
    }

    static Typeface serifSemibold() {
        return Typeface.create(Typeface.SERIF, 600, false);
    }

    /**
     * Dynamically synchronizes status bar, navigation bar, window background, and icon contrast
     * across API 29-35 so light/dark theme switches never leave stale black bars.
     */
    static void applySystemBars(Activity activity, boolean night) {
        Window window = activity.getWindow();
        if (window == null) {
            return;
        }
        int barColor = canvas(night);
        window.setBackgroundDrawable(new ColorDrawable(barColor));
        window.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        clearLegacyTranslucentFlags(window);
        if (Build.VERSION.SDK_INT >= 29) {
            window.setNavigationBarContrastEnforced(false);
        }
        if (Build.VERSION.SDK_INT >= 30 && Build.VERSION.SDK_INT < 35) {
            setDecorFitsSystemWindowsLegacy(window, false);
        }
        setSystemBarColors(window, Build.VERSION.SDK_INT >= 35 ? Color.TRANSPARENT : barColor);
        // Ensure DecorView is initialized before querying WindowInsetsController.
        View decor = window.getDecorView();
        if (Build.VERSION.SDK_INT >= 30) {
            WindowInsetsController controller = window.getInsetsController();
            if (controller != null) {
                int mask =
                        WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                                | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                controller.setSystemBarsAppearance(night ? 0 : mask, mask);
            }
        } else {
            applyLegacyLightSystemBars(decor, !night);
        }
    }

    @SuppressWarnings("deprecation")
    private static void clearLegacyTranslucentFlags(Window window) {
        window.clearFlags(
                WindowManager.LayoutParams.FLAG_TRANSLUCENT_STATUS
                        | WindowManager.LayoutParams.FLAG_TRANSLUCENT_NAVIGATION);
    }

    @SuppressWarnings("deprecation")
    private static void setDecorFitsSystemWindowsLegacy(Window window, boolean fits) {
        window.setDecorFitsSystemWindows(fits);
    }

    @SuppressWarnings("deprecation")
    private static void setSystemBarColors(Window window, int color) {
        window.setStatusBarColor(color);
        window.setNavigationBarColor(color);
    }

    @SuppressWarnings("deprecation")
    private static void applyLegacyLightSystemBars(View decor, boolean light) {
        int flags = decor.getSystemUiVisibility();
        int mask = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
        if (light) {
            flags |= mask;
        } else {
            flags &= ~mask;
        }
        decor.setSystemUiVisibility(flags);
    }

    static void applySafeInsetsPadding(View target, boolean includeIme) {
        target.setOnApplyWindowInsetsListener((v, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                int types = WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout();
                if (includeIme) {
                    types |= WindowInsets.Type.ime();
                }
                android.graphics.Insets safe = insets.getInsets(types);
                v.setPadding(safe.left, safe.top, safe.right, safe.bottom);
            } else {
                applyLegacySafePadding(v, insets);
            }
            return insets;
        });
        target.requestApplyInsets();
    }

    @SuppressWarnings("deprecation")
    private static void applyLegacySafePadding(View v, WindowInsets insets) {
        v.setPadding(
                insets.getSystemWindowInsetLeft(),
                insets.getSystemWindowInsetTop(),
                insets.getSystemWindowInsetRight(),
                insets.getSystemWindowInsetBottom());
    }

    static final class TrustedWebModal {
        final LinearLayout root;
        final LinearLayout topBar;
        final ImageView lockIcon;
        final TextView originLabel;
        final ImageButton closeButton;
        final ProgressBar progressBar;
        final View divider;
        final WebView webView;

        TrustedWebModal(
                LinearLayout root,
                LinearLayout topBar,
                ImageView lockIcon,
                TextView originLabel,
                ImageButton closeButton,
                ProgressBar progressBar,
                View divider,
                WebView webView) {
            this.root = root;
            this.topBar = topBar;
            this.lockIcon = lockIcon;
            this.originLabel = originLabel;
            this.closeButton = closeButton;
            this.progressBar = progressBar;
            this.divider = divider;
            this.webView = webView;
        }

        void applyTheme(Activity activity, boolean night) {
            float radius = dp(activity, 16);
            root.setBackground(topRoundedBox(surface(night), radius));
            topBar.setBackgroundColor(surface(night));
            lockIcon.setImageDrawable(new LockIconDrawable(success(night)));
            originLabel.setTextColor(text(night));
            closeButton.setImageDrawable(new CloseIconDrawable(muted(night)));
            closeButton.setBackground(
                    rippleRounded(Color.TRANSPARENT, 0, 0, dp(activity, 20), ripple(night)));
            divider.setBackgroundColor(line(night));
            styleHorizontalProgressBar(progressBar, primary(night), line(night));
            webView.setBackgroundColor(canvas(night));
        }

        void applyWindowSize(Activity activity) {
            Window window = activity.getWindow();
            if (window == null) {
                return;
            }
            int[] screen = screenSizePx(activity);
            int modalHeight = computeModalHeightPx(screen[1]);
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            window.setGravity(Gravity.BOTTOM);
            window.setDimAmount(0.45f);
            window.setLayout(WindowManager.LayoutParams.MATCH_PARENT, modalHeight);
        }
    }

    /**
     * Wraps an isolated auth or approval WebView inside a non-collapsing rounded top-sheet modal
     * (MATCH_PARENT width, 92% screen height) with a native 48dp trusted origin bar and a 2dp
     * horizontal progress bar wired to WebChromeClient.onProgressChanged.
     */
    static TrustedWebModal attachTrustedWebModal(
            Activity activity, WebView webView, Uri target, boolean night) {
        activity.setFinishOnTouchOutside(false);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setClipToOutline(true);
        root.setOutlineProvider(ViewOutlineProvider.BACKGROUND);

        LinearLayout topBar = new LinearLayout(activity);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);
        topBar.setMinimumHeight(dp(activity, TRUSTED_TOP_BAR_HEIGHT_DP));
        topBar.setPaddingRelative(dp(activity, 14), 0, dp(activity, 4), 0);

        ImageView lockIcon = new ImageView(activity);
        lockIcon.setScaleType(ImageView.ScaleType.FIT_CENTER);
        lockIcon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        LinearLayout.LayoutParams lockLp =
                new LinearLayout.LayoutParams(dp(activity, 18), dp(activity, 18));
        topBar.addView(lockIcon, lockLp);

        TextView originLabel = new TextView(activity);
        originLabel.setText(formatTrustedOrigin(target));
        originLabel.setTextSize(14f);
        originLabel.setTypeface(sansSemibold());
        originLabel.setSingleLine(true);
        originLabel.setEllipsize(TextUtils.TruncateAt.END);
        originLabel.setIncludeFontPadding(false);
        originLabel.setAccessibilityHeading(true);
        LinearLayout.LayoutParams originLp = new LinearLayout.LayoutParams(0, -2, 1f);
        originLp.setMarginStart(dp(activity, 8));
        originLp.setMarginEnd(dp(activity, 6));
        topBar.addView(originLabel, originLp);

        ImageButton closeBtn = new ImageButton(activity);
        closeBtn.setContentDescription("关闭");
        closeBtn.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        closeBtn.setPadding(dp(activity, 14), dp(activity, 14), dp(activity, 14), dp(activity, 14));
        closeBtn.setFilterTouchesWhenObscured(true);
        closeBtn.setOnClickListener(v -> activity.finish());
        LinearLayout.LayoutParams closeLp =
                new LinearLayout.LayoutParams(
                        dp(activity, TRUSTED_TOP_BAR_HEIGHT_DP),
                        dp(activity, TRUSTED_TOP_BAR_HEIGHT_DP));
        topBar.addView(closeBtn, closeLp);

        root.addView(
                topBar,
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        dp(activity, TRUSTED_TOP_BAR_HEIGHT_DP)));

        FrameLayout progressSlot = new FrameLayout(activity);
        View divider = new View(activity);
        FrameLayout.LayoutParams divLp =
                new FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.MATCH_PARENT, Math.max(1, dp(activity, 1)));
        divLp.gravity = Gravity.BOTTOM;
        progressSlot.addView(divider, divLp);

        ProgressBar progressBar =
                new ProgressBar(activity, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(100);
        progressBar.setProgress(12);
        progressBar.setIndeterminate(false);
        progressSlot.addView(
                progressBar,
                new FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.MATCH_PARENT,
                        dp(activity, PROGRESS_BAR_HEIGHT_DP)));
        root.addView(
                progressSlot,
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        dp(activity, PROGRESS_BAR_HEIGHT_DP)));

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onProgressChanged(WebView view, int newProgress) {
                if (newProgress >= 100) {
                    progressBar.setProgress(100);
                    progressBar.setVisibility(View.INVISIBLE);
                } else {
                    progressBar.setVisibility(View.VISIBLE);
                    progressBar.setProgress(Math.max(10, newProgress));
                }
            }
        });
        root.addView(
                webView,
                new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        TrustedWebModal modal =
                new TrustedWebModal(
                        root, topBar, lockIcon, originLabel, closeBtn, progressBar, divider, webView);
        modal.applyTheme(activity, night);
        activity.setContentView(root);
        modal.applyWindowSize(activity);
        return modal;
    }

    private static void styleHorizontalProgressBar(
            ProgressBar bar, int progressColor, int trackColor) {
        ColorDrawable track = new ColorDrawable(trackColor);
        ClipDrawable fill =
                new ClipDrawable(
                        new ColorDrawable(progressColor), Gravity.START, ClipDrawable.HORIZONTAL);
        LayerDrawable layers = new LayerDrawable(new Drawable[] {track, fill});
        layers.setId(0, android.R.id.background);
        layers.setId(1, android.R.id.progress);
        bar.setProgressDrawable(layers);
    }

    static final class LockIconDrawable extends Drawable {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);

        LockIconDrawable(int color) {
            paint.setColor(color);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeCap(Paint.Cap.ROUND);
            paint.setStrokeJoin(Paint.Join.ROUND);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            float w = b.width();
            float h = b.height();
            if (w <= 0 || h <= 0) {
                return;
            }
            float s = Math.min(w, h);
            float ox = b.left + (w - s) * 0.5f;
            float oy = b.top + (h - s) * 0.5f;
            paint.setStrokeWidth(Math.max(1.5f, s * 0.105f));

            RectF shackle =
                    new RectF(
                            ox + s * 0.30f,
                            oy + s * 0.14f,
                            ox + s * 0.70f,
                            oy + s * 0.54f);
            canvas.drawArc(shackle, 180f, 180f, false, paint);
            canvas.drawLine(ox + s * 0.30f, oy + s * 0.34f, ox + s * 0.30f, oy + s * 0.45f, paint);
            canvas.drawLine(ox + s * 0.70f, oy + s * 0.34f, ox + s * 0.70f, oy + s * 0.45f, paint);

            RectF body =
                    new RectF(
                            ox + s * 0.19f,
                            oy + s * 0.45f,
                            ox + s * 0.81f,
                            oy + s * 0.88f);
            float r = s * 0.11f;
            canvas.drawRoundRect(body, r, r, paint);

            Paint dot = new Paint(paint);
            dot.setStyle(Paint.Style.FILL);
            canvas.drawCircle(ox + s * 0.50f, oy + s * 0.66f, Math.max(1.5f, s * 0.065f), dot);
        }

        @Override
        public void setAlpha(int alpha) {
            paint.setAlpha(alpha);
        }

        @Override
        public void setColorFilter(ColorFilter colorFilter) {
            paint.setColorFilter(colorFilter);
        }

        @Override
        @SuppressWarnings("deprecation")
        public int getOpacity() {
            return PixelFormat.TRANSLUCENT;
        }
    }

    static final class CloseIconDrawable extends Drawable {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);

        CloseIconDrawable(int color) {
            paint.setColor(color);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeCap(Paint.Cap.ROUND);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            float w = b.width();
            float h = b.height();
            if (w <= 0 || h <= 0) {
                return;
            }
            float s = Math.min(w, h);
            float ox = b.left + (w - s) * 0.5f;
            float oy = b.top + (h - s) * 0.5f;
            float inset = s * 0.18f;
            paint.setStrokeWidth(Math.max(1.8f, s * 0.11f));
            canvas.drawLine(ox + inset, oy + inset, ox + s - inset, oy + s - inset, paint);
            canvas.drawLine(ox + s - inset, oy + inset, ox + inset, oy + s - inset, paint);
        }

        @Override
        public void setAlpha(int alpha) {
            paint.setAlpha(alpha);
        }

        @Override
        public void setColorFilter(ColorFilter colorFilter) {
            paint.setColorFilter(colorFilter);
        }

        @Override
        @SuppressWarnings("deprecation")
        public int getOpacity() {
            return PixelFormat.TRANSLUCENT;
        }
    }

    static final class WarningIconDrawable extends Drawable {
        private final Paint strokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);

        WarningIconDrawable(int color) {
            strokePaint.setColor(color);
            strokePaint.setStyle(Paint.Style.STROKE);
            strokePaint.setStrokeCap(Paint.Cap.ROUND);
            strokePaint.setStrokeJoin(Paint.Join.ROUND);
            fillPaint.setColor(color);
            fillPaint.setStyle(Paint.Style.FILL);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            float w = b.width();
            float h = b.height();
            if (w <= 0 || h <= 0) {
                return;
            }
            float s = Math.min(w, h);
            float ox = b.left + (w - s) * 0.5f;
            float oy = b.top + (h - s) * 0.5f;
            strokePaint.setStrokeWidth(Math.max(1.5f, s * 0.095f));

            Path tri = new Path();
            tri.moveTo(ox + s * 0.50f, oy + s * 0.14f);
            tri.lineTo(ox + s * 0.88f, oy + s * 0.84f);
            tri.lineTo(ox + s * 0.12f, oy + s * 0.84f);
            tri.close();
            canvas.drawPath(tri, strokePaint);
            canvas.drawLine(
                    ox + s * 0.50f, oy + s * 0.40f, ox + s * 0.50f, oy + s * 0.62f, strokePaint);
            canvas.drawCircle(
                    ox + s * 0.50f, oy + s * 0.73f, Math.max(1.4f, s * 0.055f), fillPaint);
        }

        @Override
        public void setAlpha(int alpha) {
            strokePaint.setAlpha(alpha);
            fillPaint.setAlpha(alpha);
        }

        @Override
        public void setColorFilter(ColorFilter colorFilter) {
            strokePaint.setColorFilter(colorFilter);
            fillPaint.setColorFilter(colorFilter);
        }

        @Override
        @SuppressWarnings("deprecation")
        public int getOpacity() {
            return PixelFormat.TRANSLUCENT;
        }
    }
}
