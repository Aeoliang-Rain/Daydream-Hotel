package org.daydream.nativeapp;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.function.Consumer;
import org.json.JSONArray;
import org.json.JSONObject;

/** Package-only first launch. No WebView, account services or remote content. */
final class NoticeGate {
    private final Activity activity;
    private final Consumer<String> next;
    private final String title, product, version, text, digest;
    private final JSONArray summary;
    private final Locale language;
    private final File file;
    private final Typeface body, strong, heading;
    private boolean night;
    private int ink, muted, accent, onAccent, paper, border;

    static final class Launch {
        private String key, receipt;
        private boolean once, full;
        String approvedNotice() { return receipt == null ? null : key; }
    }

    private final Launch launch;
    private boolean complete;

    static NoticeGate enter(Activity owner, Launch launch, Consumer<String> next) {
        try {
            NoticeGate gate = new NoticeGate(owner, launch, next);
            String key = gate.record(0);
            if (!key.equals(launch.key)) {
                launch.key = key;
                launch.once = launch.full = false;
                launch.receipt = null;
            }
            String saved = launch.receipt == null ? gate.saved() : launch.receipt;
            if (saved == null) {
                gate.display(launch.full);
                return gate;
            }
            gate.finish(saved);
            return null;
        } catch (Exception invalid) {
            boolean night = DaydreamUi.isNight(owner);
            DaydreamUi.applySystemBars(owner, night);
            LinearLayout panel = new LinearLayout(owner);
            panel.setGravity(Gravity.CENTER);
            panel.setOrientation(LinearLayout.VERTICAL);
            panel.setBackgroundColor(DaydreamUi.canvas(night));
            int pad = DaydreamUi.dp(owner, 24);
            panel.setPadding(pad, pad, pad, pad);
            TextView text = new TextView(owner);
            text.setText("无法核对随包声明，请重新安装完整的软件包。尚未连接酒店。");
            text.setTextColor(DaydreamUi.text(night));
            text.setTextSize(15f);
            text.setGravity(Gravity.CENTER);
            panel.addView(text);
            Button exit = new Button(owner);
            exit.setText("退出");
            exit.setAllCaps(false);
            exit.setMinHeight(DaydreamUi.dp(owner, 48));
            exit.setTextColor(DaydreamUi.onPrimary(night));
            exit.setBackground(
                    DaydreamUi.rippleRounded(
                            DaydreamUi.primary(night),
                            0,
                            0,
                            DaydreamUi.dp(owner, 10),
                            DaydreamUi.ripple(night)));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
            lp.topMargin = DaydreamUi.dp(owner, 16);
            exit.setPadding(pad, 0, pad, 0);
            exit.setOnClickListener(v -> owner.finish());
            panel.addView(exit, lp);
            owner.setContentView(panel);
            return null;
        }
    }

    static String resolveFontAsset(String[] assetFiles, String... prefixes) {
        if (assetFiles == null || prefixes == null) {
            return null;
        }
        for (String prefix : prefixes) {
            if (prefix == null || prefix.isEmpty()) {
                continue;
            }
            for (String name : assetFiles) {
                if (name != null && name.startsWith(prefix)) {
                    String lower = name.toLowerCase(Locale.ROOT);
                    if (lower.endsWith(".ttf") || lower.endsWith(".otf")) {
                        return name;
                    }
                }
            }
        }
        return null;
    }

    static String greetingForProduct(String product) {
        return DaydreamUi.noticeGreeting(product);
    }

    static boolean isPreviewVersion(String version) {
        return version != null && version.toLowerCase(Locale.ROOT).contains("preview");
    }

    private NoticeGate(Activity activity, Launch launch, Consumer<String> next) throws Exception {
        this.launch = launch;
        this.activity = activity;
        this.next = next;
        JSONObject notice;
        try (InputStream stream = activity.getAssets().open("notice.json")) {
            notice = new JSONObject(read(stream, 512 * 1024));
        }
        product = BuildConfig.PRODUCT;
        version = activity.getPackageManager().getPackageInfo(activity.getPackageName(), 0).versionName;
        title = notice.getString("title");
        language = Locale.forLanguageTag(notice.getString("language"));
        text = notice.getString("text");
        summary = notice.getJSONArray("summary");
        digest = notice.getString("digest");
        StringBuilder hash = new StringBuilder();
        for (byte b : MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8))) {
            hash.append(String.format(Locale.ROOT, "%02x", b & 255));
        }
        if (!digest.contentEquals(hash)
                || !product.equals(notice.getString("app"))
                || !version.equals(notice.getString("version"))
                || summary.length() < 3
                || text.contains("{{")
                || text.contains("}}")) {
            throw new IOException();
        }
        int position = 0;
        for (int i = 0; i < summary.length(); i++) {
            String phrase = summary.getString(i);
            int at = text.indexOf(phrase, position);
            if (phrase.isEmpty() || at < 0) {
                throw new IOException();
            }
            position = at + phrase.length();
        }
        file = new File(activity.getNoBackupFilesDir(), "preferences/application/" + product + "/notice");
        String[] assetFiles = listAssetsOnce();
        body = loadFont(assetFiles, 430, Typeface.DEFAULT, "NotoSansSC-VF-");
        strong = loadFont(assetFiles, 625, Typeface.DEFAULT, "NotoSansSC-VF-");
        heading = loadFont(assetFiles, 660, Typeface.SERIF, "NotoSerifSC-subset", "NotoSerifSC-VF-");
        applyPalette(DaydreamUi.isNight(activity));
    }

    boolean isComplete() {
        return complete;
    }

    boolean backToSummary() {
        if (complete || !launch.full) return false;
        display(false);
        return true;
    }

    void refreshTheme(boolean nextNight) {
        if (complete) {
            return;
        }
        applyPalette(nextNight);
        display(launch.full);
    }

    private void applyPalette(boolean isNight) {
        night = isNight;
        ink = DaydreamUi.text(night);
        muted = DaydreamUi.muted(night);
        accent = DaydreamUi.primary(night);
        onAccent = DaydreamUi.onPrimary(night);
        paper = DaydreamUi.surface(night);
        border = DaydreamUi.line(night);
    }

    private String[] listAssetsOnce() {
        try {
            return activity.getAssets().list("assets");
        } catch (IOException | RuntimeException ignored) {
            return null;
        }
    }

    private Typeface loadFont(
            String[] assetFiles, int weight, Typeface fallbackFamily, String... prefixes) {
        String match = resolveFontAsset(assetFiles, prefixes);
        if (match != null) {
            try {
                Typeface face =
                        new Typeface.Builder(activity.getAssets(), "assets/" + match)
                                .setFontVariationSettings("'wght' " + weight)
                                .setWeight(weight)
                                .build();
                if (face != null) {
                    return face;
                }
            } catch (RuntimeException ignored) {
                // Fall back to system sans/serif cleanly when bundled TTFs are absent or trimmed.
            }
        }
        try {
            return Typeface.create(fallbackFamily, weight, false);
        } catch (RuntimeException ignored) {
            return fallbackFamily;
        }
    }

    private static String read(InputStream stream, int limit) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int count;
        while ((count = stream.read(buffer)) != -1) {
            if (bytes.size() + count > limit) {
                throw new IOException();
            }
            bytes.write(buffer, 0, count);
        }
        return bytes.toString("UTF-8");
    }

    // Same compact five-field record and storage location as the native preferences service.
    private String record(long time) {
        return "{\"app\":\"" + product + "\",\"at\":" + time + ",\"digest\":\"" + digest
                + "\",\"status\":\"acknowledged\",\"version\":\"" + version + "\"}";
    }

    private String saved() {
        try (InputStream stream = new FileInputStream(file)) {
            String raw = read(stream, 256);
            long time = new JSONObject(raw).getLong("at");
            if (time > 0 && time <= System.currentTimeMillis() && raw.equals(record(time))) {
                return raw;
            }
        } catch (Exception absent) {
            /* Absent or stale local receipt: show the notice again. */
        }
        return null;
    }

    private void save(String receipt) throws IOException {
        File path = file.getParentFile();
        if (!path.isDirectory() && !path.mkdirs()) {
            throw new IOException();
        }
        File temp = File.createTempFile("notice-", ".tmp", path);
        try {
            try (FileOutputStream output = new FileOutputStream(temp)) {
                output.write(receipt.getBytes(StandardCharsets.UTF_8));
                output.getFD().sync();
            }
            Files.move(
                    temp.toPath(),
                    file.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } finally {
            temp.delete();
        }
    }

    private void finish(String receipt) {
        if (complete || activity.isFinishing() || activity.isDestroyed()) {
            return;
        }
        complete = true;
        launch.receipt = receipt;
        next.accept(receipt);
    }

    private int dp(int value) {
        return DaydreamUi.dp(activity, value);
    }

    private TextView line(String value, float sizeSp) {
        TextView view = new TextView(activity);
        view.setTextLocale(language);
        view.setText(value);
        view.setTextSize(sizeSp);
        view.setIncludeFontPadding(false);
        view.setTextColor(ink);
        view.setTypeface(body);
        view.setLineSpacing(dp(2), 1f);
        view.setPadding(0, dp(3), 0, dp(3));
        return view;
    }

    private Button subtleAction(String label, View.OnClickListener listener) {
        Button button = new Button(activity);
        button.setTextLocale(language);
        button.setText(label);
        button.setTextSize(13.5f);
        button.setIncludeFontPadding(false);
        button.setTypeface(strong);
        button.setAllCaps(false);
        button.setMinHeight(dp(44));
        button.setMinimumHeight(dp(44));
        button.setPadding(dp(10), dp(6), dp(10), dp(6));
        button.setTextColor(accent);
        button.setStateListAnimator(null);
        button.setBackground(
                DaydreamUi.rippleRounded(
                        DaydreamUi.canvas(night),
                        border,
                        Math.max(1, dp(1)),
                        dp(8),
                        DaydreamUi.ripple(night)));
        button.setOnClickListener(listener);
        return button;
    }

    private Button action(String label, boolean primary, View.OnClickListener listener) {
        Button button = new Button(activity);
        button.setTextLocale(language);
        button.setText(label);
        button.setTextSize(primary ? 15.5f : 14.5f);
        button.setIncludeFontPadding(false);
        button.setTypeface(strong);
        button.setAllCaps(false);
        int height = dp(primary ? 48 : 44);
        button.setMinHeight(height);
        button.setMinimumHeight(height);
        button.setPadding(dp(12), dp(8), dp(12), dp(8));
        button.setTextColor(primary ? onAccent : muted);
        button.setStateListAnimator(null);
        button.setBackground(
                DaydreamUi.rippleRounded(
                        primary ? accent : paper,
                        primary ? 0 : DaydreamUi.stroke(night),
                        primary ? 0 : Math.max(1, dp(1)),
                        dp(10),
                        DaydreamUi.ripple(night)));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(primary ? 6 : 8);
        button.setLayoutParams(params);
        button.setOnClickListener(listener);
        return button;
    }

    @SuppressWarnings("deprecation")
    private static void applyLegacyPadding(View v, WindowInsets insets, int margin, int vPad) {
        v.setPadding(
                margin + insets.getSystemWindowInsetLeft(),
                vPad + insets.getSystemWindowInsetTop(),
                margin + insets.getSystemWindowInsetRight(),
                vPad + insets.getSystemWindowInsetBottom());
    }

    private void display(boolean full) {
        launch.full = full;
        DaydreamUi.applySystemBars(activity, night);

        ScrollView page = new ScrollView(activity);
        page.setFillViewport(true);
        page.setClipToPadding(false);
        int vPad = dp(10);
        int initial = Math.max(dp(12), (activity.getResources().getDisplayMetrics().widthPixels - dp(600)) / 2);
        page.setPadding(initial, vPad, initial, vPad);
        page.setBackground(
                new GradientDrawable(
                        GradientDrawable.Orientation.TL_BR,
                        night
                                ? new int[] {0xFF181E38, 0xFF1E284C, 0xFF232642}
                                : new int[] {0xFFE2EEFF, 0xFFF7F9FC, 0xFFFFF4E0}));
        page.setOnApplyWindowInsetsListener((v, insets) -> {
            int width = activity.getResources().getDisplayMetrics().widthPixels;
            int margin = Math.max(dp(12), (width - dp(600)) / 2);
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets safe =
                        insets.getInsets(
                                WindowInsets.Type.systemBars()
                                        | WindowInsets.Type.displayCutout());
                v.setPadding(
                        margin + safe.left,
                        vPad + safe.top,
                        margin + safe.right,
                        vPad + safe.bottom);
            } else {
                applyLegacyPadding(v, insets, margin, vPad);
            }
            return insets;
        });

        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(16));
        card.setBackground(DaydreamUi.roundedBox(paper, border, Math.max(1, dp(1)), dp(16)));
        page.addView(card, new ScrollView.LayoutParams(-1, -2));

        LinearLayout brand = new LinearLayout(activity);
        brand.setGravity(Gravity.CENTER_VERTICAL);
        ImageView whale = new ImageView(activity);
        whale.setImageResource(activity.getApplicationInfo().icon);
        whale.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        brand.addView(whale, dp(36), dp(36));
        TextView name = line(title, 18f);
        name.setTypeface(heading);
        name.setPadding(dp(10), 0, 0, 0);
        brand.addView(name);
        if (isPreviewVersion(version)) {
            TextView badge = new TextView(activity);
            badge.setText("Preview");
            badge.setTextSize(12f);
            badge.setTypeface(strong);
            badge.setTextColor(DaydreamUi.primary(night));
            badge.setPadding(dp(8), dp(2), dp(8), dp(2));
            badge.setBackground(
                    DaydreamUi.roundedBox(
                            DaydreamUi.tint(night),
                            DaydreamUi.line(night),
                            Math.max(1, dp(1)),
                            dp(999)));
            LinearLayout.LayoutParams badgeLp = new LinearLayout.LayoutParams(-2, -2);
            badgeLp.setMarginStart(dp(8));
            brand.addView(badge, badgeLp);
        }
        card.addView(brand);

        TextView lead = line(full ? "首次使用声明与客户端隐私说明" : greetingForProduct(product), 20f);
        lead.setTypeface(strong);
        lead.setAccessibilityHeading(true);
        lead.setPadding(0, dp(10), 0, dp(4));
        card.addView(lead);

        if (full) {
            TextView article = line(text, 14.5f);
            article.setTextIsSelectable(true);
            card.addView(article);
        } else {
            for (int i = 0; i < summary.length(); i++) {
                TextView row = line(summary.optString(i), 14.5f);
                if (i == 1) {
                    row.setTypeface(strong);
                }
                card.addView(row);
            }
        }

        // Side-by-side subtle horizontal buttons keep the primary CTA visible above the fold.
        LinearLayout docActions = new LinearLayout(activity);
        docActions.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams docRowLp = new LinearLayout.LayoutParams(-1, -2);
        docRowLp.topMargin = dp(8);
        docActions.setLayoutParams(docRowLp);

        Button toggleFull =
                subtleAction(full ? "返回摘要" : "阅读完整声明及隐私说明", v -> display(!full));
        LinearLayout.LayoutParams toggleLp = new LinearLayout.LayoutParams(0, -2, 1.45f);
        toggleLp.setMarginEnd(dp(8));
        docActions.addView(toggleFull, toggleLp);

        TextView status = line("", 13.5f);
        status.setTextColor(muted);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        status.setVisibility(View.GONE);

        Button copyFull = subtleAction("复制全文", v -> {
            try {
                ClipboardManager manager = activity.getSystemService(ClipboardManager.class);
                manager.setPrimaryClip(ClipData.newPlainText("首次使用声明", text));
                status.setText("已复制全文，可粘贴到本机文档保存。");
            } catch (RuntimeException denied) {
                status.setText("系统未允许应用直接复制。请打开全文，长按文字并选择「复制」。");
            }
            status.setVisibility(View.VISIBLE);
        });
        LinearLayout.LayoutParams copyLp = new LinearLayout.LayoutParams(0, -2, 0.85f);
        docActions.addView(copyFull, copyLp);
        card.addView(docActions);
        card.addView(status);

        TextView disclaimer = line("继续仅表示知悉，酒店和梦境的协议及授权另行选择。", 13f);
        disclaimer.setTextColor(muted);
        disclaimer.setPadding(0, dp(6), 0, dp(2));
        card.addView(disclaimer);

        CheckBox option = new CheckBox(activity);
        option.setMinHeight(dp(48));
        option.setMinimumHeight(dp(48));
        option.setTypeface(body);
        option.setTextLocale(language);
        option.setTextColor(ink);
        option.setTextSize(14.5f);
        option.setIncludeFontPadding(false);
        option.setText("仅本次知悉，不保存记录");
        option.setChecked(launch.once);
        option.setButtonTintList(ColorStateList.valueOf(accent));
        option.setOnCheckedChangeListener((v, value) -> launch.once = value);
        card.addView(option);

        card.addView(action("我已知悉，继续", true, v -> {
            String receipt = record(System.currentTimeMillis());
            if (!launch.once) {
                try {
                    save(receipt);
                } catch (IOException error) {
                    status.setText("未能保存知悉记录。请重试或选择仅本次知悉。");
                    status.setVisibility(View.VISIBLE);
                    page.post(() -> status.requestRectangleOnScreen(
                            new android.graphics.Rect(0, 0, status.getWidth(), status.getHeight())));
                    return;
                }
            }
            finish(receipt);
        }));
        card.addView(action("退出", false, v -> activity.finish()));

        activity.setContentView(page);
        page.requestApplyInsets();
        DaydreamUi.applySystemBars(activity, night);
    }
}
