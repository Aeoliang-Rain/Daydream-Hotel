package org.daydream.nativeapp;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.content.res.ColorStateList;
import android.view.Gravity;
import android.view.View;
import android.widget.*;
import java.io.*;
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
    private final boolean night;
    private final int ink, accent, paper;
    static final class Launch {
        private String key, receipt;
        private boolean once, full;
    }
    private final Launch launch;
    private boolean complete;

    static void enter(Activity owner, Launch launch, Consumer<String> next) {
        try {
            NoticeGate gate = new NoticeGate(owner, launch, next);
            String key = gate.record(0);
            if (!key.equals(launch.key)) {
                launch.key = key;
                launch.once = launch.full = false;
                launch.receipt = null;
            }
            String saved = launch.receipt == null ? gate.saved() : launch.receipt;
            if (saved == null) gate.display(launch.full);
            else gate.finish(saved);
        } catch (Exception invalid) {
            LinearLayout panel = new LinearLayout(owner);
            panel.setGravity(Gravity.CENTER);
            panel.setOrientation(LinearLayout.VERTICAL);
            TextView text = new TextView(owner);
            text.setText("无法核对随包声明，请重新安装完整的软件包。尚未连接酒店。");
            panel.addView(text);
            Button exit = new Button(owner);
            exit.setText("退出");
            exit.setOnClickListener(v -> owner.finish());
            panel.addView(exit);
            owner.setContentView(panel);
        }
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
        for (byte b : MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)))
            hash.append(String.format(Locale.ROOT, "%02x", b & 255));
        if (!digest.contentEquals(hash) || !product.equals(notice.getString("app"))
                || !version.equals(notice.getString("version")) || summary.length() < 3
                || text.contains("{{") || text.contains("}}")) throw new IOException();
        int position = 0;
        for (int i = 0; i < summary.length(); i++) {
            String phrase = summary.getString(i);
            int at = text.indexOf(phrase, position);
            if (phrase.isEmpty() || at < 0) throw new IOException();
            position = at + phrase.length();
        }
        file = new File(activity.getNoBackupFilesDir(), "preferences/application/" + product + "/notice");
        body = font("NotoSansSC-VF-", 430);
        strong = font("NotoSansSC-VF-", 625);
        heading = font("NotoSerifSC-VF-", 660);
        night = (activity.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                == Configuration.UI_MODE_NIGHT_YES;
        ink = night ? 0xfff0f5ff : 0xff1b355e;
        accent = night ? 0xffbbd8ff : 0xff22599c;
        paper = night ? 0xff162440 : 0xffffffff;
    }

    private Typeface font(String prefix, int weight) throws IOException {
        for (String name : activity.getAssets().list("assets"))
            if (name.startsWith(prefix) && name.endsWith(".ttf")) {
                Typeface face = new Typeface.Builder(activity.getAssets(), "assets/" + name)
                        .setFontVariationSettings("'wght' " + weight).setWeight(weight).build();
                if (face != null) return face;
            }
        throw new IOException();
    }
    private static String read(InputStream stream, int limit) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int count;
        while ((count = stream.read(buffer)) != -1) {
            if (bytes.size() + count > limit) throw new IOException();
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
            if (time > 0 && time <= System.currentTimeMillis() && raw.equals(record(time))) return raw;
        } catch (Exception absent) { /* Absent or stale local receipt: show the notice again. */ }
        return null;
    }
    private void save(String receipt) throws IOException {
        File path = file.getParentFile();
        if (!path.isDirectory() && !path.mkdirs()) throw new IOException();
        File temp = File.createTempFile("notice-", ".tmp", path);
        try {
            try (FileOutputStream output = new FileOutputStream(temp)) {
                output.write(receipt.getBytes(StandardCharsets.UTF_8));
                output.getFD().sync();
            }
            Files.move(temp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } finally { temp.delete(); }
    }
    private void finish(String receipt) {
        if (complete || activity.isFinishing() || activity.isDestroyed()) return;
        complete = true;
        launch.receipt = receipt;
        next.accept(receipt);
    }
    private int dp(int value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }
    private TextView line(String value, int size) {
        TextView view = new TextView(activity);
        view.setTextLocale(language);
        view.setText(value);
        view.setTextSize(size);
        view.setIncludeFontPadding(false);
        view.setTextColor(ink);
        view.setTypeface(body);
        view.setLineSpacing(dp(3), 1f);
        view.setPadding(0, dp(6), 0, dp(6));
        return view;
    }
    private Button action(String label, boolean primary, View.OnClickListener listener) {
        Button button = new Button(activity);
        button.setTextLocale(language);
        button.setText(label);
        button.setTextSize(16);
        button.setIncludeFontPadding(false);
        button.setTypeface(strong);
        button.setAllCaps(false);
        button.setMinHeight(dp(50));
        button.setPadding(dp(8), dp(8), dp(8), dp(8));
        button.setTextColor(primary ? paper : accent);
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(primary ? accent : paper);
        shape.setCornerRadius(dp(10));
        if (!primary) shape.setStroke(dp(1), night ? 0xff4b6389 : 0xffccd9ef);
        button.setBackground(new RippleDrawable(ColorStateList.valueOf(0x556ca0d7), shape, null));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(10);
        button.setLayoutParams(params);
        button.setOnClickListener(listener);
        return button;
    }
    @SuppressWarnings("deprecation")
    private void display(boolean full) {
        launch.full = full;
        ScrollView page = new ScrollView(activity);
        page.setFillViewport(true);
        int initial = Math.max(dp(14), (activity.getResources().getDisplayMetrics().widthPixels - dp(630))/2);
        page.setPadding(initial, dp(16), initial, dp(16));
        page.setBackground(new GradientDrawable(GradientDrawable.Orientation.TL_BR,
                night ? new int[]{0xff101e35,0xff203258,0xff232642}
                        : new int[]{0xffcfe6ff,0xfff5f8ff,0xffffefd6}));
        page.setOnApplyWindowInsetsListener((v,insets) -> {
            int width = activity.getResources().getDisplayMetrics().widthPixels;
            int margin = Math.max(dp(14), (width - dp(630))/2);
            v.setPadding(margin+insets.getSystemWindowInsetLeft(),dp(16)+insets.getSystemWindowInsetTop(),
                    margin+insets.getSystemWindowInsetRight(),dp(16)+insets.getSystemWindowInsetBottom());
            return insets;
        });
        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(20), dp(20), dp(20), dp(24));
        GradientDrawable surface = new GradientDrawable();
        surface.setColor(paper);
        surface.setCornerRadius(dp(22));
        card.setBackground(surface);
        page.addView(card, new ScrollView.LayoutParams(-1, -2));
        LinearLayout brand = new LinearLayout(activity);
        brand.setGravity(Gravity.CENTER_VERTICAL);
        ImageView whale = new ImageView(activity);
        whale.setImageResource(activity.getApplicationInfo().icon);
        whale.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        brand.addView(whale, dp(44), dp(44));
        TextView name = line(title, 19);
        name.setTypeface(heading);
        name.setPadding(dp(12),0,0,0);
        brand.addView(name);
        card.addView(brand);
        TextView lead = line(full ? "首次使用声明与客户端隐私说明" : "初次见面，旅者", 23);
        lead.setTypeface(strong);
        lead.setAccessibilityHeading(true);
        lead.setPadding(0,dp(18),0,dp(6));
        card.addView(lead);
        if (full) {
            TextView article = line(text, 16);
            article.setTextIsSelectable(true);
            card.addView(article);
        } else {
            for (int i=0;i<summary.length();i++) {
                TextView row = line(summary.optString(i),16);
                if (i == 1) row.setTypeface(strong);
                card.addView(row);
            }
        }
        card.addView(action(full ? "返回摘要" : "阅读完整声明及隐私说明", false, v -> display(!full)));
        TextView status = line("",15);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        status.setVisibility(View.GONE);
        card.addView(action("复制全文", false, v -> {
            try {
                ClipboardManager manager = activity.getSystemService(ClipboardManager.class);
                manager.setPrimaryClip(ClipData.newPlainText("首次使用声明", text));
                status.setText("已复制全文，可粘贴到本机文档保存。");
            } catch (RuntimeException denied) {
                status.setText("系统未允许应用直接复制。请打开全文，长按文字并选择「复制」。");
            }
            status.setVisibility(View.VISIBLE);
        }));
        card.addView(status);
        card.addView(line("继续仅表示知悉，酒店和梦境的协议及授权另行选择。",15));
        CheckBox option = new CheckBox(activity);
        option.setMinHeight(dp(48));
        option.setTypeface(body);
        option.setTextLocale(language);
        option.setTextColor(ink);
        option.setTextSize(16);
        option.setIncludeFontPadding(false);
        option.setText("仅本次知悉，不保存记录");
        option.setChecked(launch.once);
        option.setButtonTintList(ColorStateList.valueOf(accent));
        option.setOnCheckedChangeListener((v, value) -> launch.once = value);
        card.addView(option);
        card.addView(action("我已知悉，继续", true, v -> {
            String receipt = record(System.currentTimeMillis());
            if (!launch.once) {
                try { save(receipt); }
                catch (IOException error) {
                    status.setText("未能保存知悉记录。请重试或选择仅本次知悉。");
                    status.setVisibility(View.VISIBLE);
                    page.post(() -> status.requestRectangleOnScreen(new android.graphics.Rect(0,0,status.getWidth(),status.getHeight())));
                    return;
                }
            }
            finish(receipt);
        }));
        card.addView(action("退出", false, v -> activity.finish()));
        activity.setContentView(page);
    }
}
