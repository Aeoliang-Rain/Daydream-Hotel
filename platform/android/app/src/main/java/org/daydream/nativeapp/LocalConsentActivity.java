package org.daydream.nativeapp;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.text.Editable;
import android.text.InputType;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.style.ForegroundColorSpan;
import android.text.style.RelativeSizeSpan;
import android.view.Gravity;
import android.view.View;
import android.view.ViewOutlineProvider;
import android.view.Window;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Isolated native modal dialog for local privacy consent and local permission confirmation.
 * Runs in its own process (:localconsent) with FLAG_SECURE and zero WebView / JS bridge.
 *
 * Mode "read" (default): EXTRA_CHOICE 0 = cancel, 1 = 单次, 2 = 单运行, 3 = 永久（危险：不再问）.
 * Mode "login": RESULT_CANCELED = cancel/rollback,
 *               RESULT_OK + EXTRA_DECISION_JSON = structured { retention, localAllowed } JSON.
 */
public final class LocalConsentActivity extends Activity {
    public static final String EXTRA_TITLE = "title";
    public static final String EXTRA_SUMMARY = "summary";
    public static final String EXTRA_CHOICE = "choice";
    public static final String EXTRA_MODE = "mode";
    public static final String EXTRA_REQUEST_ID = "requestId";
    public static final String EXTRA_TIMEOUT_MS = "timeoutMs";
    public static final String EXTRA_PASSWORD = "password";
    public static final String EXTRA_REQUEST_JSON = "requestJson";
    public static final String EXTRA_DECISION_JSON = "decisionJson";

    static final int MIN_OPTION_ROW_HEIGHT_DP = 48;
    static final int CARD_CORNER_RADIUS_DP = 16;
    static final int FOOTER_BUTTON_GAP_DP = 12;
    static final float DIALOG_WIDTH_RATIO = 0.94f;
    static final float DIALOG_MAX_HEIGHT_RATIO = 0.88f;

    private static final Pattern UUID_WITH_SEP =
            Pattern.compile(
                    "\\s*[·•]\\s*[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\b");
    private static final Pattern BARE_UUID =
            Pattern.compile(
                    "\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\b");
    private static final Pattern URL_HOST_PATTERN =
            Pattern.compile("https?://([^/\\s]+)");

    private static final String[][] CLOUD_PERMS = new String[][] {
        {"cloudPrivacyRead", "云端隐私读取（高风险）"},
        {"payment", "付费与扣费（高风险）"},
        {"destructiveDelete", "不可逆删除（高风险）"},
        {"outboundSend", "代为对外发送（高风险）"},
        {"crossDreamDelegation", "跨梦境委托（高风险）"},
        {"studioPublish", "造梦空间发布与上架（高风险）"},
    };
    private static final String[][] NORMAL_LOCAL_PERMS = new String[][] {
        {"notifications", "通知"},
        {"backgroundRun", "后台运行"},
        {"foregroundCamera", "前台摄像"},
        {"foregroundMicrophone", "前台麦克风"},
        {"singleLocation", "单次粗略定位"},
        {"clipboardWrite", "写入剪贴板"},
    };
    private static final String[][] HIGH_RISK_LOCAL_PERMS = new String[][] {
        {"localPrivacyRead", "本地隐私读取"},
        {"backgroundCamera", "后台摄像"},
        {"backgroundMicrophone", "后台麦克风"},
        {"screenCapture", "屏幕采集"},
        {"continuousLocation", "前台连续粗略定位"},
        {"clipboardRead", "读取剪贴板"},
        {"lanAndLocalhost", "局域网与本机服务"},
        {"plaintextNetwork", "明文 HTTP/WS 网络"},
        {"outboundNetwork", "对外联网"},
        {"keyExport", "密钥导出"},
    };
    private static final String[][] RETENTION_FIELDS = new String[][] {
        {"rememberAccount", "记住账号"},
        {"retainLocalData", "保留本地数据与缓存"},
        {"keepLoggedIn", "保持登录状态"},
        {"autoLogin", "下次自动登录"},
        {"backgroundOnline", "允许后台保持在线"},
        {"retainDeviceKeys", "保留本机设备密钥"},
    };

    public static final String MODE_READ = "read";
    public static final String MODE_CONFIRM = "confirm";
    public static final String MODE_NETWORK = "network";
    public static final String MODE_LOGIN = "login";
    public static final String MODE_ROUTE = "route";
    public static final String MODE_MANAGE = "manage";
    public static final String MODE_PASSWORD_CREATE = "password_create";
    public static final String MODE_PASSWORD_UNLOCK = "password_unlock";

    private static final String PASSWORD_LOSS_WARNING =
            "密码仅用于本机派生密钥，平台无法找回；丢失密码将导致此存储对象数据永久丢失，且备份无法恢复。";

    private static final long DEFAULT_TIMEOUT_MS = 110_000L;
    private static final long MAX_TIMEOUT_MS = 120_000L;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private Runnable timeoutTask;
    private Runnable countdownTask;
    private long deadlineElapsedMs;
    private String requestId;
    private boolean loginMode;
    private boolean routeMode;
    private boolean confirmMode;
    private boolean networkMode;
    private boolean manageMode;
    private boolean passwordCreateMode;
    private boolean passwordUnlockMode;
    private boolean fixedHeightDialog;
    private EditText primaryPasswordField;
    private EditText confirmPasswordField;
    private Intent passwordResult;
    private TextView countdownBadge;
    private Button primarySubmitButton;
    private Button secondaryDangerButton;
    private boolean night;
    private boolean finished;

    static final class ContextSummary {
        final String productName;
        final String hotelHost;
        final String travelerName;
        final List<String> notes;

        ContextSummary(
                String productName, String hotelHost, String travelerName, List<String> notes) {
            this.productName = productName;
            this.hotelHost = hotelHost;
            this.travelerName = travelerName;
            this.notes = notes;
        }
    }

    private static final class BoundedScrollView extends ScrollView {
        private final int maxHeightPx;

        BoundedScrollView(Context context, int maxHeightPx) {
            super(context);
            this.maxHeightPx = maxHeightPx;
        }

        @Override
        protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
            int mode = MeasureSpec.getMode(heightMeasureSpec);
            int size = MeasureSpec.getSize(heightMeasureSpec);
            int bounded =
                    (mode == MeasureSpec.UNSPECIFIED || size > maxHeightPx)
                            ? MeasureSpec.makeMeasureSpec(maxHeightPx, MeasureSpec.AT_MOST)
                            : heightMeasureSpec;
            super.onMeasure(widthMeasureSpec, bounded);
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        night = DaydreamUi.isNight(this);
        super.onCreate(savedInstanceState);
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
        getWindow().setDimAmount(0.45f);
        setFinishOnTouchOutside(false);

        Intent incoming = getIntent();
        String mode = incoming != null ? incoming.getStringExtra(EXTRA_MODE) : null;
        loginMode = MODE_LOGIN.equals(mode);
        routeMode = MODE_ROUTE.equals(mode);
        confirmMode = MODE_CONFIRM.equals(mode);
        networkMode = MODE_NETWORK.equals(mode);
        manageMode = MODE_MANAGE.equals(mode);
        passwordCreateMode = MODE_PASSWORD_CREATE.equals(mode);
        passwordUnlockMode = MODE_PASSWORD_UNLOCK.equals(mode);
        requestId = incoming != null ? incoming.getStringExtra(EXTRA_REQUEST_ID) : null;

        int cancelChoice = (loginMode || manageMode || routeMode) ? -1 : 0;
        setResult(RESULT_CANCELED, buildResultIntent(cancelChoice));

        if (savedInstanceState != null) {
            finish();
            return;
        }

        long timeoutMs = incoming != null
                ? incoming.getLongExtra(EXTRA_TIMEOUT_MS, DEFAULT_TIMEOUT_MS)
                : DEFAULT_TIMEOUT_MS;
        timeoutMs = Math.max(1_000L, Math.min(timeoutMs, MAX_TIMEOUT_MS));
        deadlineElapsedMs = SystemClock.elapsedRealtime() + timeoutMs;

        String rawTitle = incoming != null ? incoming.getStringExtra(EXTRA_TITLE) : null;
        String summaryText = incoming != null ? incoming.getStringExtra(EXTRA_SUMMARY) : null;
        if (summaryText == null) {
            summaryText = "";
        }

        JSONObject reqObj = null;
        String productSlug = BuildConfig.PRODUCT;
        if (loginMode || manageMode || routeMode) {
            String requestJson = incoming != null ? incoming.getStringExtra(EXTRA_REQUEST_JSON) : null;
            reqObj = parseJsonObject(requestJson);
            if (reqObj == null) {
                finishWithResult(RESULT_CANCELED, -1);
                return;
            }
            String reqProduct = reqObj.optString("product", "");
            if (!reqProduct.isEmpty()) {
                productSlug = reqProduct;
            }
        }
        String productName = productDisplayName(productSlug);

        String titleText = formatDialogTitle(rawTitle, productName);
        String trustPill = resolveTrustPill();

        int[] screen = DaydreamUi.screenSizePx(this);
        int maxCardHeight = Math.max(dp(360), Math.round(screen[1] * DIALOG_MAX_HEIGHT_RATIO));
        int maxScrollHeight = Math.max(dp(180), maxCardHeight - dp(210));
        fixedHeightDialog = loginMode;

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setClipToOutline(true);
        card.setOutlineProvider(ViewOutlineProvider.BACKGROUND);
        card.setBackground(
                DaydreamUi.roundedBox(
                        DaydreamUi.canvas(night),
                        DaydreamUi.line(night),
                        Math.max(1, dp(1)),
                        dp(CARD_CORNER_RADIUS_DP)));

        // Brand Header Bar (icon + product eyebrow + title + live countdown pill)
        card.addView(buildHeaderBar(productName, trustPill, titleText));
        card.addView(buildDivider());

        ScrollView scroll =
                fixedHeightDialog
                        ? new ScrollView(this)
                        : new BoundedScrollView(this, maxScrollHeight);
        scroll.setFillViewport(false);
        LinearLayout bodyBox = new LinearLayout(this);
        bodyBox.setOrientation(LinearLayout.VERTICAL);
        int bodyPad = dp(14);
        bodyBox.setPadding(bodyPad, dp(12), bodyPad, dp(14));
        scroll.addView(bodyBox, new ScrollView.LayoutParams(-1, -2));

        LinearLayout footer = new LinearLayout(this);
        footer.setOrientation(LinearLayout.VERTICAL);
        footer.setBackgroundColor(DaydreamUi.surface(night));
        footer.setPadding(dp(14), dp(12), dp(14), dp(14));

        if (passwordCreateMode || passwordUnlockMode) {
            buildPasswordContent(bodyBox, footer, sanitizeSummary(summaryText, productSlug));
        } else if (routeMode) {
            buildRouteContent(bodyBox, footer, reqObj);
        } else if (loginMode) {
            buildLoginContent(bodyBox, footer, reqObj, summaryText, productSlug);
        } else if (manageMode) {
            buildManageContent(bodyBox, footer, reqObj, productSlug);
        } else {
            // Network summaries contain an exact address. Removing UUIDs from
            // its path could change what the user is asked to approve.
            buildReadContent(bodyBox, footer, networkMode ? summaryText : sanitizeSummary(summaryText, productSlug));
        }

        LinearLayout.LayoutParams scrollLp =
                fixedHeightDialog
                        ? new LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f)
                        : new LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams.MATCH_PARENT,
                                LinearLayout.LayoutParams.WRAP_CONTENT);
        card.addView(scroll, scrollLp);
        card.addView(buildDivider());
        card.addView(footer, new LinearLayout.LayoutParams(-1, -2));

        setContentView(card);
        applyDialogWindowMetrics();

        startCountdownTimer();
        timeoutTask = () -> finishWithResult(RESULT_CANCELED, cancelChoice);
        handler.postDelayed(timeoutTask, timeoutMs);
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        applyDialogWindowMetrics();
    }

    private void applyDialogWindowMetrics() {
        Window window = getWindow();
        if (window == null) {
            return;
        }
        int[] screen = DaydreamUi.screenSizePx(this);
        int width = computeDialogWidthPx(screen[0], getResources().getDisplayMetrics().density);
        int height =
                fixedHeightDialog
                        ? Math.max(dp(420), Math.round(screen[1] * DIALOG_MAX_HEIGHT_RATIO))
                        : WindowManager.LayoutParams.WRAP_CONTENT;
        window.setGravity(Gravity.CENTER);
        window.setLayout(width, height);
    }

    private String formatDialogTitle(String rawTitle, String productName) {
        if (rawTitle != null && !rawTitle.trim().isEmpty()) {
            String cleaned = sanitizeSummary(rawTitle.trim(), BuildConfig.PRODUCT);
            if (cleaned.startsWith(productName + " · ")) {
                return cleaned.substring((productName + " · ").length());
            }
            if (cleaned.startsWith("白日梦酒店 · ")) {
                return cleaned.substring("白日梦酒店 · ".length());
            }
            return cleaned;
        }
        if (passwordCreateMode) {
            return "设置本机加密密码";
        }
        if (passwordUnlockMode) {
            return "输入本机加密密码解锁";
        }
        if (manageMode) {
            return "独立本机权限与隐私管理";
        }
        if (networkMode) return "确认梦境联网";
        return loginMode ? "本次登录的本机权限确认" : "即将读取本地隐私数据";
    }

    private String resolveTrustPill() {
        if (routeMode) {
            return "连接安全";
        }
        if (confirmMode) return "独立本人确认";
        if (networkMode) return "本机联网确认";
        if (loginMode) {
            return "第二段本机确认";
        }
        if (manageMode) {
            return "高一级受信界面";
        }
        if (passwordCreateMode || passwordUnlockMode) {
            return "本机密钥隔离保护";
        }
        return "本机隐私确认";
    }

    private View buildHeaderBar(String productName, String trustPill, String titleText) {
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setBackgroundColor(DaydreamUi.surface(night));
        header.setPadding(dp(14), dp(12), dp(14), dp(12));

        ImageView icon = new ImageView(this);
        icon.setImageResource(getApplicationInfo().icon);
        icon.setScaleType(ImageView.ScaleType.FIT_CENTER);
        icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        header.addView(icon, new LinearLayout.LayoutParams(dp(34), dp(34)));

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams titleColLp = new LinearLayout.LayoutParams(0, -2, 1f);
        titleColLp.setMarginStart(dp(10));
        titleColLp.setMarginEnd(dp(8));

        LinearLayout eyebrow = new LinearLayout(this);
        eyebrow.setOrientation(LinearLayout.HORIZONTAL);
        eyebrow.setGravity(Gravity.CENTER_VERTICAL);

        TextView productView = new TextView(this);
        productView.setText(productName);
        productView.setTextSize(12f);
        productView.setTypeface(DaydreamUi.sansSemibold());
        productView.setTextColor(DaydreamUi.muted(night));
        productView.setIncludeFontPadding(false);
        eyebrow.addView(productView);

        TextView trustBadge =
                createPill(trustPill, DaydreamUi.tint(night), DaydreamUi.line(night), DaydreamUi.primary(night));
        LinearLayout.LayoutParams badgeLp = new LinearLayout.LayoutParams(-2, -2);
        badgeLp.setMarginStart(dp(6));
        eyebrow.addView(trustBadge, badgeLp);
        titleCol.addView(eyebrow);

        TextView titleView = new TextView(this);
        titleView.setText(titleText);
        titleView.setTextSize(16.5f);
        titleView.setTypeface(DaydreamUi.sansSemibold());
        titleView.setTextColor(DaydreamUi.text(night));
        titleView.setIncludeFontPadding(false);
        titleView.setAccessibilityHeading(true);
        LinearLayout.LayoutParams tLp = new LinearLayout.LayoutParams(-1, -2);
        tLp.topMargin = dp(3);
        titleCol.addView(titleView, tLp);

        header.addView(titleCol, titleColLp);

        countdownBadge =
                createPill(
                        formatCountdown(remainingSeconds()),
                        DaydreamUi.canvas(night),
                        DaydreamUi.line(night),
                        DaydreamUi.muted(night));
        countdownBadge.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        header.addView(countdownBadge, new LinearLayout.LayoutParams(-2, -2));

        return header;
    }

    private void buildRouteContent(LinearLayout bodyBox, LinearLayout footer, JSONObject request) {
        String summary = request.optString("summary", "");
        if (summary.isEmpty()) {
            finishWithResult(RESULT_CANCELED, -1);
            return;
        }
        TextView body = new TextView(this);
        body.setText(summary);
        body.setTextSize(14f);
        body.setTextColor(DaydreamUi.text(night));
        body.setLineSpacing(dp(3), 1f);
        bodyBox.addView(body, new LinearLayout.LayoutParams(-1, -2));

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button cancel = createFooterButton("暂不信任", ButtonStyle.SECONDARY);
        cancel.setOnClickListener(v -> finishWithResult(RESULT_CANCELED, -1));
        LinearLayout.LayoutParams left = new LinearLayout.LayoutParams(0, -2, 1f);
        left.setMarginEnd(dp(FOOTER_BUTTON_GAP_DP));
        row.addView(cancel, left);

        Button confirm = createFooterButton("确认并继续", ButtonStyle.PRIMARY);
        primarySubmitButton = confirm;
        confirm.setOnClickListener(v -> finishWithLoginDecision("approve"));
        row.addView(confirm, new LinearLayout.LayoutParams(0, -2, 1f));
        footer.addView(row, new LinearLayout.LayoutParams(-1, -2));
    }

    private void buildLoginContent(
            LinearLayout bodyBox,
            LinearLayout footer,
            JSONObject reqObj,
            String fallbackSummary,
            String productSlug) {
        String rawSummary = reqObj.optString("summary", fallbackSummary);
        ContextSummary ctx = parseContextSummary(rawSummary, productSlug);
        String initialPreset = presetLabel(reqObj.optString("preset", "personal"));

        JSONObject initRetention = reqObj.optJSONObject("retention");
        if (initRetention == null) {
            initRetention = new JSONObject();
        }
        Set<String> initLocalAllowed = new LinkedHashSet<>();
        JSONArray localArr = reqObj.optJSONArray("localAllowed");
        if (localArr != null) {
            for (int i = 0; i < localArr.length(); i++) {
                String item = localArr.optString(i, "");
                if (!item.isEmpty()) {
                    initLocalAllowed.add(item);
                }
            }
        }
        List<String> cloudLabels = new ArrayList<>();
        JSONArray cloudArr = reqObj.optJSONArray("cloudAllowed");
        if (cloudArr != null) {
            for (int i = 0; i < cloudArr.length(); i++) {
                String wire = cloudArr.optString(i, "");
                if (!wire.isEmpty()) {
                    cloudLabels.add(cloudPermLabel(wire));
                }
            }
        }

        // Context summary card + read-only cloud permissions red-tinted pill section
        LinearLayout contextCard = new LinearLayout(this);
        contextCard.setOrientation(LinearLayout.VERTICAL);
        contextCard.setPadding(dp(12), dp(12), dp(12), dp(12));
        contextCard.setBackground(
                DaydreamUi.roundedBox(
                        DaydreamUi.surface(night),
                        DaydreamUi.line(night),
                        Math.max(1, dp(1)),
                        dp(12)));

        LinearLayout metaTop = new LinearLayout(this);
        metaTop.setOrientation(LinearLayout.HORIZONTAL);
        metaTop.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout identityCol = new LinearLayout(this);
        identityCol.setOrientation(LinearLayout.VERTICAL);
        if (!ctx.travelerName.isEmpty()) {
            TextView nickView = new TextView(this);
            nickView.setText("旅者：" + ctx.travelerName);
            nickView.setTextSize(14f);
            nickView.setTypeface(DaydreamUi.sansSemibold());
            nickView.setTextColor(DaydreamUi.text(night));
            nickView.setIncludeFontPadding(false);
            identityCol.addView(nickView);
        }
        if (!ctx.hotelHost.isEmpty()) {
            TextView hostView = new TextView(this);
            hostView.setText(ctx.hotelHost);
            hostView.setTextSize(12.5f);
            hostView.setTextColor(DaydreamUi.muted(night));
            hostView.setSingleLine(true);
            hostView.setEllipsize(TextUtils.TruncateAt.END);
            hostView.setIncludeFontPadding(false);
            LinearLayout.LayoutParams hLp = new LinearLayout.LayoutParams(-1, -2);
            if (!ctx.travelerName.isEmpty()) {
                hLp.topMargin = dp(2);
            }
            identityCol.addView(hostView, hLp);
        }
        if (ctx.travelerName.isEmpty() && ctx.hotelHost.isEmpty()) {
            TextView fallbackLine = new TextView(this);
            fallbackLine.setText(ctx.productName);
            fallbackLine.setTextSize(14f);
            fallbackLine.setTypeface(DaydreamUi.sansSemibold());
            fallbackLine.setTextColor(DaydreamUi.text(night));
            identityCol.addView(fallbackLine);
        }
        metaTop.addView(identityCol, new LinearLayout.LayoutParams(0, -2, 1f));

        TextView presetBadge =
                createPill(
                        "预设：" + initialPreset,
                        DaydreamUi.tint(night),
                        DaydreamUi.primary(night),
                        DaydreamUi.primary(night));
        presetBadge.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        LinearLayout.LayoutParams presetLp = new LinearLayout.LayoutParams(-2, -2);
        presetLp.setMarginStart(dp(8));
        metaTop.addView(presetBadge, presetLp);
        contextCard.addView(metaTop);

        // Read-only cloud permissions red-tinted pill section
        LinearLayout cloudSection = new LinearLayout(this);
        cloudSection.setOrientation(LinearLayout.VERTICAL);
        cloudSection.setPadding(dp(10), dp(8), dp(10), dp(8));
        cloudSection.setBackground(
                DaydreamUi.roundedBox(
                        DaydreamUi.dangerBg(night),
                        DaydreamUi.dangerLine(night),
                        Math.max(1, dp(1)),
                        dp(10)));
        LinearLayout.LayoutParams cloudSecLp = new LinearLayout.LayoutParams(-1, -2);
        cloudSecLp.topMargin = dp(10);

        TextView cloudTitle = new TextView(this);
        cloudTitle.setText("第一段云端已确认权限（只读，不可在此修改）");
        cloudTitle.setTextSize(12f);
        cloudTitle.setTypeface(DaydreamUi.sansSemibold());
        cloudTitle.setTextColor(DaydreamUi.danger(night));
        cloudTitle.setIncludeFontPadding(false);
        cloudSection.addView(cloudTitle);

        boolean hasCloudRisk = !cloudLabels.isEmpty();
        String cloudText = hasCloudRisk ? TextUtils.join("、", cloudLabels) : "无高风险云端权限（仅普通登录）";
        TextView cloudPill =
                createPill(
                        cloudText,
                        hasCloudRisk ? DaydreamUi.surface(night) : DaydreamUi.canvas(night),
                        hasCloudRisk ? DaydreamUi.danger(night) : DaydreamUi.dangerLine(night),
                        hasCloudRisk ? DaydreamUi.danger(night) : DaydreamUi.muted(night));
        cloudPill.setSingleLine(false);
        LinearLayout.LayoutParams cpLp = new LinearLayout.LayoutParams(-2, -2);
        cpLp.topMargin = dp(6);
        cloudSection.addView(cloudPill, cpLp);
        contextCard.addView(cloudSection, cloudSecLp);

        if (!ctx.notes.isEmpty()) {
            TextView noteView = new TextView(this);
            noteView.setText(TextUtils.join("\n", ctx.notes));
            noteView.setTextSize(12f);
            noteView.setTextColor(DaydreamUi.muted(night));
            noteView.setLineSpacing(dp(2), 1f);
            LinearLayout.LayoutParams nLp = new LinearLayout.LayoutParams(-1, -2);
            nLp.topMargin = dp(8);
            contextCard.addView(noteView, nLp);
        }
        bodyBox.addView(contextCard, new LinearLayout.LayoutParams(-1, -2));

        // Card 1: 账号保留方式
        GroupCard retentionCard =
                createGroupCard("账号保留方式", "修改任一项将自动切换为自定义", false, null);
        Map<String, CheckBox> retBoxes = new LinkedHashMap<>();
        for (String[] entry : RETENTION_FIELDS) {
            boolean checked = initRetention.optBoolean(entry[0], false);
            CheckBox cb = createOptionCheckBox(entry[1], null, checked, false);
            retBoxes.put(entry[0], cb);
            retentionCard.body.addView(cb);
        }
        bodyBox.addView(retentionCard.root, cardMarginParams());

        // Card 2: 普通本机 SDK 能力
        GroupCard normalCard =
                createGroupCard("普通本机 SDK 能力", "仅脚本预设默认开启，其余预设默认关闭", false, null);
        Map<String, CheckBox> permBoxes = new LinkedHashMap<>();
        for (String[] entry : NORMAL_LOCAL_PERMS) {
            boolean checked = initLocalAllowed.contains(entry[0]);
            CheckBox cb = createOptionCheckBox(entry[1], null, checked, false);
            permBoxes.put(entry[0], cb);
            normalCard.body.addView(cb);
        }
        bodyBox.addView(normalCard.root, cardMarginParams());

        // Card 3: 高风险本机权限 (red-bordered tinted danger header)
        TextView highCountBadge =
                createPill(
                        "已选 0 项",
                        DaydreamUi.surface(night),
                        DaydreamUi.dangerLine(night),
                        DaydreamUi.danger(night));
        GroupCard highCard =
                createGroupCard(
                        "高风险本机权限",
                        "所有预设默认关闭；开启后将免除对应高风险操作的应用内询问",
                        true,
                        highCountBadge);
        List<CheckBox> highBoxes = new ArrayList<>();
        for (String[] entry : HIGH_RISK_LOCAL_PERMS) {
            boolean checked = initLocalAllowed.contains(entry[0]);
            CheckBox cb = createOptionCheckBox(entry[1], null, checked, true);
            permBoxes.put(entry[0], cb);
            highBoxes.add(cb);
            highCard.body.addView(cb);
        }
        bodyBox.addView(highCard.root, cardMarginParams());

        // Security reminder strip
        TextView hint = new TextView(this);
        hint.setText("登录与二次验证、设备管理、授权管理与加强保护区永不可预选；本地确认不可扩大云端权限。");
        hint.setTextSize(12f);
        hint.setTextColor(DaydreamUi.muted(night));
        hint.setLineSpacing(dp(2), 1f);
        hint.setPadding(dp(10), dp(8), dp(10), dp(8));
        hint.setBackground(
                DaydreamUi.roundedBox(
                        DaydreamUi.surface(night),
                        DaydreamUi.line(night),
                        Math.max(1, dp(1)),
                        dp(8)));
        bodyBox.addView(hint, cardMarginParams());

        final JSONObject baselineRet = initRetention;
        final boolean[] syncing = new boolean[] {false};
        Runnable syncState = () -> {
            if (syncing[0]) {
                return;
            }
            syncing[0] = true;
            try {
                CheckBox rem = retBoxes.get("rememberAccount");
                CheckBox data = retBoxes.get("retainLocalData");
                CheckBox stay = retBoxes.get("keepLoggedIn");
                CheckBox auto = retBoxes.get("autoLogin");
                CheckBox bg = retBoxes.get("backgroundOnline");
                CheckBox keys = retBoxes.get("retainDeviceKeys");
                RetentionState st =
                        computeRetentionState(
                                rem != null && rem.isChecked(),
                                data != null && data.isChecked(),
                                stay != null && stay.isChecked(),
                                auto != null && auto.isChecked(),
                                bg != null && bg.isChecked(),
                                keys != null && keys.isChecked());
                applyCheckedAndEnabled(data, st.retainLocalData, st.retainLocalDataEnabled, false);
                applyCheckedAndEnabled(stay, st.keepLoggedIn, st.keepLoggedInEnabled, false);
                applyCheckedAndEnabled(auto, st.autoLogin, st.autoLoginEnabled, false);
                applyCheckedAndEnabled(bg, st.backgroundOnline, st.backgroundOnlineEnabled, false);
                applyCheckedAndEnabled(keys, st.retainDeviceKeys, st.retainDeviceKeysEnabled, false);
                if (rem != null) {
                    refreshOptionRowStyle(rem, false);
                }

                int highChecked = 0;
                for (CheckBox hcb : highBoxes) {
                    refreshOptionRowStyle(hcb, true);
                    if (hcb.isChecked()) {
                        highChecked++;
                    }
                }
                for (String[] entry : NORMAL_LOCAL_PERMS) {
                    CheckBox ncb = permBoxes.get(entry[0]);
                    if (ncb != null) {
                        refreshOptionRowStyle(ncb, false);
                    }
                }
                highCountBadge.setText("已选 " + highChecked + " 项");
                highCountBadge.setVisibility(highChecked > 0 ? View.VISIBLE : View.GONE);

                boolean unchanged = true;
                for (String[] entry : RETENTION_FIELDS) {
                    CheckBox cb = retBoxes.get(entry[0]);
                    if (cb != null && cb.isChecked() != baselineRet.optBoolean(entry[0], false)) {
                        unchanged = false;
                        break;
                    }
                }
                if (unchanged) {
                    for (Map.Entry<String, CheckBox> item : permBoxes.entrySet()) {
                        if (item.getValue().isChecked()
                                != initLocalAllowed.contains(item.getKey())) {
                            unchanged = false;
                            break;
                        }
                    }
                }
                presetBadge.setText("预设：" + (unchanged ? initialPreset : "自定义"));
            } finally {
                syncing[0] = false;
            }
        };
        for (CheckBox cb : retBoxes.values()) {
            cb.setOnCheckedChangeListener((buttonView, isChecked) -> syncState.run());
        }
        for (CheckBox cb : permBoxes.values()) {
            cb.setOnCheckedChangeListener((buttonView, isChecked) -> syncState.run());
        }
        syncState.run();

        // Sticky footer bar (12dp gap: outlined secondary 取消登录 + solid primary 确认继续)
        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);

        Button cancel = createFooterButton("取消登录", ButtonStyle.SECONDARY);
        cancel.setOnClickListener(v -> finishWithResult(RESULT_CANCELED, -1));
        LinearLayout.LayoutParams cancelLp = new LinearLayout.LayoutParams(0, -2, 1f);
        cancelLp.setMarginEnd(dp(FOOTER_BUTTON_GAP_DP));
        btnRow.addView(cancel, cancelLp);

        Button confirm = createFooterButton("确认继续", ButtonStyle.PRIMARY);
        primarySubmitButton = confirm;
        confirm.setOnClickListener(v -> {
            syncState.run();
            try {
                JSONObject retentionOut = new JSONObject();
                for (String[] entry : RETENTION_FIELDS) {
                    CheckBox cb = retBoxes.get(entry[0]);
                    retentionOut.put(entry[0], cb != null && cb.isChecked());
                }
                JSONArray permsOut = new JSONArray();
                for (Map.Entry<String, CheckBox> item : permBoxes.entrySet()) {
                    if (item.getValue().isChecked()) {
                        permsOut.put(item.getKey());
                    }
                }
                JSONObject decision = new JSONObject();
                decision.put("retention", retentionOut);
                decision.put("localAllowed", permsOut);
                finishWithLoginDecision(decision.toString());
            } catch (JSONException err) {
                finishWithResult(RESULT_CANCELED, -1);
            }
        });
        btnRow.addView(confirm, new LinearLayout.LayoutParams(0, -2, 1f));
        footer.addView(btnRow, new LinearLayout.LayoutParams(-1, -2));
    }

    private void buildManageContent(
            LinearLayout bodyBox, LinearLayout footer, JSONObject reqObj, String productSlug) {
        String rawSummary =
                reqObj.optString("summary", "当前会话本机权限与永久免提醒管理（高一级受信界面）");
        String cleanedSummary = sanitizeSummary(rawSummary, productSlug);
        String preset = presetLabel(reqObj.optString("preset", "personal"));

        LinearLayout summaryCard = new LinearLayout(this);
        summaryCard.setOrientation(LinearLayout.VERTICAL);
        summaryCard.setPadding(dp(12), dp(12), dp(12), dp(12));
        summaryCard.setBackground(
                DaydreamUi.roundedBox(
                        DaydreamUi.surface(night),
                        DaydreamUi.line(night),
                        Math.max(1, dp(1)),
                        dp(12)));

        LinearLayout topRow = new LinearLayout(this);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView scopeLabel = new TextView(this);
        scopeLabel.setText("仅限本次登录 · 撤销后立即生效");
        scopeLabel.setTextSize(13f);
        scopeLabel.setTypeface(DaydreamUi.sansSemibold());
        scopeLabel.setTextColor(DaydreamUi.text(night));
        topRow.addView(scopeLabel, new LinearLayout.LayoutParams(0, -2, 1f));

        TextView presetPill =
                createPill(
                        "预设：" + preset,
                        DaydreamUi.tint(night),
                        DaydreamUi.primary(night),
                        DaydreamUi.primary(night));
        topRow.addView(presetPill);
        summaryCard.addView(topRow);

        TextView sumView = new TextView(this);
        sumView.setText(cleanedSummary);
        sumView.setTextSize(12.5f);
        sumView.setTextColor(DaydreamUi.muted(night));
        sumView.setLineSpacing(dp(2), 1f);
        LinearLayout.LayoutParams sLp = new LinearLayout.LayoutParams(-1, -2);
        sLp.topMargin = dp(6);
        summaryCard.addView(sumView, sLp);
        bodyBox.addView(summaryCard, new LinearLayout.LayoutParams(-1, -2));

        Map<String, CheckBox> revokeBoxes = new LinkedHashMap<>();
        GroupCard activeCard =
                createGroupCard("本次登录已开启的本机权限", "勾选后提交即立即撤销对应本机预选权限", false, null);
        JSONArray activeArr = reqObj.optJSONArray("activeLocal");
        if (activeArr != null && activeArr.length() > 0) {
            for (int i = 0; i < activeArr.length(); i++) {
                String wire = activeArr.optString(i, "");
                if (wire.isEmpty()) {
                    continue;
                }
                boolean isHigh = isHighRiskLocalPerm(wire);
                CheckBox cb = createOptionCheckBox("撤销：" + localPermLabel(wire), null, false, isHigh);
                cb.setOnCheckedChangeListener((btn, checked) -> refreshOptionRowStyle(cb, isHigh));
                revokeBoxes.put(wire, cb);
                activeCard.body.addView(cb);
            }
        }
        if (revokeBoxes.isEmpty()) {
            activeCard.body.addView(createEmptyNote("当前没有已开启的本次登录本机预选权限。"));
        }
        bodyBox.addView(activeCard.root, cardMarginParams());

        Map<String, CheckBox> forgetBoxes = new LinkedHashMap<>();
        GroupCard prefCard =
                createGroupCard("本机永久免提醒偏好", "勾选后提交即清除永久免提醒并恢复读取提醒", true, null);
        String focusObj = reqObj.optString("focusObject", "");
        JSONArray prefArr = reqObj.optJSONArray("localPreferences");
        if (prefArr != null && prefArr.length() > 0) {
            for (int i = 0; i < prefArr.length(); i++) {
                JSONObject item = prefArr.optJSONObject(i);
                if (item == null) {
                    continue;
                }
                String obj = item.optString("object", "");
                if (obj.isEmpty()) {
                    continue;
                }
                String label = "清除永久：" + item.optString("label", obj);
                String purpose = item.optString("purpose", "");
                boolean checked = obj.equals(focusObj);
                CheckBox cb = createOptionCheckBox(label, purpose, checked, true);
                cb.setOnCheckedChangeListener((btn, isChecked) -> refreshOptionRowStyle(cb, true));
                forgetBoxes.put(obj, cb);
                prefCard.body.addView(cb);
            }
        }
        if (forgetBoxes.isEmpty()) {
            prefCard.body.addView(createEmptyNote("当前没有记住的本机永久免提醒偏好。"));
        }
        bodyBox.addView(prefCard.root, cardMarginParams());

        boolean hasItems = !revokeBoxes.isEmpty() || !forgetBoxes.isEmpty();

        // Danger red-outlined one-click revoke button
        Button revokeAll = createFooterButton("一键关闭全部本机", ButtonStyle.DANGER_OUTLINE);
        secondaryDangerButton = revokeAll;
        revokeAll.setEnabled(!revokeBoxes.isEmpty());
        revokeAll.setAlpha(revokeAll.isEnabled() ? 1f : 0.45f);
        revokeAll.setOnClickListener(v -> {
            try {
                JSONObject decision = new JSONObject();
                JSONArray permsOut = new JSONArray();
                permsOut.put("localPrivacy");
                permsOut.put("device");
                JSONArray forgetOut = new JSONArray();
                for (Map.Entry<String, CheckBox> item : forgetBoxes.entrySet()) {
                    if (item.getValue().isChecked()) {
                        forgetOut.put(item.getKey());
                    }
                }
                decision.put("revokePermissions", permsOut);
                decision.put("forgetLocalObjects", forgetOut);
                finishWithLoginDecision(decision.toString());
            } catch (JSONException err) {
                finishWithResult(RESULT_CANCELED, -1);
            }
        });
        LinearLayout.LayoutParams revokeLp = new LinearLayout.LayoutParams(-1, -2);
        revokeLp.bottomMargin = dp(10);
        footer.addView(revokeAll, revokeLp);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);

        Button cancel = createFooterButton("关闭", ButtonStyle.SECONDARY);
        cancel.setOnClickListener(v -> finishWithResult(RESULT_CANCELED, -1));
        LinearLayout.LayoutParams cancelLp = new LinearLayout.LayoutParams(0, -2, 1f);
        cancelLp.setMarginEnd(dp(FOOTER_BUTTON_GAP_DP));
        btnRow.addView(cancel, cancelLp);

        Button apply = createFooterButton("应用所选撤销", ButtonStyle.PRIMARY);
        primarySubmitButton = apply;
        apply.setEnabled(hasItems);
        apply.setAlpha(hasItems ? 1f : 0.45f);
        apply.setOnClickListener(v -> {
            try {
                JSONObject decision = new JSONObject();
                JSONArray permsOut = new JSONArray();
                for (Map.Entry<String, CheckBox> item : revokeBoxes.entrySet()) {
                    if (item.getValue().isChecked()) {
                        permsOut.put(item.getKey());
                    }
                }
                JSONArray forgetOut = new JSONArray();
                for (Map.Entry<String, CheckBox> item : forgetBoxes.entrySet()) {
                    if (item.getValue().isChecked()) {
                        forgetOut.put(item.getKey());
                    }
                }
                decision.put("revokePermissions", permsOut);
                decision.put("forgetLocalObjects", forgetOut);
                finishWithLoginDecision(decision.toString());
            } catch (JSONException err) {
                finishWithResult(RESULT_CANCELED, -1);
            }
        });
        btnRow.addView(apply, new LinearLayout.LayoutParams(0, -2, 1f));
        footer.addView(btnRow, new LinearLayout.LayoutParams(-1, -2));
    }

    private void buildReadContent(LinearLayout bodyBox, LinearLayout footer, String summaryText) {
        LinearLayout infoCard = new LinearLayout(this);
        infoCard.setOrientation(LinearLayout.VERTICAL);
        infoCard.setPadding(dp(14), dp(12), dp(14), dp(12));
        infoCard.setBackground(
                DaydreamUi.roundedBox(
                        DaydreamUi.surface(night),
                        DaydreamUi.line(night),
                        Math.max(1, dp(1)),
                        dp(12)));

        TextView body = new TextView(this);
        body.setText(summaryText);
        body.setTextSize(14f);
        body.setTextColor(DaydreamUi.text(night));
        body.setLineSpacing(dp(3), 1f);
        infoCard.addView(body);
        bodyBox.addView(infoCard, new LinearLayout.LayoutParams(-1, -2));

        LinearLayout primaryRow = new LinearLayout(this);
        primaryRow.setOrientation(LinearLayout.HORIZONTAL);

        Button cancel = createFooterButton("取消", ButtonStyle.SECONDARY);
        cancel.setOnClickListener(v -> finishWithChoice(0));
        LinearLayout.LayoutParams cLp = new LinearLayout.LayoutParams(0, -2, 1f);
        cLp.setMarginEnd(dp(8));
        primaryRow.addView(cancel, cLp);

        if (confirmMode) {
            Button confirm = createFooterButton("仅确认本次", ButtonStyle.PRIMARY);
            primarySubmitButton = confirm;
            confirm.setFilterTouchesWhenObscured(true);
            confirm.setOnClickListener(v -> finishWithChoice(1));
            primaryRow.addView(confirm, new LinearLayout.LayoutParams(0, -2, 1f));
            footer.addView(primaryRow, new LinearLayout.LayoutParams(-1, -2));
            return;
        }

        if (networkMode) {
            Button approve = createFooterButton("允许本次运行", ButtonStyle.PRIMARY);
            primarySubmitButton = approve;
            approve.setFilterTouchesWhenObscured(true);
            approve.setOnClickListener(v -> finishWithChoice(1));
            primaryRow.addView(approve, new LinearLayout.LayoutParams(0, -2, 1f));
            footer.addView(primaryRow, new LinearLayout.LayoutParams(-1, -2));
            return;
        }

        Button once = createFooterButton("单次", ButtonStyle.SECONDARY);
        once.setOnClickListener(v -> finishWithChoice(1));
        LinearLayout.LayoutParams oLp = new LinearLayout.LayoutParams(0, -2, 1f);
        oLp.setMarginEnd(dp(8));
        primaryRow.addView(once, oLp);

        Button running = createFooterButton("单运行", ButtonStyle.PRIMARY);
        primarySubmitButton = running;
        running.setOnClickListener(v -> finishWithChoice(2));
        primaryRow.addView(running, new LinearLayout.LayoutParams(0, -2, 1f));
        footer.addView(primaryRow, new LinearLayout.LayoutParams(-1, -2));

        Button permanent = createFooterButton("永久（危险：不再问）", ButtonStyle.DANGER_OUTLINE);
        secondaryDangerButton = permanent;
        permanent.setOnClickListener(v -> finishWithChoice(3));
        LinearLayout.LayoutParams pLp = new LinearLayout.LayoutParams(-1, -2);
        pLp.topMargin = dp(10);
        footer.addView(permanent, pLp);
    }

    private void buildPasswordContent(
            LinearLayout bodyBox, LinearLayout footer, String summaryText) {
        if (!summaryText.isEmpty()) {
            TextView body = new TextView(this);
            body.setText(summaryText);
            body.setTextSize(13.5f);
            body.setTextColor(DaydreamUi.text(night));
            body.setLineSpacing(dp(2), 1f);
            body.setPadding(0, 0, 0, dp(8));
            bodyBox.addView(body);
        }

        if (passwordCreateMode) {
            TextView warning = new TextView(this);
            warning.setText(PASSWORD_LOSS_WARNING);
            warning.setTextSize(12.5f);
            warning.setTextColor(DaydreamUi.danger(night));
            warning.setLineSpacing(dp(2), 1f);
            warning.setPadding(dp(10), dp(8), dp(10), dp(8));
            warning.setBackground(
                    DaydreamUi.roundedBox(
                            DaydreamUi.dangerBg(night),
                            DaydreamUi.dangerLine(night),
                            Math.max(1, dp(1)),
                            dp(8)));
            LinearLayout.LayoutParams wLp = new LinearLayout.LayoutParams(-1, -2);
            wLp.bottomMargin = dp(10);
            bodyBox.addView(warning, wLp);
        }

        primaryPasswordField =
                createPasswordField(
                        passwordCreateMode ? "输入新加密密码" : "输入解锁密码",
                        passwordCreateMode ? EditorInfo.IME_ACTION_NEXT : EditorInfo.IME_ACTION_DONE);
        bodyBox.addView(primaryPasswordField, new LinearLayout.LayoutParams(-1, -2));

        CheckBox ackBox = null;
        if (passwordCreateMode) {
            confirmPasswordField = createPasswordField("再次输入密码确认", EditorInfo.IME_ACTION_DONE);
            LinearLayout.LayoutParams cfLp = new LinearLayout.LayoutParams(-1, -2);
            cfLp.topMargin = dp(10);
            bodyBox.addView(confirmPasswordField, cfLp);

            ackBox =
                    createOptionCheckBox(
                            "我已确认：密码丢失后数据永久丢失且备份不可恢复", null, false, true);
            final CheckBox ackRef = ackBox;
            ackBox.setOnCheckedChangeListener((btn, checked) -> refreshOptionRowStyle(ackRef, true));
            LinearLayout.LayoutParams ackLp = new LinearLayout.LayoutParams(-1, -2);
            ackLp.topMargin = dp(10);
            bodyBox.addView(ackBox, ackLp);
        }

        TextView validation = new TextView(this);
        validation.setTextSize(13f);
        validation.setTextColor(DaydreamUi.danger(night));
        validation.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        validation.setPadding(0, dp(6), 0, 0);
        bodyBox.addView(validation);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);

        Button cancel = createFooterButton("取消", ButtonStyle.SECONDARY);
        cancel.setOnClickListener(v -> finishWithResult(RESULT_CANCELED, 0));
        LinearLayout.LayoutParams cLp = new LinearLayout.LayoutParams(0, -2, 1f);
        cLp.setMarginEnd(dp(FOOTER_BUTTON_GAP_DP));
        btnRow.addView(cancel, cLp);

        final CheckBox mandatoryAck = ackBox;
        Button submit =
                createFooterButton(
                        passwordCreateMode ? "确认设置密码" : "解锁", ButtonStyle.PRIMARY);
        primarySubmitButton = submit;
        submit.setOnClickListener(v -> {
            if (passwordCreateMode && (mandatoryAck == null || !mandatoryAck.isChecked())) {
                validation.setText("请先勾选不可恢复风险确认");
                return;
            }
            byte[] first = extractUtf8(primaryPasswordField.getText());
            if (first.length == 0 || first.length > 1024) {
                Arrays.fill(first, (byte) 0);
                validation.setText("密码长度需为 1–1024 字节");
                return;
            }
            if (passwordCreateMode && confirmPasswordField != null) {
                byte[] second = extractUtf8(confirmPasswordField.getText());
                boolean same = Arrays.equals(first, second);
                Arrays.fill(second, (byte) 0);
                if (!same) {
                    Arrays.fill(first, (byte) 0);
                    validation.setText("两次输入的密码不一致");
                    return;
                }
            }
            clearPasswordFields();
            finishWithPassword(first);
        });
        EditText doneField = passwordCreateMode ? confirmPasswordField : primaryPasswordField;
        if (doneField != null) {
            doneField.setOnEditorActionListener((v, actionId, event) -> {
                if (actionId == EditorInfo.IME_ACTION_DONE) {
                    submit.performClick();
                    return true;
                }
                return false;
            });
        }
        primaryPasswordField.requestFocus();
        showPasswordKeyboard();
        btnRow.addView(submit, new LinearLayout.LayoutParams(0, -2, 1f));
        footer.addView(btnRow, new LinearLayout.LayoutParams(-1, -2));
    }

    @SuppressWarnings("deprecation")
    private void showPasswordKeyboard() {
        getWindow()
                .setSoftInputMode(
                        WindowManager.LayoutParams.SOFT_INPUT_STATE_VISIBLE
                                | WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
    }

    private EditText createPasswordField(String hint, int imeOptions) {
        EditText field = new EditText(this);
        field.setHint(hint);
        field.setHintTextColor(DaydreamUi.muted(night));
        field.setTextColor(DaydreamUi.text(night));
        field.setTextSize(15f);
        field.setMinHeight(dp(MIN_OPTION_ROW_HEIGHT_DP));
        field.setMinimumHeight(dp(MIN_OPTION_ROW_HEIGHT_DP));
        field.setPadding(dp(12), dp(10), dp(12), dp(10));
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        field.setSaveEnabled(false);
        field.setSingleLine(true);
        field.setImeOptions(imeOptions);
        field.setFilterTouchesWhenObscured(true);
        field.setBackground(
                DaydreamUi.roundedBox(
                        DaydreamUi.surface(night),
                        DaydreamUi.stroke(night),
                        Math.max(1, dp(1)),
                        dp(8)));
        return field;
    }

    private static final class GroupCard {
        final LinearLayout root;
        final LinearLayout body;

        GroupCard(LinearLayout root, LinearLayout body) {
            this.root = root;
            this.body = body;
        }
    }

    private GroupCard createGroupCard(
            String title, String subtitle, boolean danger, View trailingBadge) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setClipToOutline(true);
        card.setOutlineProvider(ViewOutlineProvider.BACKGROUND);
        int borderColor = danger ? DaydreamUi.dangerLine(night) : DaydreamUi.line(night);
        card.setBackground(
                DaydreamUi.roundedBox(
                        DaydreamUi.surface(night), borderColor, Math.max(1, dp(1)), dp(12)));

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.setBackgroundColor(danger ? DaydreamUi.dangerBg(night) : DaydreamUi.canvas(night));
        head.setPadding(dp(12), dp(10), dp(12), dp(10));

        if (danger) {
            ImageView warnIcon = new ImageView(this);
            warnIcon.setImageDrawable(new DaydreamUi.WarningIconDrawable(DaydreamUi.danger(night)));
            warnIcon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(dp(18), dp(18));
            iconLp.setMarginEnd(dp(8));
            head.addView(warnIcon, iconLp);
        }

        LinearLayout textCol = new LinearLayout(this);
        textCol.setOrientation(LinearLayout.VERTICAL);
        TextView hTitle = new TextView(this);
        hTitle.setText(title);
        hTitle.setTextSize(14f);
        hTitle.setTypeface(DaydreamUi.sansSemibold());
        hTitle.setTextColor(danger ? DaydreamUi.danger(night) : DaydreamUi.text(night));
        hTitle.setIncludeFontPadding(false);
        hTitle.setAccessibilityHeading(true);
        textCol.addView(hTitle);

        if (subtitle != null && !subtitle.isEmpty()) {
            TextView hSub = new TextView(this);
            hSub.setText(subtitle);
            hSub.setTextSize(12f);
            hSub.setTextColor(DaydreamUi.muted(night));
            hSub.setIncludeFontPadding(false);
            LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(-1, -2);
            subLp.topMargin = dp(2);
            textCol.addView(hSub, subLp);
        }
        head.addView(textCol, new LinearLayout.LayoutParams(0, -2, 1f));

        if (trailingBadge != null) {
            LinearLayout.LayoutParams tbLp = new LinearLayout.LayoutParams(-2, -2);
            tbLp.setMarginStart(dp(8));
            head.addView(trailingBadge, tbLp);
        }
        card.addView(head, new LinearLayout.LayoutParams(-1, -2));

        View sep = new View(this);
        sep.setBackgroundColor(borderColor);
        card.addView(sep, new LinearLayout.LayoutParams(-1, Math.max(1, dp(1))));

        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(10), dp(8), dp(10), dp(4));
        card.addView(body, new LinearLayout.LayoutParams(-1, -2));

        return new GroupCard(card, body);
    }

    private CheckBox createOptionCheckBox(
            String label, String sublabel, boolean checked, boolean danger) {
        CheckBox cb = new CheckBox(this);
        if (sublabel != null && !sublabel.isEmpty()) {
            SpannableStringBuilder sb = new SpannableStringBuilder();
            sb.append(label).append("\n");
            int start = sb.length();
            sb.append(sublabel);
            sb.setSpan(
                    new RelativeSizeSpan(0.85f),
                    start,
                    sb.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            sb.setSpan(
                    new ForegroundColorSpan(DaydreamUi.muted(night)),
                    start,
                    sb.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            cb.setText(sb);
        } else {
            cb.setText(label);
        }
        int minHeightPx = dp(MIN_OPTION_ROW_HEIGHT_DP);
        cb.setMinHeight(minHeightPx);
        cb.setMinimumHeight(minHeightPx);
        cb.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        cb.setPaddingRelative(dp(8), dp(10), dp(12), dp(10));
        cb.setTextSize(14f);
        cb.setTextColor(DaydreamUi.text(night));
        cb.setTypeface(DaydreamUi.sansRegular());
        cb.setIncludeFontPadding(false);
        cb.setChecked(checked);
        cb.setFilterTouchesWhenObscured(true);
        cb.setButtonTintList(buildCheckTint(danger));

        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(6);
        cb.setLayoutParams(lp);
        GradientDrawable contentBg =
                DaydreamUi.roundedBox(
                        DaydreamUi.canvas(night),
                        DaydreamUi.line(night),
                        Math.max(1, dp(1)),
                        dp(8));
        GradientDrawable rippleMask = DaydreamUi.roundedBox(Color.WHITE, 0, 0, dp(8));
        int rippleColor = danger ? DaydreamUi.dangerRipple(night) : DaydreamUi.ripple(night);
        cb.setBackground(new RippleDrawable(ColorStateList.valueOf(rippleColor), contentBg, rippleMask));
        cb.setTag(contentBg);
        refreshOptionRowStyle(cb, danger);
        return cb;
    }

    private ColorStateList buildCheckTint(boolean danger) {
        int checkedColor = danger ? DaydreamUi.danger(night) : DaydreamUi.primary(night);
        int uncheckedColor = DaydreamUi.stroke(night);
        return new ColorStateList(
                new int[][] {
                    new int[] {android.R.attr.state_checked},
                    new int[] {},
                },
                new int[] {checkedColor, uncheckedColor});
    }

    private void applyCheckedAndEnabled(
            CheckBox cb, boolean checked, boolean enabled, boolean danger) {
        if (cb == null) {
            return;
        }
        if (cb.isChecked() != checked) {
            cb.setChecked(checked);
        }
        cb.setEnabled(enabled);
        refreshOptionRowStyle(cb, danger);
    }

    private void refreshOptionRowStyle(CheckBox cb, boolean danger) {
        boolean checked = cb.isChecked();
        boolean enabled = cb.isEnabled();
        int fill;
        int stroke;
        if (!enabled) {
            fill = DaydreamUi.canvas(night);
            stroke = DaydreamUi.line(night);
        } else if (checked) {
            fill = danger ? DaydreamUi.dangerBg(night) : DaydreamUi.tint(night);
            stroke = danger ? DaydreamUi.danger(night) : DaydreamUi.primary(night);
        } else {
            fill = DaydreamUi.canvas(night);
            stroke = DaydreamUi.line(night);
        }
        Object tag = cb.getTag();
        if (tag instanceof GradientDrawable) {
            GradientDrawable contentBg = (GradientDrawable) tag;
            contentBg.setColor(fill);
            contentBg.setStroke(Math.max(1, dp(1)), stroke);
        }
        cb.setTypeface(checked ? DaydreamUi.sansSemibold() : DaydreamUi.sansRegular());
        cb.setAlpha(enabled ? 1f : 0.48f);
    }

    private TextView createEmptyNote(String message) {
        TextView view = new TextView(this);
        view.setText(message);
        view.setTextSize(13f);
        view.setTextColor(DaydreamUi.muted(night));
        view.setPadding(dp(10), dp(10), dp(10), dp(10));
        view.setBackground(
                DaydreamUi.roundedBox(DaydreamUi.canvas(night), 0, 0, dp(8)));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(6);
        view.setLayoutParams(lp);
        return view;
    }

    private enum ButtonStyle {
        PRIMARY,
        SECONDARY,
        DANGER_OUTLINE
    }

    private Button createFooterButton(String label, ButtonStyle style) {
        Button button = new Button(this);
        button.setText(label);
        button.setAllCaps(false);
        button.setTextSize(14f);
        button.setTypeface(DaydreamUi.sansSemibold());
        button.setIncludeFontPadding(false);
        int minH = dp(MIN_OPTION_ROW_HEIGHT_DP);
        button.setMinHeight(minH);
        button.setMinimumHeight(minH);
        button.setPadding(dp(12), dp(8), dp(12), dp(8));
        button.setStateListAnimator(null);
        button.setFilterTouchesWhenObscured(true);
        int strokeW = Math.max(1, dp(1));
        float radius = dp(10);
        if (style == ButtonStyle.PRIMARY) {
            button.setTextColor(DaydreamUi.onPrimary(night));
            button.setBackground(
                    DaydreamUi.rippleRounded(
                            DaydreamUi.primary(night), 0, 0, radius, DaydreamUi.ripple(night)));
        } else if (style == ButtonStyle.DANGER_OUTLINE) {
            button.setTextColor(DaydreamUi.danger(night));
            button.setBackground(
                    DaydreamUi.rippleRounded(
                            DaydreamUi.dangerBg(night),
                            DaydreamUi.danger(night),
                            strokeW,
                            radius,
                            DaydreamUi.dangerRipple(night)));
        } else {
            button.setTextColor(DaydreamUi.text(night));
            button.setBackground(
                    DaydreamUi.rippleRounded(
                            DaydreamUi.surface(night),
                            DaydreamUi.stroke(night),
                            strokeW,
                            radius,
                            DaydreamUi.ripple(night)));
        }
        return button;
    }

    private TextView createPill(String text, int bg, int border, int fg) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(11.5f);
        view.setTypeface(DaydreamUi.sansSemibold());
        view.setTextColor(fg);
        view.setIncludeFontPadding(false);
        view.setPadding(dp(8), dp(4), dp(8), dp(4));
        view.setBackground(DaydreamUi.roundedBox(bg, border, Math.max(1, dp(1)), dp(999)));
        return view;
    }

    private View buildDivider() {
        View divider = new View(this);
        divider.setBackgroundColor(DaydreamUi.line(night));
        divider.setLayoutParams(new LinearLayout.LayoutParams(-1, Math.max(1, dp(1))));
        return divider;
    }

    private LinearLayout.LayoutParams cardMarginParams() {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(10);
        return lp;
    }

    private int dp(int value) {
        return DaydreamUi.dp(this, value);
    }

    private long remainingSeconds() {
        long remainMs = Math.max(0L, deadlineElapsedMs - SystemClock.elapsedRealtime());
        return (remainMs + 999L) / 1000L;
    }

    private void startCountdownTimer() {
        countdownTask = new Runnable() {
            @Override
            public void run() {
                if (finished) {
                    return;
                }
                long sec = remainingSeconds();
                if (countdownBadge != null) {
                    countdownBadge.setText(formatCountdown(sec));
                    boolean urgent = sec <= 20;
                    countdownBadge.setTextColor(
                            urgent ? DaydreamUi.danger(night) : DaydreamUi.muted(night));
                    countdownBadge.setBackground(
                            DaydreamUi.roundedBox(
                                    urgent ? DaydreamUi.dangerBg(night) : DaydreamUi.canvas(night),
                                    urgent ? DaydreamUi.dangerLine(night) : DaydreamUi.line(night),
                                    Math.max(1, dp(1)),
                                    dp(999)));
                }
                if (sec <= 0) {
                    if (primarySubmitButton != null) {
                        primarySubmitButton.setEnabled(false);
                        primarySubmitButton.setAlpha(0.45f);
                    }
                    if (secondaryDangerButton != null) {
                        secondaryDangerButton.setEnabled(false);
                        secondaryDangerButton.setAlpha(0.45f);
                    }
                    return;
                }
                handler.postDelayed(this, 1000L);
            }
        };
        handler.post(countdownTask);
    }

    static int computeDialogWidthPx(int screenWidthPx, float density) {
        int ratioWidth = Math.round(screenWidthPx * DIALOG_WIDTH_RATIO);
        int maxTabletWidth = Math.round(640f * Math.max(1f, density));
        return Math.max(1, Math.min(ratioWidth, maxTabletWidth));
    }

    static String formatCountdown(long remainingSeconds) {
        if (remainingSeconds <= 0) {
            return "已超时";
        }
        return "剩余 " + remainingSeconds + "s";
    }

    static String productDisplayName(String product) {
        return DaydreamUi.productDisplayName(product);
    }

    static String sanitizeSummary(String raw, String product) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String text = raw;
        text = text.replace("白日梦酒店（traveler）", "白日梦酒店");
        text = text.replace("白日梦酒店(traveler)", "白日梦酒店");
        text = text.replace("白日梦酒店（studio）", "造梦空间");
        text = text.replace("白日梦酒店(studio)", "造梦空间");
        text = text.replace("白日梦酒店（admin）", "酒店后台");
        text = text.replace("白日梦酒店(admin)", "酒店后台");
        text = text.replace("（traveler）", "（白日梦酒店）");
        text = text.replace("(traveler)", "（白日梦酒店）");
        text = text.replace("（studio）", "（造梦空间）");
        text = text.replace("(studio)", "（造梦空间）");
        text = text.replace("（admin）", "（酒店后台）");
        text = text.replace("(admin)", "（酒店后台）");
        text = UUID_WITH_SEP.matcher(text).replaceAll("");
        text = BARE_UUID.matcher(text).replaceAll("");
        String[] rawLines = text.split("\\r?\\n");
        StringBuilder out = new StringBuilder();
        for (String line : rawLines) {
            String trimmed =
                    line.trim()
                            .replaceAll("\\s*[·•]\\s*", " · ")
                            .replaceAll("\\s*·\\s*$", "")
                            .replaceAll("^\\s*·\\s*", "")
                            .trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            if (out.length() > 0) {
                out.append('\n');
            }
            out.append(trimmed);
        }
        return out.toString();
    }

    static ContextSummary parseContextSummary(String raw, String product) {
        String productName = productDisplayName(product);
        String sanitized = sanitizeSummary(raw, product);
        String hotelHost = "";
        String travelerName = "";
        List<String> notes = new ArrayList<>();
        if (!sanitized.isEmpty()) {
            for (String line : sanitized.split("\\r?\\n")) {
                String trimmed = line.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                if (trimmed.startsWith("登录预设：")) {
                    continue;
                }
                if (hotelHost.isEmpty()) {
                    Matcher m = URL_HOST_PATTERN.matcher(trimmed);
                    if (m.find()) {
                        hotelHost = m.group(1);
                        continue;
                    }
                }
                if (travelerName.isEmpty() && trimmed.startsWith("旅者")) {
                    String nick = trimmed.substring(2).trim();
                    if (nick.startsWith("：") || nick.startsWith(":")) {
                        nick = nick.substring(1).trim();
                    }
                    travelerName = nick.isEmpty() ? "已验证账号" : nick;
                    continue;
                }
                notes.add(trimmed);
            }
        }
        return new ContextSummary(productName, hotelHost, travelerName, notes);
    }

    private static boolean isHighRiskLocalPerm(String wire) {
        for (String[] e : HIGH_RISK_LOCAL_PERMS) {
            if (e[0].equals(wire)) {
                return true;
            }
        }
        return false;
    }

    private static JSONObject parseJsonObject(String raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        try {
            return new JSONObject(raw);
        } catch (JSONException ignored) {
            return null;
        }
    }

    static final class RetentionState {
        final boolean rememberAccount;
        final boolean retainLocalData;
        final boolean keepLoggedIn;
        final boolean autoLogin;
        final boolean backgroundOnline;
        final boolean retainDeviceKeys;
        final boolean retainLocalDataEnabled;
        final boolean keepLoggedInEnabled;
        final boolean autoLoginEnabled;
        final boolean backgroundOnlineEnabled;
        final boolean retainDeviceKeysEnabled;

        RetentionState(
                boolean rememberAccount,
                boolean retainLocalData,
                boolean keepLoggedIn,
                boolean autoLogin,
                boolean backgroundOnline,
                boolean retainDeviceKeys,
                boolean retainLocalDataEnabled,
                boolean keepLoggedInEnabled,
                boolean autoLoginEnabled,
                boolean backgroundOnlineEnabled,
                boolean retainDeviceKeysEnabled) {
            this.rememberAccount = rememberAccount;
            this.retainLocalData = retainLocalData;
            this.keepLoggedIn = keepLoggedIn;
            this.autoLogin = autoLogin;
            this.backgroundOnline = backgroundOnline;
            this.retainDeviceKeys = retainDeviceKeys;
            this.retainLocalDataEnabled = retainLocalDataEnabled;
            this.keepLoggedInEnabled = keepLoggedInEnabled;
            this.autoLoginEnabled = autoLoginEnabled;
            this.backgroundOnlineEnabled = backgroundOnlineEnabled;
            this.retainDeviceKeysEnabled = retainDeviceKeysEnabled;
        }
    }

    static RetentionState computeRetentionState(
            boolean rememberAccount,
            boolean retainLocalData,
            boolean keepLoggedIn,
            boolean autoLogin,
            boolean backgroundOnline,
            boolean retainDeviceKeys) {
        if (!rememberAccount) {
            return new RetentionState(
                    false, false, false, false, false, false,
                    false, false, false, false, false);
        }
        boolean nextAuto = keepLoggedIn && autoLogin;
        boolean nextBg = keepLoggedIn && backgroundOnline;
        return new RetentionState(
                true,
                retainLocalData,
                keepLoggedIn,
                nextAuto,
                nextBg,
                retainDeviceKeys,
                true,
                true,
                keepLoggedIn,
                keepLoggedIn,
                true);
    }

    static String cloudPermLabel(String wire) {
        for (String[] e : CLOUD_PERMS) {
            // Format the verified receipt only. LoginPolicy controls which product may request it.
            if (e[0].equals(wire)) {
                return e[1];
            }
        }
        return wire;
    }

    static byte[] extractUtf8(Editable editable) {
        if (editable == null) {
            return new byte[0];
        }
        int len = editable.length();
        if (len == 0 || len > 1024) {
            return new byte[0];
        }
        char[] chars = new char[len];
        try {
            editable.getChars(0, len, chars, 0);
            return encodeCharsUtf8(chars);
        } finally {
            Arrays.fill(chars, '\0');
        }
    }

    static byte[] encodeCharsUtf8(char[] chars) {
        if (chars == null || chars.length == 0) {
            return new byte[0];
        }
        CharBuffer cb = CharBuffer.wrap(chars);
        ByteBuffer bb = StandardCharsets.UTF_8.encode(cb);
        byte[] out = new byte[bb.remaining()];
        bb.get(out);
        if (bb.hasArray()) {
            Arrays.fill(bb.array(), (byte) 0);
        }
        return out;
    }

    private static void wipeEditable(EditText field) {
        if (field == null) {
            return;
        }
        Editable ed = field.getText();
        if (ed == null) {
            return;
        }
        int len = ed.length();
        if (len > 0) ed.replace(0, len, CharBuffer.wrap(new char[len]));
        ed.clear();
    }

    private static String localPermLabel(String wire) {
        for (String[] e : NORMAL_LOCAL_PERMS) {
            if (e[0].equals(wire)) {
                return e[1] + "（普通）";
            }
        }
        for (String[] e : HIGH_RISK_LOCAL_PERMS) {
            if (e[0].equals(wire)) {
                return e[1] + "（高风险）";
            }
        }
        return wire;
    }

    private static String presetLabel(String preset) {
        if ("temporary".equals(preset)) {
            return "临时";
        }
        if ("incognito".equals(preset)) {
            return "无痕";
        }
        if ("script".equals(preset)) {
            return "脚本";
        }
        if ("custom".equals(preset)) {
            return "自定义";
        }
        return "个人";
    }

    private void cancelTimers() {
        if (timeoutTask != null) {
            handler.removeCallbacks(timeoutTask);
            timeoutTask = null;
        }
        if (countdownTask != null) {
            handler.removeCallbacks(countdownTask);
            countdownTask = null;
        }
    }

    private void finishWithLoginDecision(String decisionJson) {
        if (finished) {
            return;
        }
        finished = true;
        cancelTimers();
        Intent data = new Intent();
        data.putExtra(EXTRA_DECISION_JSON, decisionJson);
        if (requestId != null) {
            data.putExtra(EXTRA_REQUEST_ID, requestId);
        }
        setResult(RESULT_OK, data);
        finish();
    }

    private Intent buildResultIntent(int choice) {
        Intent data = new Intent();
        data.putExtra(EXTRA_CHOICE, choice);
        if (requestId != null) {
            data.putExtra(EXTRA_REQUEST_ID, requestId);
        }
        return data;
    }

    private void clearPasswordFields() {
        wipeEditable(primaryPasswordField);
        wipeEditable(confirmPasswordField);
    }

    @SuppressWarnings("deprecation")
    private void finishWithPassword(byte[] password) {
        if (finished) {
            Arrays.fill(password, (byte) 0);
            return;
        }
        finished = true;
        cancelTimers();
        Intent data = new Intent();
        data.putExtra(EXTRA_PASSWORD, password);
        passwordResult = data;
        if (requestId != null) {
            data.putExtra(EXTRA_REQUEST_ID, requestId);
        }
        setResult(RESULT_OK, data);
        finish();
        overridePendingTransition(android.R.anim.fade_in, android.R.anim.fade_out);
    }

    private void finishWithChoice(int choice) {
        finishWithResult(choice == 0 ? RESULT_CANCELED : RESULT_OK, choice);
    }

    @SuppressWarnings("deprecation")
    private void finishWithResult(int resultCode, int choice) {
        if (finished) {
            return;
        }
        finished = true;
        cancelTimers();
        clearPasswordFields();
        setResult(resultCode, buildResultIntent(choice));
        finish();
        overridePendingTransition(android.R.anim.fade_in, android.R.anim.fade_out);
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        finishWithResult(RESULT_CANCELED, (loginMode || manageMode || routeMode) ? -1 : 0);
    }

    @Override
    protected void onDestroy() {
        // The result was marshalled to the app process by finish(). Release
        // the isolated activity's copy as well as both editable buffers.
        if (passwordResult != null) {
            byte[] bytes = passwordResult.getByteArrayExtra(EXTRA_PASSWORD);
            if (bytes != null) Arrays.fill(bytes, (byte) 0);
            passwordResult.removeExtra(EXTRA_PASSWORD);
            passwordResult = null;
        }
        clearPasswordFields();
        cancelTimers();
        super.onDestroy();
    }
}
