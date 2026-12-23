package org.daydream.nativeapp;

import android.app.Activity;
import android.content.Intent;
import android.content.res.Configuration;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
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
        {"singleLocation", "单次定位"},
        {"clipboardWrite", "写入剪贴板"},
    };
    private static final String[][] HIGH_RISK_LOCAL_PERMS = new String[][] {
        {"localPrivacyRead", "本地隐私读取"},
        {"backgroundCamera", "后台摄像"},
        {"backgroundMicrophone", "后台麦克风"},
        {"screenCapture", "屏幕采集"},
        {"continuousLocation", "连续定位"},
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
    public static final String MODE_LOGIN = "login";
    public static final String MODE_MANAGE = "manage";
    public static final String MODE_PASSWORD_CREATE = "password_create";
    public static final String MODE_PASSWORD_UNLOCK = "password_unlock";

    private static final String PASSWORD_LOSS_WARNING =
            "密码仅用于本机派生密钥，平台无法找回；丢失密码将导致此存储对象数据永久丢失，且备份无法恢复。";

    private static final long DEFAULT_TIMEOUT_MS = 110_000L;
    private static final long MAX_TIMEOUT_MS = 120_000L;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private Runnable timeoutTask;
    private String requestId;
    private boolean loginMode;
    private boolean manageMode;
    private boolean passwordCreateMode;
    private boolean passwordUnlockMode;
    private EditText primaryPasswordField;
    private EditText confirmPasswordField;
    private boolean finished;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        boolean night = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                == Configuration.UI_MODE_NIGHT_YES;
        setTheme(night
                ? android.R.style.Theme_Material_Dialog_NoActionBar
                : android.R.style.Theme_Material_Light_Dialog_NoActionBar);
        super.onCreate(savedInstanceState);
        int errorColor = night ? 0xFFFFA7B7 : 0xFFB00020;
        int mutedColor = night ? 0xFFC4D0E5 : 0xFF52607A;
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setDimAmount(0.45f);
        setFinishOnTouchOutside(false);

        Intent incoming = getIntent();
        String mode = incoming != null ? incoming.getStringExtra(EXTRA_MODE) : null;
        loginMode = MODE_LOGIN.equals(mode);
        manageMode = MODE_MANAGE.equals(mode);
        passwordCreateMode = MODE_PASSWORD_CREATE.equals(mode);
        passwordUnlockMode = MODE_PASSWORD_UNLOCK.equals(mode);
        requestId = incoming != null ? incoming.getStringExtra(EXTRA_REQUEST_ID) : null;

        int cancelChoice = (loginMode || manageMode) ? -1 : 0;
        setResult(RESULT_CANCELED, buildResultIntent(cancelChoice));

        if (savedInstanceState != null) {
            finish();
            return;
        }

        String titleText = incoming != null ? incoming.getStringExtra(EXTRA_TITLE) : null;
        if (titleText == null || titleText.isEmpty()) {
            if (passwordCreateMode) {
                titleText = "白日梦酒店 · 设置本机加密密码";
            } else if (passwordUnlockMode) {
                titleText = "白日梦酒店 · 输入本机加密密码解锁";
            } else if (manageMode) {
                titleText = "白日梦酒店 · 独立本机权限与隐私管理";
            } else {
                titleText = loginMode ? "本次登录的本机权限" : "白日梦酒店 · 即将读取本地隐私数据";
            }
        }
        String summaryText = incoming != null ? incoming.getStringExtra(EXTRA_SUMMARY) : null;
        if (summaryText == null) {
            summaryText = "";
        }

        long timeoutMs = incoming != null
                ? incoming.getLongExtra(EXTRA_TIMEOUT_MS, DEFAULT_TIMEOUT_MS)
                : DEFAULT_TIMEOUT_MS;
        timeoutMs = Math.max(1_000L, Math.min(timeoutMs, MAX_TIMEOUT_MS));

        int pad = Math.round(16 * getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText(titleText);
        title.setTextSize(18f);
        title.setPadding(0, 0, 0, pad / 2);
        root.addView(title);

        ScrollView scroll = new ScrollView(this);
        LinearLayout bodyBox = new LinearLayout(this);
        bodyBox.setOrientation(LinearLayout.VERTICAL);

        TextView body = new TextView(this);
        body.setText(summaryText);
        body.setTextSize(14f);
        bodyBox.addView(body);

        if (passwordCreateMode || passwordUnlockMode) {
            if (passwordCreateMode) {
                TextView warning = new TextView(this);
                warning.setText(PASSWORD_LOSS_WARNING);
                warning.setTextSize(13f);
                warning.setTextColor(errorColor);
                warning.setPadding(0, pad / 2, 0, pad / 2);
                bodyBox.addView(warning);
            }

            primaryPasswordField = new EditText(this);
            primaryPasswordField.setHint(passwordCreateMode ? "输入新加密密码" : "输入解锁密码");
            primaryPasswordField.setInputType(
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
            primaryPasswordField.setSingleLine(true);
            primaryPasswordField.setImeOptions(
                    passwordCreateMode ? EditorInfo.IME_ACTION_NEXT : EditorInfo.IME_ACTION_DONE);
            primaryPasswordField.setFilterTouchesWhenObscured(true);
            bodyBox.addView(primaryPasswordField);

            CheckBox ackBox = null;
            if (passwordCreateMode) {
                confirmPasswordField = new EditText(this);
                confirmPasswordField.setHint("再次输入密码确认");
                confirmPasswordField.setInputType(
                        InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
                confirmPasswordField.setSingleLine(true);
                confirmPasswordField.setImeOptions(EditorInfo.IME_ACTION_DONE);
                confirmPasswordField.setFilterTouchesWhenObscured(true);
                bodyBox.addView(confirmPasswordField);

                ackBox = new CheckBox(this);
                ackBox.setText("我已确认：密码丢失后数据永久丢失且备份不可恢复");
                ackBox.setFilterTouchesWhenObscured(true);
                bodyBox.addView(ackBox);
            }

            TextView validation = new TextView(this);
            validation.setTextSize(13f);
            validation.setTextColor(errorColor);
            validation.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
            validation.setPadding(0, pad / 4, 0, 0);
            bodyBox.addView(validation);

            scroll.addView(bodyBox);
            LinearLayout.LayoutParams bodyParams =
                    new LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
            root.addView(scroll, bodyParams);

            LinearLayout actions = new LinearLayout(this);
            actions.setOrientation(LinearLayout.HORIZONTAL);
            actions.setGravity(Gravity.END);
            actions.setPadding(0, pad, 0, 0);

            Button cancel = new Button(this);
            cancel.setText("取消");
            cancel.setFilterTouchesWhenObscured(true);
            cancel.setOnClickListener(v -> finishWithResult(RESULT_CANCELED, 0));
            actions.addView(cancel);

            final CheckBox mandatoryAck = ackBox;
            Button submit = new Button(this);
            submit.setText(passwordCreateMode ? "确认设置密码" : "解锁");
            submit.setFilterTouchesWhenObscured(true);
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
            getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_VISIBLE);
            actions.addView(submit);
            root.addView(actions);
        } else if (loginMode) {
            String requestJson = incoming != null ? incoming.getStringExtra(EXTRA_REQUEST_JSON) : null;
            JSONObject reqObj = parseJsonObject(requestJson);
            if (reqObj == null) {
                finishWithResult(RESULT_CANCELED, -1);
                return;
            }
            String reqSummary = reqObj.optString("summary", summaryText);
            body.setText(reqSummary);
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
            JSONArray cloudArr = reqObj.optJSONArray("cloudAllowed");
            StringBuilder cloudSummary = new StringBuilder();
            if (cloudArr != null && cloudArr.length() > 0) {
                for (int i = 0; i < cloudArr.length(); i++) {
                    if (i > 0) cloudSummary.append("、");
                    cloudSummary.append(cloudPermLabel(cloudArr.optString(i, "")));
                }
            } else {
                cloudSummary.append("无（仅普通登录）");
            }

            TextView statusBadge = new TextView(this);
            statusBadge.setTextSize(14f);
            statusBadge.setPadding(0, pad / 2, 0, pad / 4);
            statusBadge.setText("当前预设：" + initialPreset + "　·　云端已确认（只读）：" + cloudSummary);
            bodyBox.addView(statusBadge);

            TextView retHeading = new TextView(this);
            retHeading.setText("账号保留方式（修改任一项即切换为自定义）");
            retHeading.setTextSize(14f);
            retHeading.setPadding(0, pad / 2, 0, pad / 4);
            bodyBox.addView(retHeading);

            Map<String, CheckBox> retBoxes = new LinkedHashMap<>();
            for (String[] entry : RETENTION_FIELDS) {
                CheckBox cb = new CheckBox(this);
                cb.setText(entry[1]);
                cb.setChecked(initRetention.optBoolean(entry[0], false));
                cb.setFilterTouchesWhenObscured(true);
                retBoxes.put(entry[0], cb);
                bodyBox.addView(cb);
            }

            TextView normalHeading = new TextView(this);
            normalHeading.setText("普通本机 SDK 能力（仅脚本预设默认开启）");
            normalHeading.setTextSize(14f);
            normalHeading.setPadding(0, pad / 2, 0, pad / 4);
            bodyBox.addView(normalHeading);

            Map<String, CheckBox> permBoxes = new LinkedHashMap<>();
            for (String[] entry : NORMAL_LOCAL_PERMS) {
                CheckBox cb = new CheckBox(this);
                cb.setText(entry[1]);
                cb.setChecked(initLocalAllowed.contains(entry[0]));
                cb.setFilterTouchesWhenObscured(true);
                permBoxes.put(entry[0], cb);
                bodyBox.addView(cb);
            }

            TextView highHeading = new TextView(this);
            highHeading.setText("高风险本机权限（所有预设默认关闭）");
            highHeading.setTextSize(14f);
            highHeading.setPadding(0, pad / 2, 0, pad / 4);
            bodyBox.addView(highHeading);

            for (String[] entry : HIGH_RISK_LOCAL_PERMS) {
                CheckBox cb = new CheckBox(this);
                cb.setText(entry[1]);
                cb.setChecked(initLocalAllowed.contains(entry[0]));
                cb.setFilterTouchesWhenObscured(true);
                permBoxes.put(entry[0], cb);
                bodyBox.addView(cb);
            }

            final JSONObject baselineRet = initRetention;
            final String cloudDisplay = cloudSummary.toString();
            final boolean[] syncing = new boolean[] {false};
            Runnable syncState = () -> {
                if (syncing[0]) return;
                syncing[0] = true;
                try {
                    CheckBox rem = retBoxes.get("rememberAccount");
                    CheckBox data = retBoxes.get("retainLocalData");
                    CheckBox stay = retBoxes.get("keepLoggedIn");
                    CheckBox auto = retBoxes.get("autoLogin");
                    CheckBox bg = retBoxes.get("backgroundOnline");
                    CheckBox keys = retBoxes.get("retainDeviceKeys");
                    RetentionState st = computeRetentionState(
                            rem != null && rem.isChecked(),
                            data != null && data.isChecked(),
                            stay != null && stay.isChecked(),
                            auto != null && auto.isChecked(),
                            bg != null && bg.isChecked(),
                            keys != null && keys.isChecked());
                    if (data != null) {
                        if (data.isChecked() != st.retainLocalData) data.setChecked(st.retainLocalData);
                        data.setEnabled(st.retainLocalDataEnabled);
                    }
                    if (stay != null) {
                        if (stay.isChecked() != st.keepLoggedIn) stay.setChecked(st.keepLoggedIn);
                        stay.setEnabled(st.keepLoggedInEnabled);
                    }
                    if (auto != null) {
                        if (auto.isChecked() != st.autoLogin) auto.setChecked(st.autoLogin);
                        auto.setEnabled(st.autoLoginEnabled);
                    }
                    if (bg != null) {
                        if (bg.isChecked() != st.backgroundOnline) bg.setChecked(st.backgroundOnline);
                        bg.setEnabled(st.backgroundOnlineEnabled);
                    }
                    if (keys != null) {
                        if (keys.isChecked() != st.retainDeviceKeys) keys.setChecked(st.retainDeviceKeys);
                        keys.setEnabled(st.retainDeviceKeysEnabled);
                    }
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
                            if (item.getValue().isChecked() != initLocalAllowed.contains(item.getKey())) {
                                unchanged = false;
                                break;
                            }
                        }
                    }
                    statusBadge.setText(
                            "当前预设：" + (unchanged ? initialPreset : "自定义")
                                    + "　·　云端已确认（只读）：" + cloudDisplay);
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

            scroll.addView(bodyBox);
            LinearLayout.LayoutParams bodyParams =
                    new LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
            root.addView(scroll, bodyParams);

            LinearLayout actions = new LinearLayout(this);
            actions.setOrientation(LinearLayout.HORIZONTAL);
            actions.setGravity(Gravity.END);
            actions.setPadding(0, pad, 0, 0);

            Button cancel = new Button(this);
            cancel.setText("取消登录");
            cancel.setFilterTouchesWhenObscured(true);
            cancel.setOnClickListener(v -> finishWithResult(RESULT_CANCELED, -1));
            actions.addView(cancel);

            Button confirm = new Button(this);
            confirm.setText("确认继续");
            confirm.setFilterTouchesWhenObscured(true);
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
            actions.addView(confirm);
            root.addView(actions);
        } else if (manageMode) {
            String requestJson = incoming != null ? incoming.getStringExtra(EXTRA_REQUEST_JSON) : null;
            JSONObject reqObj = parseJsonObject(requestJson);
            if (reqObj == null) {
                finishWithResult(RESULT_CANCELED, -1);
                return;
            }
            body.setText(reqObj.optString("summary", "当前会话本机权限与永久免提醒管理（高一级受信界面）"));
            String preset = presetLabel(reqObj.optString("preset", "personal"));
            TextView presetView = new TextView(this);
            presetView.setText("当前预设：" + preset + "（仅限本次登录）");
            presetView.setTextSize(14f);
            presetView.setPadding(0, pad / 2, 0, pad / 4);
            bodyBox.addView(presetView);

            Map<String, CheckBox> revokeBoxes = new LinkedHashMap<>();
            JSONArray activeArr = reqObj.optJSONArray("activeLocal");
            if (activeArr != null && activeArr.length() > 0) {
                TextView h1 = new TextView(this);
                h1.setText("勾选需要立即撤销的本机预选权限：");
                h1.setPadding(0, pad / 2, 0, pad / 4);
                bodyBox.addView(h1);
                for (int i = 0; i < activeArr.length(); i++) {
                    String wire = activeArr.optString(i, "");
                    if (wire.isEmpty()) continue;
                    CheckBox cb = new CheckBox(this);
                    cb.setText("撤销：" + localPermLabel(wire));
                    cb.setFilterTouchesWhenObscured(true);
                    revokeBoxes.put(wire, cb);
                    bodyBox.addView(cb);
                }
            }

            Map<String, CheckBox> forgetBoxes = new LinkedHashMap<>();
            String focusObj = reqObj.optString("focusObject", "");
            JSONArray prefArr = reqObj.optJSONArray("localPreferences");
            if (prefArr != null && prefArr.length() > 0) {
                TextView h2 = new TextView(this);
                h2.setText("勾选需要清除的本机永久免提醒偏好：");
                h2.setPadding(0, pad / 2, 0, pad / 4);
                bodyBox.addView(h2);
                for (int i = 0; i < prefArr.length(); i++) {
                    JSONObject item = prefArr.optJSONObject(i);
                    if (item == null) continue;
                    String obj = item.optString("object", "");
                    if (obj.isEmpty()) continue;
                    CheckBox cb = new CheckBox(this);
                    cb.setText("清除永久：" + item.optString("label", obj) + "（" + item.optString("purpose", "") + "）");
                    cb.setChecked(obj.equals(focusObj));
                    cb.setFilterTouchesWhenObscured(true);
                    forgetBoxes.put(obj, cb);
                    bodyBox.addView(cb);
                }
            }

            boolean hasItems = !revokeBoxes.isEmpty() || !forgetBoxes.isEmpty();
            if (!hasItems) {
                TextView emptyView = new TextView(this);
                emptyView.setText("当前会话没有已开启的本机预选权限或永久免提醒偏好。");
                emptyView.setTextSize(14f);
                emptyView.setTextColor(mutedColor);
                emptyView.setPadding(0, pad / 2, 0, pad / 2);
                bodyBox.addView(emptyView);
            }

            scroll.addView(bodyBox);
            LinearLayout.LayoutParams bodyParams =
                    new LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
            root.addView(scroll, bodyParams);

            LinearLayout actions = new LinearLayout(this);
            actions.setOrientation(LinearLayout.HORIZONTAL);
            actions.setGravity(Gravity.END);
            actions.setPadding(0, pad, 0, pad / 2);

            Button cancel = new Button(this);
            cancel.setText("关闭");
            cancel.setFilterTouchesWhenObscured(true);
            cancel.setOnClickListener(v -> finishWithResult(RESULT_CANCELED, -1));
            actions.addView(cancel);

            Button apply = new Button(this);
            apply.setText("应用所选撤销");
            apply.setEnabled(hasItems);
            apply.setFilterTouchesWhenObscured(true);
            apply.setOnClickListener(v -> {
                try {
                    JSONObject decision = new JSONObject();
                    JSONArray permsOut = new JSONArray();
                    for (Map.Entry<String, CheckBox> item : revokeBoxes.entrySet()) {
                        if (item.getValue().isChecked()) permsOut.put(item.getKey());
                    }
                    JSONArray forgetOut = new JSONArray();
                    for (Map.Entry<String, CheckBox> item : forgetBoxes.entrySet()) {
                        if (item.getValue().isChecked()) forgetOut.put(item.getKey());
                    }
                    decision.put("revokePermissions", permsOut);
                    decision.put("forgetLocalObjects", forgetOut);
                    finishWithLoginDecision(decision.toString());
                } catch (JSONException err) {
                    finishWithResult(RESULT_CANCELED, -1);
                }
            });
            actions.addView(apply);
            root.addView(actions);

            Button revokeAll = new Button(this);
            revokeAll.setText("一键关闭全部本机");
            revokeAll.setEnabled(!revokeBoxes.isEmpty());
            revokeAll.setFilterTouchesWhenObscured(true);
            revokeAll.setLayoutParams(new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT));
            revokeAll.setOnClickListener(v -> {
                try {
                    JSONObject decision = new JSONObject();
                    JSONArray permsOut = new JSONArray();
                    permsOut.put("localPrivacy");
                    permsOut.put("device");
                    JSONArray forgetOut = new JSONArray();
                    for (Map.Entry<String, CheckBox> item : forgetBoxes.entrySet()) {
                        if (item.getValue().isChecked()) forgetOut.put(item.getKey());
                    }
                    decision.put("revokePermissions", permsOut);
                    decision.put("forgetLocalObjects", forgetOut);
                    finishWithLoginDecision(decision.toString());
                } catch (JSONException err) {
                    finishWithResult(RESULT_CANCELED, -1);
                }
            });
            root.addView(revokeAll);
        } else {
            scroll.addView(bodyBox);
            LinearLayout.LayoutParams bodyParams =
                    new LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
            root.addView(scroll, bodyParams);

            LinearLayout primaryRow = new LinearLayout(this);
            primaryRow.setOrientation(LinearLayout.HORIZONTAL);
            primaryRow.setGravity(Gravity.END);
            primaryRow.setPadding(0, pad, 0, pad / 2);

            Button cancel = new Button(this);
            cancel.setText("取消");
            cancel.setFilterTouchesWhenObscured(true);
            cancel.setOnClickListener(v -> finishWithChoice(0));
            primaryRow.addView(cancel);

            Button once = new Button(this);
            once.setText("单次");
            once.setFilterTouchesWhenObscured(true);
            once.setOnClickListener(v -> finishWithChoice(1));
            primaryRow.addView(once);

            Button running = new Button(this);
            running.setText("单运行");
            running.setFilterTouchesWhenObscured(true);
            running.setOnClickListener(v -> finishWithChoice(2));
            primaryRow.addView(running);
            root.addView(primaryRow);

            Button permanent = new Button(this);
            permanent.setText("永久（危险：不再问）");
            permanent.setAlpha(0.85f);
            permanent.setFilterTouchesWhenObscured(true);
            permanent.setOnClickListener(v -> finishWithChoice(3));
            root.addView(permanent);
        }

        setContentView(root);

        timeoutTask = () -> finishWithResult(RESULT_CANCELED, cancelChoice);
        handler.postDelayed(timeoutTask, timeoutMs);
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
            if (e[0].equals(wire)) return e[1];
        }
        return wire;
    }

    static byte[] extractUtf8(Editable editable) {
        if (editable == null) {
            return new byte[0];
        }
        int len = editable.length();
        if (len == 0) {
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
        for (int i = 0; i < len; i++) {
            ed.replace(i, i + 1, "\0");
        }
        ed.clear();
    }

    private static String localPermLabel(String wire) {
        for (String[] e : NORMAL_LOCAL_PERMS) {
            if (e[0].equals(wire)) return e[1] + "（普通）";
        }
        for (String[] e : HIGH_RISK_LOCAL_PERMS) {
            if (e[0].equals(wire)) return e[1] + "（高风险）";
        }
        return wire;
    }

    private static String presetLabel(String preset) {
        if ("temporary".equals(preset)) return "临时";
        if ("incognito".equals(preset)) return "无痕";
        if ("script".equals(preset)) return "脚本";
        if ("custom".equals(preset)) return "自定义";
        return "个人";
    }

    private void finishWithLoginDecision(String decisionJson) {
        if (finished) {
            return;
        }
        finished = true;
        if (timeoutTask != null) {
            handler.removeCallbacks(timeoutTask);
        }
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
        if (timeoutTask != null) {
            handler.removeCallbacks(timeoutTask);
            timeoutTask = null;
        }
        Intent data = new Intent();
        data.putExtra(EXTRA_PASSWORD, password);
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
        if (finished) return;
        finished = true;
        if (timeoutTask != null) {
            handler.removeCallbacks(timeoutTask);
            timeoutTask = null;
        }
        setResult(resultCode, buildResultIntent(choice));
        finish();
        overridePendingTransition(android.R.anim.fade_in, android.R.anim.fade_out);
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        finishWithResult(RESULT_CANCELED, (loginMode || manageMode) ? -1 : 0);
    }

    @Override
    protected void onDestroy() {
        clearPasswordFields();
        if (timeoutTask != null) {
            handler.removeCallbacks(timeoutTask);
            timeoutTask = null;
        }
        super.onDestroy();
    }
}
