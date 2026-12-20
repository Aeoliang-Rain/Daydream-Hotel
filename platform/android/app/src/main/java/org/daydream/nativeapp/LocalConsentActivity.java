package org.daydream.nativeapp;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/**
 * Isolated native modal dialog for local privacy consent and local permission confirmation.
 * Runs in its own process (:localconsent) with FLAG_SECURE and zero WebView / JS bridge.
 *
 * Mode "read" (default): EXTRA_CHOICE 0 = cancel, 1 = 单次, 2 = 单运行, 3 = 永久（危险：不再问）.
 * Mode "login": RESULT_CANCELED + EXTRA_CHOICE -1 = cancel/rollback,
 *               RESULT_OK + EXTRA_CHOICE 0..=3 = confirmed local permission bitmask.
 */
public final class LocalConsentActivity extends Activity {
    public static final String EXTRA_TITLE = "title";
    public static final String EXTRA_SUMMARY = "summary";
    public static final String EXTRA_CHOICE = "choice";
    public static final String EXTRA_MODE = "mode";
    public static final String EXTRA_REQUEST_ID = "requestId";
    public static final String EXTRA_TIMEOUT_MS = "timeoutMs";

    public static final String MODE_READ = "read";
    public static final String MODE_LOGIN = "login";

    private static final long DEFAULT_TIMEOUT_MS = 110_000L;
    private static final long MAX_TIMEOUT_MS = 120_000L;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private Runnable timeoutTask;
    private String requestId;
    private boolean loginMode;
    private boolean finished;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setDimAmount(0.45f);
        setFinishOnTouchOutside(false);

        Intent incoming = getIntent();
        String mode = incoming != null ? incoming.getStringExtra(EXTRA_MODE) : null;
        loginMode = MODE_LOGIN.equals(mode);
        requestId = incoming != null ? incoming.getStringExtra(EXTRA_REQUEST_ID) : null;

        int cancelChoice = loginMode ? -1 : 0;
        setResult(RESULT_CANCELED, buildResultIntent(cancelChoice));

        if (savedInstanceState != null) {
            finish();
            return;
        }

        String titleText = incoming != null ? incoming.getStringExtra(EXTRA_TITLE) : null;
        if (titleText == null || titleText.isEmpty()) {
            titleText = loginMode ? "本次登录的本机权限" : "白日梦酒店 · 即将读取本地隐私数据";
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

        if (loginMode) {
            CheckBox localPrivacy = new CheckBox(this);
            localPrivacy.setText("自动允许本地隐私数据读取");
            localPrivacy.setFilterTouchesWhenObscured(true);
            bodyBox.addView(localPrivacy);

            CheckBox devicePerm = new CheckBox(this);
            devicePerm.setText("自动允许设备权限");
            devicePerm.setFilterTouchesWhenObscured(true);
            bodyBox.addView(devicePerm);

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
                int mask = (localPrivacy.isChecked() ? 1 : 0) | (devicePerm.isChecked() ? 2 : 0);
                finishWithResult(RESULT_OK, mask);
            });
            actions.addView(confirm);
            root.addView(actions);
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

    private Intent buildResultIntent(int choice) {
        Intent data = new Intent();
        data.putExtra(EXTRA_CHOICE, choice);
        if (requestId != null) {
            data.putExtra(EXTRA_REQUEST_ID, requestId);
        }
        return data;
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
        finishWithResult(RESULT_CANCELED, loginMode ? -1 : 0);
    }

    @Override
    protected void onDestroy() {
        if (timeoutTask != null) {
            handler.removeCallbacks(timeoutTask);
            timeoutTask = null;
        }
        super.onDestroy();
    }
}
