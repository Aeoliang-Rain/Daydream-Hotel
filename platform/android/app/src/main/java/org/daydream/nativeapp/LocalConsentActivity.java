package org.daydream.nativeapp;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.Gravity;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/**
 * Isolated native modal dialog for local privacy consent and local permission confirmation.
 * Runs in its own process (:localconsent) with FLAG_SECURE and zero WebView / JS bridge.
 * Result extra "choice": 0 = cancel, 1 = once, 2 = running, 3 = permanent (danger action).
 */
public final class LocalConsentActivity extends Activity {
    public static final String EXTRA_TITLE = "title";
    public static final String EXTRA_SUMMARY = "summary";
    public static final String EXTRA_CHOICE = "choice";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setDimAmount(0.45f);
        setFinishOnTouchOutside(false);

        String titleText = getIntent().getStringExtra(EXTRA_TITLE);
        if (titleText == null || titleText.isEmpty()) {
            titleText = "白日梦酒店 · 本地权限确认";
        }
        String summaryText = getIntent().getStringExtra(EXTRA_SUMMARY);
        if (summaryText == null) {
            summaryText = "";
        }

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
        TextView body = new TextView(this);
        body.setText(summaryText);
        body.setTextSize(14f);
        scroll.addView(body);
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
        cancel.setOnClickListener(v -> finishWithChoice(0));
        primaryRow.addView(cancel);

        Button once = new Button(this);
        once.setText("单次");
        once.setOnClickListener(v -> finishWithChoice(1));
        primaryRow.addView(once);

        Button running = new Button(this);
        running.setText("单运行");
        running.setOnClickListener(v -> finishWithChoice(2));
        primaryRow.addView(running);
        root.addView(primaryRow);

        Button permanent = new Button(this);
        permanent.setText("永久（危险：不再问）");
        permanent.setAlpha(0.85f);
        permanent.setOnClickListener(v -> finishWithChoice(3));
        root.addView(permanent);

        setContentView(root);
        setResult(RESULT_CANCELED, new Intent().putExtra(EXTRA_CHOICE, 0));
    }

    private void finishWithChoice(int choice) {
        Intent data = new Intent();
        data.putExtra(EXTRA_CHOICE, choice);
        setResult(choice == 0 ? RESULT_CANCELED : RESULT_OK, data);
        finish();
        overridePendingTransition(android.R.anim.fade_in, android.R.anim.fade_out);
    }

    @Override
    public void onBackPressed() {
        finishWithChoice(0);
    }
}
