package org.daydream.nativeapp;

import android.app.Activity;
import android.content.Intent;
import android.content.ActivityNotFoundException;
import android.content.pm.ActivityInfo;
import android.os.Bundle;
import android.net.Uri;
import android.webkit.*;
import android.widget.TextView;
import android.widget.Toast;
import java.io.*;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public final class HotelActivity extends Activity {
    static { System.loadLibrary("daydream_native"); }
    private static native String start(String root, String product);
    private static native void stop();
    private WebView browser;

    // Only called by the Rust host via JNI. Never exposed to JavaScript.
    private static byte[] deviceSeal(String label, int action, byte[] data) {
        try {
            if (!label.matches("[0-9a-f]{64}") || data.length > 5*1024*1024) return null;
            String alias="ddh.device.v1."+label;
            KeyStore store=KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            if (action==3) {
                store.deleteEntry(alias);
                return new byte[0];
            }
            if (action!=1 && action!=2) return null;
            SecretKey key;
            if (store.containsAlias(alias)) {
                key=(SecretKey)store.getKey(alias,null);
            } else {
                if (action!=1) return null;
                KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
                generator.init(new KeyGenParameterSpec.Builder(alias,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setRandomizedEncryptionRequired(true).build());
                key=generator.generateKey();
            }
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            byte[] aad=alias.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if (action==1) {
                cipher.init(Cipher.ENCRYPT_MODE,key);
                cipher.updateAAD(aad);
                byte[] iv=cipher.getIV();
                if (iv.length!=12) return null;
                byte[] sealed=cipher.doFinal(data);
                byte[] result=java.util.Arrays.copyOf(iv,iv.length+sealed.length);
                System.arraycopy(sealed,0,result,iv.length,sealed.length);
                return result;
            }
            if (data.length<28) return null;
            cipher.init(Cipher.DECRYPT_MODE,key,new GCMParameterSpec(128,data,0,12));
            cipher.updateAAD(aad);
            return cipher.doFinal(data,12,data.length-12);
        } catch (java.security.GeneralSecurityException | IOException | RuntimeException unavailable) {
            return null;
        } finally {
            java.util.Arrays.fill(data,(byte)0);
        }
    }


    private void extract(String name, File root) throws IOException {
        String[] names = getAssets().list(name);
        File target = new File(root, name);
        if (!target.getCanonicalPath().startsWith(root.getCanonicalPath()+File.separator)) throw new IOException();
        if (names != null && names.length > 0) {
            if (!target.isDirectory() && !target.mkdirs()) throw new IOException();
            for (String child : names) extract(name+"/"+child,root);
        } else {
            try (InputStream input=getAssets().open(name); OutputStream out=new FileOutputStream(target)) {
                byte[] buf=new byte[65536];
                for(int n;(n=input.read(buf))!=-1;) out.write(buf,0,n);
            }
        }
    }


    private static volatile HotelActivity owner;
    private volatile boolean foreground;
    // JNI only. The activation is never passed through the business WebView.
    private static boolean openApproval(String url,String token) {
        HotelActivity activity=owner;
        if(activity==null||!activity.foreground||activity.isFinishing()||activity.isDestroyed()||
            url==null||token==null||!ApprovalActivity.valid(Uri.parse(url)))return false;
        try {
            Intent target;
            if(token.isEmpty()){
                target=new Intent(Intent.ACTION_VIEW,Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE);
            } else {
                if(!token.matches("[A-Za-z0-9_-]{43}"))return false;
                target=new Intent(activity,ApprovalActivity.class)
                    .putExtra("target",url).putExtra("activation",token);
            }
            activity.startActivity(target);
            return true;
        } catch (RuntimeException rejected){ return false; }
    }
    private android.app.AlertDialog scopeDialog;

    // Called by a Rust worker after the hotel confirmed the traveler identity.
    // No JavaScript interface, account token, saved instance state or preference.
    private static int chooseForLogin(String summary){return ask(summary,false);}
    private static int chooseForRead(String summary){return ask(summary,true);}
    private static int ask(String summary,boolean privacy) {
        HotelActivity activity = owner;
        if (activity == null || android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) return 0;
        long until = android.os.SystemClock.elapsedRealtime() + 110000;
        java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicInteger result = new java.util.concurrent.atomic.AtomicInteger(0);
        try {
            while (owner == activity && !activity.foreground && android.os.SystemClock.elapsedRealtime() < until) {
                Thread.sleep(150);
            }
            activity.runOnUiThread(() -> {
                if (activity != owner || !activity.foreground || activity.isDestroyed() ||
                        activity.isFinishing() || activity.scopeDialog != null ||
                        android.os.SystemClock.elapsedRealtime() >= until || done.getCount() == 0) {
                    done.countDown();
                    return;
                }
                android.widget.LinearLayout layout = new android.widget.LinearLayout(activity);
                layout.setOrientation(android.widget.LinearLayout.VERTICAL);
                int padding = Math.round(22 * activity.getResources().getDisplayMetrics().density);
                layout.setPadding(padding, padding / 2, padding, 0);
                TextView scope = new TextView(activity);
                scope.setText(summary);
                layout.addView(scope);
                if(privacy){
                    String[] names={"单次","本次运行（前端）","不再问（后端）"};
                    for(int i=0;i<names.length;i++){
                        int choice=i+1;
                        android.widget.Button button=new android.widget.Button(activity);
                        button.setText(names[i]);
                        button.setFilterTouchesWhenObscured(true);
                        button.setOnClickListener(v->{
                           android.app.AlertDialog current=activity.scopeDialog;
                           if(activity==owner && activity.foreground && current!=null && current.isShowing()
                             && v.getRootView()==current.getWindow().getDecorView()
                             && android.os.SystemClock.elapsedRealtime()<until){
                                result.set(choice);
                                current.dismiss();
                           }
                        });
                        layout.addView(button);
                    }
                    android.widget.ScrollView content=new android.widget.ScrollView(activity);
                    content.addView(layout);
                    android.app.AlertDialog prompt=new android.app.AlertDialog.Builder(activity)
                      .setTitle("即将读取本地隐私数据").setView(content).create();
                    prompt.setOnDismissListener(d->{
                        if(activity.scopeDialog==d)activity.scopeDialog=null;
                        done.countDown();
                    });
                    activity.scopeDialog=prompt;
                    prompt.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
                    prompt.show();
                    layout.postDelayed(()->{if(activity.scopeDialog==prompt)prompt.dismiss();},Math.max(0,until-android.os.SystemClock.elapsedRealtime()));
                    return;
                }
                android.widget.CheckBox local = new android.widget.CheckBox(activity);
                android.widget.CheckBox device = new android.widget.CheckBox(activity);
                local.setText("自动允许本地隐私数据读取");
                device.setText("自动允许设备权限");
                local.setFilterTouchesWhenObscured(true);
                device.setFilterTouchesWhenObscured(true);
                layout.addView(local);
                layout.addView(device);
                android.widget.ScrollView scroll = new android.widget.ScrollView(activity);
                scroll.addView(layout);
                android.app.AlertDialog dialog = new android.app.AlertDialog.Builder(activity)
                        .setTitle("本次登录的本机权限")
                        .setView(scroll)
                        .setNegativeButton("保持关闭", null)
                        .setPositiveButton("继续", (d, which) -> {
                            if (activity == owner && activity.foreground && activity.scopeDialog == d &&
                                    android.os.SystemClock.elapsedRealtime() < until) {
                                result.set((local.isChecked() ? 1 : 0) | (device.isChecked() ? 2 : 0));
                            }
                        }).create();
                dialog.setOnDismissListener(d -> {
                    if (activity.scopeDialog == d) activity.scopeDialog = null;
                    done.countDown();
                });
                activity.scopeDialog = dialog;
                dialog.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
                dialog.show();
                dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setFilterTouchesWhenObscured(true);
                layout.postDelayed(() -> {
                    if (activity.scopeDialog == dialog) dialog.dismiss();
                }, Math.max(0, until - android.os.SystemClock.elapsedRealtime()));
            });
            return done.await(Math.max(0, until - android.os.SystemClock.elapsedRealtime()),
                    java.util.concurrent.TimeUnit.MILLISECONDS) ? result.get() : 0;
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            return 0;
        } finally {
            done.countDown();
        }
    }
    @Override protected void onResume() {
        super.onResume();
        foreground = true;
    }
    @Override protected void onPause() {
        foreground = false;
        if (scopeDialog != null) scopeDialog.dismiss();
        super.onPause();
    }
    @Override public void onCreate(Bundle state) {
        owner = this;
        super.onCreate(state);
        if (getResources().getConfiguration().smallestScreenWidthDp < 600) {
            setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_PORTRAIT);
        }
        TextView status=new TextView(this);
        status.setText("正在打开白日梦酒店…");
        setContentView(status);
        new Thread(()->{
            try {
                File root=new File(getNoBackupFilesDir(),"ui-"+BuildConfig.VERSION_CODE);
                if (!root.isDirectory() && !root.mkdirs()) throw new IOException();
                extract("index.html",root);
                extract("assets",root);
                extract("device",root);
                runOnUiThread(()->{
                    if (isDestroyed()||isFinishing()) return;
                    String url=start(root.getAbsolutePath(),BuildConfig.PRODUCT);
                    if (url == null) { status.setText("客户端内核无法启动，请重新打开。"); return; }
                    show(url);
                });
            } catch(IOException e){runOnUiThread(()->status.setText("无法加载界面，请检查存储空间。"));}
        }).start();
    }
    @SuppressWarnings("deprecation")
    private static void applyLegacyInsets(android.view.View v, android.view.WindowInsets insets) {
        v.setPadding(insets.getSystemWindowInsetLeft(),insets.getSystemWindowInsetTop(),
            insets.getSystemWindowInsetRight(),insets.getSystemWindowInsetBottom());
    }
    private void show(String url){
        Uri entry=Uri.parse(url);
        browser=new WebView(this);
        WebSettings s=browser.getSettings();
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        browser.setWebViewClient(new WebViewClient(){
            @Override public boolean shouldOverrideUrlLoading(WebView w, WebResourceRequest req){
                Uri u=req.getUrl();
                if(entry.getScheme().equals(u.getScheme()) && entry.getAuthority().equals(u.getAuthority())) return false;
                if(req.isForMainFrame() && req.hasGesture() && "https".equals(u.getScheme())){
                    try {
                        Intent auth = new Intent(Intent.ACTION_VIEW,u).addCategory(Intent.CATEGORY_BROWSABLE);
                        if ("ddh-internal".equals(u.getFragment())) {
                            if (!u.getPath().matches("/_ddh/start/[A-Za-z0-9_-]{43}") ||
                                u.getUserInfo()!=null || u.getQuery()!=null) return true;
                            Intent probe = new Intent(Intent.ACTION_VIEW,Uri.parse("https://example.invalid"))
                                .addCategory(Intent.CATEGORY_BROWSABLE);
                            android.content.ComponentName handler=probe.resolveActivity(getPackageManager());
                            if (handler==null) throw new ActivityNotFoundException();
                            String pkg=handler.getPackageName();
                            Intent tabs=new Intent("android.support.customtabs.action.CustomTabsService").setPackage(pkg);
                            if (getPackageManager().resolveService(tabs,0)==null) {
                                Toast.makeText(HotelActivity.this,"默认浏览器不支持隔离认证标签页。",Toast.LENGTH_LONG).show();
                                return true;
                            }
                            Bundle options = new Bundle();
                            options.putBinder("android.support.customtabs.extra.SESSION",null);
                            auth.setData(u.buildUpon().fragment(null).build()).setPackage(pkg).putExtras(options)
                                .putExtra("android.support.customtabs.extra.TITLE_VISIBILITY",1);
                        }
                        startActivity(auth);
                    }
                    catch(ActivityNotFoundException e){Toast.makeText(HotelActivity.this,"找不到系统浏览器",Toast.LENGTH_LONG).show();}
                }
                return true;
            }
        });
        browser.setOnApplyWindowInsetsListener((v,insets)->{
            if (android.os.Build.VERSION.SDK_INT>=30) {
                android.graphics.Insets safe=insets.getInsets(
                    android.view.WindowInsets.Type.systemBars() | android.view.WindowInsets.Type.displayCutout());
                v.setPadding(safe.left,safe.top,safe.right,safe.bottom);
            } else {
                applyLegacyInsets(v,insets);
            }
            return insets;
        });
        setContentView(browser);
        browser.loadUrl(url);
    }
    @Override protected void onDestroy(){
        if(owner==this) owner=null;
        if(browser!=null){browser.stopLoading();browser.destroy();stop();}
        super.onDestroy();
    }
}
