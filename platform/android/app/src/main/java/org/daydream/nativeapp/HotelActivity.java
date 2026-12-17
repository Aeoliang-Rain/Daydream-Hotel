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

public final class HotelActivity extends Activity {
    static { System.loadLibrary("daydream_native"); }
    private static native String start(String root, String product);
    private static native void stop();
    private WebView browser;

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

    @Override public void onCreate(Bundle state) {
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
            v.setPadding(insets.getSystemWindowInsetLeft(),insets.getSystemWindowInsetTop(),insets.getSystemWindowInsetRight(),insets.getSystemWindowInsetBottom());
            return insets;
        });
        setContentView(browser);
        browser.loadUrl(url);
    }
    @Override protected void onDestroy(){
        if(browser!=null){browser.stopLoading();browser.destroy();stop();}
        super.onDestroy();
    }
}
