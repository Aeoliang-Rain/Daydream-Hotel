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
                    try { startActivity(new Intent(Intent.ACTION_VIEW,u).addCategory(Intent.CATEGORY_BROWSABLE)); }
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
