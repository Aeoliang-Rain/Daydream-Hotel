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
        if(browser!=null){browser.stopLoading();browser.destroy();stop();}
        super.onDestroy();
    }
}
