package org.daydream.nativeapp;

import android.app.Activity;
import android.content.res.Configuration;
import android.net.Uri;
import android.os.Bundle;
import android.view.Window;
import android.view.WindowManager;
import android.webkit.*;
import android.widget.Toast;
import androidx.webkit.ProxyConfig;
import androidx.webkit.ProxyController;
import androidx.webkit.WebViewFeature;
import java.io.ByteArrayInputStream;
import java.util.Collections;

// Launched exclusively by the Rust login handler. Never host a guest or expose
// a JS bridge, a route credential, an OAuth token or the client session here.
public final class LoginActivity extends Activity {
    private WebView browser;
    private DaydreamUi.TrustedWebModal modal;
    private static boolean prepared;

    static boolean valid(Uri uri) {
        return "https".equals(uri.getScheme()) && uri.getHost()!=null && uri.getUserInfo()==null &&
            uri.getQuery()==null && uri.getFragment()==null && uri.getEncodedPath()!=null &&
            uri.getEncodedPath().matches("/_ddh/start/[a-zA-Z0-9_-]{43}");
    }
    private static boolean same(Uri target,Uri uri) {
        return "https".equals(uri.getScheme()) && target.getEncodedAuthority().equals(uri.getEncodedAuthority());
    }
    static boolean callback(Uri uri, int port) {
        return uri != null && isCallbackParts(
            uri.getScheme(), uri.getEncodedAuthority(), uri.getEncodedPath(),
            uri.getQuery(), uri.getFragment(), port);
    }
    static boolean isCallbackParts(
            String scheme, String authority, String path, String query, String fragment, int port) {
        return "http".equals(scheme) && ("127.0.0.1:" + port).equals(authority) &&
            "/client/callback".equals(path) && fragment == null && query != null;
    }
    static boolean callbackDone(Uri uri, int port) {
        return uri != null && isCallbackDoneParts(
            uri.getScheme(), uri.getEncodedAuthority(), uri.getEncodedPath(),
            uri.getQuery(), uri.getFragment(), port);
    }
    static boolean isCallbackDoneParts(
            String scheme, String authority, String path, String query, String fragment, int port) {
        return "http".equals(scheme) && ("127.0.0.1:" + port).equals(authority) &&
            "/client/callback/done".equals(path) && fragment == null && query == null;
    }
    static void route(Activity owner,int tunnel,int callback,Runnable ready) {
        Runnable failed=()->{
            Toast.makeText(owner,"无法建立隔离认证通道，请检查系统 WebView 版本。",Toast.LENGTH_LONG).show();
            owner.finish();
        };
        if(tunnel==0){
            try{
                if(WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)){
                    ProxyController.getInstance().clearProxyOverride(owner.getMainExecutor(),ready);
                }else ready.run();
            }catch(RuntimeException|LinkageError unsupported){failed.run();}
            return;}
        try {
            if(tunnel<1024||tunnel>65535||!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)){
                failed.run();return;
            }
            ProxyConfig.Builder cfg=new ProxyConfig.Builder()
                .addProxyRule("http://127.0.0.1:"+tunnel).removeImplicitRules();
            if(callback!=0)cfg.addBypassRule("http://127.0.0.1:"+callback);
            ProxyController.getInstance().setProxyOverride(cfg.build(),owner.getMainExecutor(),ready);
        }catch(RuntimeException|LinkageError unsupported){failed.run();}
    }
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        String raw=getIntent().getStringExtra("target");
        int port=getIntent().getIntExtra("callback",0);
        int tunnel=getIntent().getIntExtra("tunnel",-1);
        getIntent().removeExtra("target");
        if(state!=null||raw==null||!valid(Uri.parse(raw))||port<1024||port>65535||
            (tunnel!=0&&tunnel!=port)){finish();return;}
        Uri target=Uri.parse(raw);
        if(!prepared){
            WebView.setDataDirectorySuffix("hotel-login");
            prepared=true;
        }
        boolean night = DaydreamUi.isNight(this);
        WebView view=new WebView(this);
        browser=view;
        WebSettings config=view.getSettings();
        config.setJavaScriptEnabled(true);
        config.setDomStorageEnabled(false);
        config.setAllowContentAccess(false);
        config.setAllowFileAccess(false);
        config.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        config.setCacheMode(WebSettings.LOAD_NO_CACHE);
        view.setSaveEnabled(false);
        view.setDownloadListener((a,b,c,d,e)->{});
        view.setWebViewClient(new WebViewClient(){
            @Override public void onReceivedSslError(WebView v,android.webkit.SslErrorHandler handler,android.net.http.SslError error) {
                handler.cancel();
                android.widget.Toast.makeText(LoginActivity.this,"无法验证酒店证书，请检查酒店地址。",android.widget.Toast.LENGTH_LONG).show();
                finish();
            }
            @Override public boolean shouldOverrideUrlLoading(WebView v,WebResourceRequest r){
                Uri uri=r.getUrl();
                return !same(target,uri)
                    && !(r.isForMainFrame() && (callback(uri,port) || callbackDone(uri,port)));
            }
            @Override public WebResourceResponse shouldInterceptRequest(WebView v,WebResourceRequest r){
                Uri uri=r.getUrl();
                if(same(target,uri)||(r.isForMainFrame()&&"GET".equals(r.getMethod())
                    &&(callback(uri,port)||callbackDone(uri,port))))return null;
                return new WebResourceResponse("text/plain","utf-8",403,"Forbidden",Collections.emptyMap(),new ByteArrayInputStream(new byte[0]));
            }
            @Override public void onPageFinished(WebView v,String url) {
                if(url==null)return;
                Uri finished = Uri.parse(url);
                if (!isFinishing() && (callback(finished, port) || callbackDone(finished, port))) {
                    setResult(RESULT_OK);
                    finish();
                }
            }
            @Override public void onReceivedError(WebView v, WebResourceRequest r,WebResourceError error) {
                if(r.isForMainFrame()){
                    Toast.makeText(LoginActivity.this,"认证连接中断，请返回酒店重试。",Toast.LENGTH_LONG).show();
                    finish();
                }
            }
        });
        modal = DaydreamUi.attachTrustedWebModal(this, view, target, night);
        CookieManager jar=CookieManager.getInstance();
        jar.setAcceptThirdPartyCookies(view,false);
        jar.removeAllCookies(ignored->{
            if(!isFinishing() && browser==view)route(this,tunnel,port,()->{
                if(!isFinishing() && browser==view)view.loadUrl(raw);
            });
        });
    }
    @Override public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        if (modal != null) {
            modal.applyTheme(this, DaydreamUi.isNight(newConfig));
            modal.applyWindowSize(this);
        }
    }
    @Override protected void onDestroy(){
        modal = null;
        if(browser!=null){
            browser.stopLoading();
            browser.clearHistory();
            browser.clearCache(true);
            browser.destroy();
            browser=null;
            CookieManager.getInstance().removeAllCookies(null);
        }
        super.onDestroy();
    }
}
