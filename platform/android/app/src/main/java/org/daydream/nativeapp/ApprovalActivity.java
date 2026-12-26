package org.daydream.nativeapp;

import android.app.Activity;
import android.content.res.Configuration;
import android.net.Uri;
import android.os.Bundle;
import android.view.Window;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.io.ByteArrayInputStream;
import java.util.Collections;

// This non-exported process has its own cookie store. Only a fresh, native
// activation can load the exact hotel approval form. No JavaScript bridge.
public final class ApprovalActivity extends Activity {
    private static boolean isolated;
    private WebView approval;
    private DaydreamUi.TrustedWebModal modal;

    static boolean shouldAbortOnMainFrameError(boolean isForMainFrame) {
        return isForMainFrame;
    }

    static boolean valid(Uri url) {
        return url != null && validParts(
            url.getScheme(), url.getHost(), url.getUserInfo(),
            url.getQuery(), url.getFragment(), url.getEncodedPath());
    }
    static boolean validParts(
            String scheme, String host, String userInfo,
            String query, String fragment, String encodedPath) {
        return "https".equals(scheme) && host!=null && !host.isEmpty()
            && userInfo==null && query==null && fragment==null
            && encodedPath!=null
            && encodedPath.matches("/_ddh/(?:privacy|manage)/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");
    }
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        String raw=getIntent().getStringExtra("target");
        String token=getIntent().getStringExtra("activation");
        int tunnel=getIntent().getIntExtra("tunnel",-1);
        getIntent().removeExtra("activation");
        getIntent().removeExtra("target");
        if(state!=null||raw==null||!valid(Uri.parse(raw))||token==null||
                (tunnel==0?!token.matches("[A-Za-z0-9_-]{43}"):
                (tunnel<1024||tunnel>65535||!token.isEmpty()))) {
            finish();return;
        }
        Uri target=Uri.parse(raw);
        if(!isolated){
            WebView.setDataDirectorySuffix("hotel-approval");
            isolated=true;
        }
        boolean night = DaydreamUi.isNight(this);
        WebView view=new WebView(this);
        approval=view;
        WebSettings config=view.getSettings();
        config.setJavaScriptEnabled(false);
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
                android.widget.Toast.makeText(ApprovalActivity.this,"无法验证酒店证书，请检查酒店地址。",android.widget.Toast.LENGTH_LONG).show();
                finish();
            }
            @Override public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError error) {
                if (r != null && shouldAbortOnMainFrameError(r.isForMainFrame())) {
                    v.stopLoading();
                    v.loadUrl("about:blank");
                    android.widget.Toast.makeText(ApprovalActivity.this,"无法连接酒店授权页，请稍后重试。",android.widget.Toast.LENGTH_LONG).show();
                    finish();
                }
            }
            @Override public boolean shouldOverrideUrlLoading(WebView v,WebResourceRequest r){
                return !r.isForMainFrame() || !target.equals(r.getUrl());
            }
            @Override public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest r){
                Uri u=r.getUrl();
                boolean form=r.isForMainFrame() && target.equals(u)
                    && ("POST".equals(r.getMethod())||"GET".equals(r.getMethod()));
                boolean asset=!r.isForMainFrame() && "GET".equals(r.getMethod())
                    && "https".equals(u.getScheme()) && target.getEncodedAuthority().equals(u.getEncodedAuthority())
                    && u.getQuery()==null && u.getFragment()==null
                    && ("/_ddh/privacy-assets/logo.svg".equals(u.getEncodedPath()) ||
                    "/_ddh/privacy-assets/hotel.woff2".equals(u.getEncodedPath()));
                if(form||asset)return null;
                return new WebResourceResponse("text/plain","utf-8",403,"Forbidden",Collections.emptyMap(),new ByteArrayInputStream(new byte[0]));
            }
        });
        modal = DaydreamUi.attachTrustedWebModal(this, view, target, night);
        CookieManager jar=CookieManager.getInstance();
        jar.setAcceptThirdPartyCookies(view,false);
        jar.removeAllCookies(ignored->{
            if(!isFinishing() && approval==view)LoginActivity.route(this,tunnel,0,()->{
                if(!isFinishing() && approval==view) {
                    if(tunnel!=0)view.loadUrl(raw);
                    else view.loadUrl(raw,Collections.singletonMap("x-hotel-approval",token));
                }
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
        if(approval!=null){
            approval.stopLoading();
            approval.clearCache(true);
            approval.clearHistory();
            approval.destroy();
            approval=null;
            CookieManager.getInstance().removeAllCookies(null);
        }
        super.onDestroy();
    }
}
