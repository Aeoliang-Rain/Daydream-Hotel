package org.daydream.nativeapp;

import android.app.Activity;
import android.net.Uri;
import android.os.Bundle;
import android.view.WindowManager;
import android.webkit.CookieManager;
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
    static boolean valid(Uri url) {
        return "https".equals(url.getScheme()) && url.getHost()!=null
            && url.getUserInfo()==null && url.getQuery()==null && url.getFragment()==null
            && url.getEncodedPath()!=null
            && url.getEncodedPath().matches("/_ddh/privacy/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");
    }
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        String raw=getIntent().getStringExtra("target");
        String token=getIntent().getStringExtra("activation");
        getIntent().removeExtra("activation");
        if(state!=null||raw==null||!valid(Uri.parse(raw))||token==null||
                !token.matches("[A-Za-z0-9_-]{43}")) {
            finish();return;
        }
        Uri target=Uri.parse(raw);
        if(!isolated){
            WebView.setDataDirectorySuffix("hotel-approval");
            isolated=true;
        }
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
        setContentView(view);
        CookieManager jar=CookieManager.getInstance();
        jar.setAcceptThirdPartyCookies(view,false);
        jar.removeAllCookies(ignored->{
            if(!isFinishing() && approval==view)
                view.loadUrl(raw,Collections.singletonMap("x-hotel-approval",token));
        });
    }
    @Override protected void onDestroy(){
        if(approval!=null){
            approval.stopLoading();
            approval.clearHistory();
            approval.destroy();
            approval=null;
            CookieManager.getInstance().removeAllCookies(null);
        }
        super.onDestroy();
    }
}
