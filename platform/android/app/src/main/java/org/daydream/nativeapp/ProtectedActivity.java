package org.daydream.nativeapp;

import android.app.Activity;
import android.content.res.Configuration;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.webkit.*;
import android.widget.Toast;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebSettingsCompat;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.AtomicInteger;

// One private process per purpose. Both processes are non-exported. They
// render only the document granted by the backend and cannot route requests.
abstract class ProtectedActivity extends Activity {
    abstract boolean isLogin();
    private static final String CHANNEL = "DayDreamOperation";
    private static final int OPEN = 1, RESOURCE = 2, READ = 3, SUBMIT = 4, RETURN = 5;
    private static boolean prepared;
    private static boolean occupied;
    private boolean acquired;
    private WebView web;
    private DaydreamUi.TrustedWebModal modal;
    private ProtectedChannel.Client peer;
    private Uri target;
    private String origin;
    private final AtomicReference<Document> primary = new AtomicReference<>();
    private final AtomicInteger pending = new AtomicInteger();
    private final AtomicBoolean returning = new AtomicBoolean();
    private final ExecutorService work = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());
    private volatile boolean closing;
    private int port;

    private static final class Document {
        final int status;
        final String url;
        final Map<String,String> headers = new HashMap<>();
        final byte[] frame;
        final int start;

        Document(byte[] bytes) throws Exception {
            int end = 0;
            while (end < bytes.length && end <= 32768 && bytes[end] != 10) end++;
            if (end == bytes.length || end > 32768) throw new IOException();
            JSONObject meta = new JSONObject(new String(bytes,0,end,StandardCharsets.UTF_8));
            status = meta.getInt("status");
            if (status < 200 || status >= 600 || status / 100 == 3) throw new IOException();
            url = meta.isNull("document") ? null : meta.getString("document");
            JSONObject fields = meta.getJSONObject("headers");
            for (Iterator<String> it = fields.keys(); it.hasNext();) {
                String name = it.next();
                headers.put(name, fields.getString(name));
            }
            headers.put("cache-control","no-store");
            headers.put("referrer-policy","no-referrer");
            frame = bytes;
            start = end + 1;
        }

        WebResourceResponse response() {
            String mime = headers.getOrDefault("content-type","application/octet-stream")
                    .split(";",2)[0].trim().toLowerCase(Locale.ROOT);
            String charset = mime.startsWith("text/") || mime.endsWith("+xml") ? "UTF-8" : null;
            InputStream body = new ByteArrayInputStream(frame,start,frame.length-start) {
                @Override public void close() { Arrays.fill(frame,(byte)0); }
            };
            return new WebResourceResponse(mime,charset,status,status<400?"OK":"Denied",headers,body);
        }

        void wipe() { Arrays.fill(frame,(byte)0); }
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        if (Build.VERSION.SDK_INT >= 31) getWindow().setHideOverlayWindows(true);
        Bundle extras = getIntent().getExtras();
        getIntent().replaceExtras((Bundle)null);
        if (state != null || occupied || extras == null || !getPackageName().equals(getCallingPackage())) {
            finish();
            return;
        }
        occupied = acquired = true;
        try {
            peer = new ProtectedChannel.Client(extras, isLogin());
            if (!prepared) {
                WebView.setDataDirectorySuffix(isLogin() ? "hotel-login" : "hotel-approval");
                WebView.setWebContentsDebuggingEnabled(false);
                prepared = true;
            }
            for (String feature : new String[]{WebViewFeature.WEB_MESSAGE_LISTENER,
                    WebViewFeature.WEB_MESSAGE_ARRAY_BUFFER,WebViewFeature.DOCUMENT_START_SCRIPT}) {
                if (!WebViewFeature.isFeatureSupported(feature)) {
                    fail("当前系统 WebView 不支持安全交互，请更新后重试。");
                    return;
                }
            }
            work.execute(() -> {
                try {
                    Document document = new Document(peer.call(new byte[]{OPEN}));
                    main.post(() -> present(document));
                } catch (Exception failure) { unavailable(); }
            });
            main.postDelayed(check,350);
        } catch (Exception | LinkageError failure) { unavailable(); }
    }

    private final Runnable check = new Runnable() {
        @Override public void run() {
            if (closing || isFinishing()) return;
            int status = peer.status();
            if (status == 2 && isLogin()) { accepted(); return; }
            if (status != 1 && !returning.get()) { finish(); return; }
            main.postDelayed(this,350);
        }
    };

    private void present(Document document) {
        if (closing || isFinishing()) { document.wipe(); return; }
        try {
            target = Uri.parse(document.url);
            if (document.status != 200 || !document.headers.containsKey("content-security-policy")
                    || !(isLogin() ? LoginActivity.valid(target) : ApprovalActivity.valid(target)))
                throw new IOException();
            origin = "https://" + target.getEncodedAuthority();
            if (isLogin()) {
                Uri callback = Uri.parse(target.getQueryParameter("redirect_uri"));
                port = callback.getPort();
                if (!(callback.toString().equals("http://127.0.0.1:"+port+"/client/callback")
                        && port >= 1024 && port <= 65535)) throw new IOException();
            }
            web = new WebView(this);
            web.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
            web.setImportantForContentCapture(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS);
            web.setFilterTouchesWhenObscured(true);
            web.setSaveEnabled(false);
            web.setSaveFromParentEnabled(false);
            web.setOnLongClickListener(v -> true);
            web.setDownloadListener((a,b,c,d,e) -> {});
            web.setWebChromeClient(new WebChromeClient() {
                @Override public boolean onConsoleMessage(ConsoleMessage msg) { return true; }
                @Override public void onPermissionRequest(PermissionRequest permission) { permission.deny(); }
            });
            WebSettings settings = web.getSettings();
            settings.setAllowContentAccess(false);
            settings.setAllowFileAccess(false);
            settings.setBlockNetworkLoads(true);
            settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
            settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
            settings.setGeolocationEnabled(false);
            settings.setDomStorageEnabled(false);
            settings.setDatabaseEnabled(false);
            settings.setJavaScriptCanOpenWindowsAutomatically(false);
            settings.setSupportMultipleWindows(false);
            settings.setJavaScriptEnabled(true);
            settings.setSafeBrowsingEnabled(true);
            if (isLogin() && WebViewFeature.isFeatureSupported(WebViewFeature.WEB_AUTHENTICATION)) {
                WebSettingsCompat.setWebAuthenticationSupport(settings,
                        WebSettingsCompat.WEB_AUTHENTICATION_SUPPORT_FOR_APP);
            }
            CookieManager.getInstance().setAcceptThirdPartyCookies(web,false);
            CookieManager.getInstance().setAcceptCookie(false);
            CookieManager.getInstance().removeAllCookies(null);
            web.setWebViewClient(client);
            installMessaging();
            modal = DaydreamUi.attachTrustedWebModal(this,web,target,DaydreamUi.isNight(this));
            show(document);
        } catch (Exception | LinkageError failure) {
            document.wipe();
            unavailable();
        }
    }

    private void show(Document document) {
        if (closing || isFinishing() || !target.toString().equals(document.url)
                || !primary.compareAndSet(null,document)) {
            document.wipe();
            unavailable();
            return;
        }
        web.loadUrl(document.url);
    }

    private void installMessaging() throws IOException {
        int script = getResources().getIdentifier("protected_operations","raw",getPackageName());
        ByteArrayOutputStream code = new ByteArrayOutputStream();
        try (InputStream source = getResources().openRawResource(script)) {
            byte[] chunk = new byte[4096];
            int n;
            while ((n=source.read(chunk))!=-1) code.write(chunk,0,n);
        }
        WebViewCompat.addWebMessageListener(web, CHANNEL, Collections.singleton(origin),
            (view, message, source, top, reply) -> {
                if (closing || view != web || !top || !origin.equals(source.toString())
                        || !target.toString().equals(view.getUrl()) || returning.get()
                        || message.getType()!=WebMessageCompat.TYPE_ARRAY_BUFFER) return;
                byte[] bytes = message.getArrayBuffer();
                if (bytes == null) return;
                try {
                    if (bytes.length < 6 || bytes.length > ProtectedChannel.MAX_INPUT+4
                            || (bytes[4] != SUBMIT && !(bytes[4] == READ && isLogin()))
                            || pending.incrementAndGet()>8) {
                        unavailable();
                        return;
                    }
                    byte[] id = Arrays.copyOf(bytes,4);
                    byte[] packet = Arrays.copyOfRange(bytes,4,bytes.length);
                    work.execute(() -> {
                        try {
                            byte[] response = peer.call(packet);
                            if (!isLogin()) {
                                Document page = new Document(response);
                                main.post(() -> show(page));
                            } else {
                                byte[] wire = new byte[4+response.length];
                                System.arraycopy(id,0,wire,0,4);
                                System.arraycopy(response,0,wire,4,response.length);
                                Arrays.fill(response,(byte)0);
                                main.post(() -> {
                                    try {
                                        if (!closing && view==web && target.toString().equals(view.getUrl()))
                                            reply.postMessage(wire);
                                    } catch (RuntimeException ex) { unavailable(); }
                                    finally { Arrays.fill(wire,(byte)0); }
                                });
                            }
                        } catch (Exception ex) { unavailable(); }
                        finally { pending.decrementAndGet(); }
                    });
                } finally { Arrays.fill(bytes,(byte)0); }
            });
        WebViewCompat.addDocumentStartJavaScript(web,code.toString("UTF-8"),Collections.singleton(origin));
    }

    private boolean callback(Uri url) {
        return isLogin() && LoginActivity.isCallbackParts(url.getScheme(),url.getEncodedAuthority(),
                url.getEncodedPath(),url.getEncodedQuery(),url.getEncodedFragment(),port);
    }

    private boolean finishCallback(Uri url) {
        if (!callback(url) || closing || !returning.compareAndSet(false,true)) return false;
        byte[] packet = packet(RETURN,url.toString());
        work.execute(() -> {
            try {
                byte[] reply = peer.call(packet);
                if (reply.length==1 && reply[0]==1) main.post(this::accepted);
                else unavailable();
            } catch (IOException failure) { unavailable(); }
        });
        return true;
    }

    private static byte[] packet(int op, String value) {
        byte[] raw = value.getBytes(StandardCharsets.UTF_8);
        byte[] bytes = new byte[raw.length+1];
        bytes[0] = (byte)op;
        System.arraycopy(raw,0,bytes,1,raw.length);
        Arrays.fill(raw,(byte)0);
        return bytes;
    }

    private static WebResourceResponse denied() {
        return new WebResourceResponse("text/plain","UTF-8",403,"Forbidden",
                Collections.singletonMap("cache-control","no-store"),new ByteArrayInputStream(new byte[0]));
    }

    private final WebViewClient client = new WebViewClient() {
        @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
            if (!closing && r.isForMainFrame() && "GET".equals(r.getMethod())) {
                if (target.equals(r.getUrl()) && primary.get()!=null) return false;
                finishCallback(r.getUrl());
            }
            return true;
        }

        @Override public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest request) {
            Uri url = request.getUrl();
            if (closing || !"GET".equals(request.getMethod()) || request.isRedirect()) return denied();
            if (request.isForMainFrame()) {
                if (target.equals(url)) {
                    Document doc = primary.getAndSet(null);
                    if (doc!=null) return doc.response();
                }
                finishCallback(url);
                return denied();
            }
            if (!"https".equals(url.getScheme()) || !target.getEncodedAuthority().equals(url.getEncodedAuthority())
                    || url.getEncodedQuery()!=null || url.getFragment()!=null) return denied();
            String path = url.getEncodedPath();
            if (path==null || path.length()>128 || !path.startsWith(isLogin()
                    ? "/auth/v1/hotel/" : "/_ddh/privacy-assets/")) return denied();
            try {
                return new Document(peer.call(packet(RESOURCE,path))).response();
            } catch (Exception failure) { return denied(); }
        }

        @Override public void onReceivedSslError(WebView v,SslErrorHandler handler,android.net.http.SslError error) {
            handler.cancel();
            unavailable();
        }
        @Override public void onReceivedError(WebView v,WebResourceRequest r,WebResourceError error) {
            if (ApprovalActivity.shouldAbortOnMainFrameError(r.isForMainFrame()) && !returning.get()) unavailable();
        }
        @Override public void onPageFinished(WebView v,String url) {
            if (!closing && !isFinishing()) v.clearHistory();
        }
        @Override public boolean onRenderProcessGone(WebView v,RenderProcessGoneDetail detail) {
            unavailable();
            return true;
        }
    };

    private void accepted() {
        if (!closing && !isFinishing()) {
            setResult(RESULT_OK);
            finish();
        }
    }

    private void unavailable() { fail("认证交互已中断，请返回酒店重试。"); }

    private void fail(String message) {
        main.post(() -> {
            if (closing || isFinishing()) return;
            Toast.makeText(this,message,Toast.LENGTH_LONG).show();
            finish();
        });
    }

    @Override public void onConfigurationChanged(Configuration config) {
        super.onConfigurationChanged(config);
        if (modal != null) {
            modal.applyTheme(this,DaydreamUi.isNight(config));
            modal.applyWindowSize(this);
        }
    }

    @Override protected void onDestroy() {
        closing = true;
        modal = null;
        main.removeCallbacks(check);
        if (acquired) occupied = false;
        if (peer != null) peer.close();
        // Drain queued operations so every caller wipes its byte arrays.
        work.shutdown();
        Document doc = primary.getAndSet(null);
        if (doc != null) doc.wipe();
        if (web != null) {
            web.stopLoading();
            web.clearHistory();
            web.clearCache(true);
            web.destroy();
            web = null;
            CookieManager.getInstance().removeAllCookies(null);
        }
        super.onDestroy();
    }
}
