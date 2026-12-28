package org.daydream.nativeapp;

import android.Manifest;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.webkit.GeolocationPermissions;
import android.webkit.PermissionRequest;
import android.webkit.WebChromeClient;
import android.webkit.WebView;

// Only installed in the traveler shell. Never used by the isolated login page.
// Permission decisions are not persisted by WebView. The host separately
// restricts the declared mode and precision before delivering any sample.
final class LocationPermission extends WebChromeClient {
    static final int REQUEST = 6571;
    private final HotelActivity activity;
    private final WebView browser;
    private final String origin;
    final DocumentPicker files;
    private GeolocationPermissions.Callback pending;
    private String source;

    LocationPermission(HotelActivity activity, WebView browser, Uri entry) {
        this.activity = activity;
        this.browser = browser;
        files = new DocumentPicker(activity);
        this.origin = "http://127.0.0.1:" + entry.getPort();
    }

    boolean trusted(String caller) {
        if (!"traveler".equals(BuildConfig.PRODUCT) || !activity.activeHotel(browser) ||
            (!origin.equals(caller) && !(origin + "/").equals(caller))) return false;
        String page = browser.getUrl();
        if (page == null) return false;
        Uri uri = Uri.parse(page);
        String query = uri.getEncodedQuery();
        if (query != null && !query.matches("resume=[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"))
            return false;
        String path = uri.buildUpon().clearQuery().fragment(null).build().toString();
        return (origin + "/").equals(path) || (origin + "/index.html").equals(path);
    }

    @Override public boolean onShowFileChooser(WebView view, android.webkit.ValueCallback<Uri[]> callback,
            FileChooserParams params) {
        return view == browser && trusted(origin) && files.open(callback, params);
    }

    void resumeFiles() { files.resume(trusted(origin)); }

    @Override public void onPermissionRequest(PermissionRequest request) {
        if (!trusted(request.getOrigin().toString())) { request.deny(); return; }
        CaptureConsent.request(activity, request);
    }

    @Override public void onPermissionRequestCanceled(PermissionRequest request) {
        CaptureConsent.cancel(request);
    }

    private boolean granted() {
        return activity.checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION)
            == PackageManager.PERMISSION_GRANTED;
    }

    @Override public void onGeolocationPermissionsShowPrompt(String caller, GeolocationPermissions.Callback callback) {
        if (pending != null || !trusted(caller)) { callback.invoke(caller, false, false); return; }
        if (granted()) { callback.invoke(caller, true, false); return; }
        pending = callback;
        source = caller;
        try {
            activity.requestPermissions(new String[]{
                Manifest.permission.ACCESS_COARSE_LOCATION, Manifest.permission.ACCESS_FINE_LOCATION
            }, REQUEST);
        } catch (RuntimeException denied) { cancel(); }
    }

    @Override public void onGeolocationPermissionsHidePrompt() { cancel(); }
    void finishRequest() {
        // Permission results may arrive while the system prompt still has focus.
        browser.post(() -> resolve(granted() && trusted(source)));
    }
    void cancel() { resolve(false); }
    private void resolve(boolean allow) {
        GeolocationPermissions.Callback cb = pending;
        String caller = source;
        pending = null;
        source = null;
        if (cb != null) cb.invoke(caller, allow, false);
    }
}
