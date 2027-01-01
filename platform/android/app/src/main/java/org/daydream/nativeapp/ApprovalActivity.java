package org.daydream.nativeapp;

import android.net.Uri;

public final class ApprovalActivity extends ProtectedActivity {
    @Override boolean isLogin() { return false; }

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
}
