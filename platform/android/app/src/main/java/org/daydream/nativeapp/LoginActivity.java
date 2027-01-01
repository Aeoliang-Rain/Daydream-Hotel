package org.daydream.nativeapp;

import android.net.Uri;

public final class LoginActivity extends ProtectedActivity {
    @Override boolean isLogin() { return true; }

    static boolean valid(Uri uri) {
        return uri != null && "https".equals(uri.getScheme()) && uri.getHost()!=null
                && !uri.getHost().isEmpty() && uri.getUserInfo()==null
                && uri.getFragment()==null && "/auth/v1/oidc/authorize".equals(uri.getEncodedPath())
                && uri.getQueryParameters("redirect_uri").size()==1
                && uri.getQueryParameters("state").size()==1;
    }

    static boolean isCallbackParts(String scheme, String authority, String path,
            String query, String fragment, int port) {
        return port >= 1024 && port <= 65535 && "http".equals(scheme)
                && ("127.0.0.1:" + port).equals(authority)
                && "/client/callback".equals(path) && fragment == null
                && query != null && !query.isEmpty() && query.length() <= 8192;
    }
}
