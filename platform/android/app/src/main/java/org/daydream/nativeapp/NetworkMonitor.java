package org.daydream.nativeapp;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;

/** Process-scoped monitor shared across retained windows. Never exposes a
 * network name, device address, or location to a page or a hotel service. */
final class NetworkMonitor {
    private static native void networkChanged();
    private static boolean installed;

    private static final class Listener extends ConnectivityManager.NetworkCallback {
        volatile boolean active;
        private void invalidate() {
            if (active) networkChanged();
        }
        @Override public void onAvailable(Network network) { invalidate(); }
        @Override public void onLost(Network network) { invalidate(); }
        @Override public void onLinkPropertiesChanged(Network network, LinkProperties properties) {
            invalidate();
        }
        @Override public void onBlockedStatusChanged(Network network, boolean blocked) {
            invalidate();
        }
    }

    static synchronized void install(Context app) {
        if (installed) return;
        ConnectivityManager manager = app.getSystemService(ConnectivityManager.class);
        if (manager == null) return;
        Listener primary = new Listener();
        Listener local = new Listener();
        boolean registered = false;
        try {
            manager.registerDefaultNetworkCallback(primary);
            registered = true;
            // A LAN can change while cellular remains the default route.
            NetworkRequest networks = new NetworkRequest.Builder()
                    .clearCapabilities()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
                    .build();
            manager.registerNetworkCallback(networks, local);
            primary.active = true;
            local.active = true;
            installed = true;
            networkChanged();
        } catch (RuntimeException failure) {
            if (registered) {
                try { manager.unregisterNetworkCallback(primary); }
                catch (RuntimeException ignored) { }
            }
            // No generation is issued. A later window may retry setup.
        }
    }
    private NetworkMonitor() { }
}
