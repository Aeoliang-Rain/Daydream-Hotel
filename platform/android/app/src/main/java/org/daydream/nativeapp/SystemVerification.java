package org.daydream.nativeapp;

import android.app.Activity;
import android.app.Application;
import android.app.KeyguardManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Private JNI bridge. Never registered with a WebView or the exported intent handler. */
final class SystemVerification extends BroadcastReceiver implements Application.ActivityLifecycleCallbacks {
    private static final int ALLOWED = BiometricManager.Authenticators.BIOMETRIC_STRONG
        | BiometricManager.Authenticators.DEVICE_CREDENTIAL;
    private static final Handler UI = new Handler(Looper.getMainLooper());
    private static final SystemVerification MONITOR = new SystemVerification();
    private static native void nativeBind();
    // State is accessed on the UI thread only.
    private static boolean installed, resumed;
    private static HotelActivity owner;
    private static int port;
    private static long generation = 1;
    private static Check pending;

    static void install(HotelActivity activity, boolean foreground) {
        // Older Android cannot enforce our required combination.
        if (!"traveler".equals(BuildConfig.PRODUCT) || Build.VERSION.SDK_INT < 30) return;
        invalidate();
        owner = activity;
        port = 0;
        // The first-use notice may delay installation until after onResume.
        resumed = foreground;
        if (installed) return;
        Application app = activity.getApplication();
        try {
            IntentFilter events = new IntentFilter(Intent.ACTION_SCREEN_OFF);
            events.addAction(Intent.ACTION_SCREEN_ON);
            events.addAction(Intent.ACTION_USER_BACKGROUND);
            events.addAction(Intent.ACTION_USER_FOREGROUND);
            events.addAction(Intent.ACTION_SHUTDOWN);
            // System-only protected broadcasts. Keep the receiver process-local.
            if (Build.VERSION.SDK_INT >= 33) app.registerReceiver(MONITOR, events, Context.RECEIVER_NOT_EXPORTED);
            else app.registerReceiver(MONITOR, events);
            app.registerActivityLifecycleCallbacks(MONITOR);
            nativeBind();
            installed = true;
        } catch (RuntimeException | LinkageError unavailable) {
            installed = false;
        }
    }
    static void bind(HotelActivity activity, int localPort) {
        if (owner == activity) port = localPort;
    }
    private static void invalidate() {
        if (++generation <= 0) generation = 1;
        if (pending != null) pending.finish(false);
    }
    @Override public void onReceive(Context c, Intent i) { invalidate(); }
    @Override public void onActivityResumed(Activity a) { if (owner == a) resumed = true; }
    @Override public void onActivityPaused(Activity a) {
        if (owner != a) return;
        resumed = false;
        // The system credential screen can temporarily cover the host itself.
        // A successful result still needs the very same host to regain focus.
        if (pending == null) invalidate();
    }
    @Override public void onActivityDestroyed(Activity a) {
        if (owner != a) return;
        invalidate();
        owner = null;
        port = 0;
        resumed = false;
    }
    @Override public void onActivityCreated(Activity a, Bundle state) {}
    @Override public void onActivityStarted(Activity a) {}
    @Override public void onActivityStopped(Activity a) {}
    @Override public void onActivitySaveInstanceState(Activity a, Bundle state) {}

    private static boolean unlocked() {
        if (!installed || owner == null || owner.isFinishing() || owner.isDestroyed()) return false;
        KeyguardManager lock = owner.getSystemService(KeyguardManager.class);
        PowerManager power = owner.getSystemService(PowerManager.class);
        return power != null && power.isInteractive() && lock != null && lock.isDeviceSecure()
            && !lock.isDeviceLocked() && !lock.isKeyguardLocked();
    }
    private static boolean configured() {
        BiometricManager manager = owner.getSystemService(BiometricManager.class);
        return manager != null && manager.canAuthenticate(ALLOWED) == BiometricManager.BIOMETRIC_SUCCESS;
    }
    private static boolean focused(int requested) {
        return requested != 0 && port == requested && resumed && owner.hasWindowFocus();
    }

    private static final class Check extends BiometricPrompt.AuthenticationCallback {
        final int request;
        final long deadline = SystemClock.elapsedRealtime() + 60000;
        final CountDownLatch done = new CountDownLatch(1);
        final CancellationSignal abort = new CancellationSignal();
        volatile boolean expired;
        long start;
        long answer;
        Check(int request) { this.request = request; }

        void launch() {
            try {
                if (expired || pending != null || !unlocked() || !focused(request)
                    || !configured() || SystemClock.elapsedRealtime() >= deadline) {
                    finish(false);
                    return;
                }
                pending = this;
                start = generation;
                BiometricPrompt prompt = new BiometricPrompt.Builder(owner)
                    .setTitle("白日梦酒店 · 解锁本机加密仓")
                    .setAllowedAuthenticators(ALLOWED)
                    .setConfirmationRequired(true)
                    .build();
                prompt.authenticate(abort, owner.getMainExecutor(), this);
            } catch (RuntimeException failed) { finish(false); }
        }
        void finish(boolean ok) {
            if (done.getCount() == 0) return;
            if (pending == this) pending = null;
            answer = ok && !expired && SystemClock.elapsedRealtime() < deadline ? 1 : 0;
            done.countDown();
            if (answer == 0) {
                try { abort.cancel(); } catch (RuntimeException ignored) {}
            }
        }
        @Override public void onAuthenticationError(int code, CharSequence ignored) { finish(false); }
        @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
            int type = result == null ? -1 : result.getAuthenticationType();
            if (type != BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC
                && type != BiometricPrompt.AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL) {
                finish(false);
                return;
            }
            // Wait briefly for the system prompt to give focus back.
            confirm(SystemClock.elapsedRealtime() + 1500);
        }
        void confirm(long until) {
            try {
                long now = SystemClock.elapsedRealtime();
                if (pending != this || expired || generation != start || !unlocked()
                    || now >= deadline || now >= until) finish(false);
                else if (focused(request)) finish(true);
                else if (!UI.postDelayed(() -> confirm(until), 40)) finish(false);
            } catch (RuntimeException failed) { finish(false); }
        }
    }

    // Only the Rust client calls this through JNI. Never block the main thread.
    private static long query(int operation, int requested) {
        if (Looper.myLooper() == Looper.getMainLooper()) return 0;
        Check c = new Check(requested);
        if (!UI.post(() -> {
            if (c.expired) return;
            if (operation == 3) { c.launch(); return; }
            try {
                if (!unlocked()) invalidate();
                else if (operation == 0) c.answer = generation;
                else if (operation == 1) c.answer = configured() ? 1 : 0;
                else if (operation == 2) c.answer = focused(requested) ? 1 : 0;
            } catch (RuntimeException failure) { invalidate(); }
            finally { c.done.countDown(); }
        })) return 0;
        try {
            if (c.done.await(operation == 3 ? 60 : 2, TimeUnit.SECONDS)) return c.answer;
        } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
        c.expired = true;
        UI.post(() -> c.finish(false));
        return 0;
    }
}
