package org.daydream.nativeapp;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ShortcutInfo;
import android.content.pm.ShortcutManager;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.drawable.Icon;
import java.util.UUID;
import java.nio.charset.StandardCharsets;
import android.content.ActivityNotFoundException;
import android.content.pm.ActivityInfo;
import android.os.Bundle;
import android.net.Uri;
import android.view.Gravity;
import android.view.View;
import android.webkit.*;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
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
    private static native String start(String root, String product, String receipt, long generation);
    private static native void stop(long generation);
    private WebView browser;
    private FrameLayout browserHost;
    private LocationPermission location;
    private long activityGeneration;
    boolean activeHotel(WebView page) {
        return owner == this && foreground && page == browser && !isFinishing() && !isDestroyed();
    }
    boolean trustedCapture(PermissionRequest request) {
        return location != null && location.trusted(request.getOrigin().toString());
    }
    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        if (code == CaptureConsent.REQUEST) CaptureConsent.finish(this, permissions, results);
        if (location != null && code == LocationPermission.REQUEST) location.finishRequest();
    }
    static final long STOP_TIMEOUT_MS = 500L;
    private static final java.util.concurrent.atomic.AtomicLong runtimeGeneration =
        new java.util.concurrent.atomic.AtomicLong(0L);

    // Keep asset replacement, Keystore access and native runtime startup off
    // the UI thread. Serialize teardown with startup across Activity recreation.
    private static final java.util.concurrent.Executor kernel =
        java.util.concurrent.Executors.newSingleThreadExecutor();

    static boolean isCurrentGeneration(long expectedGen, long currentGen) {
        return expectedGen > 0L && expectedGen == currentGen;
    }

    static boolean awaitBoundedShutdown(
            Runnable stopAction,
            java.util.function.BooleanSupplier shouldStillStop,
            long timeoutMs) {
        long budgetMs = Math.max(1L, timeoutMs);
        long deadlineNs =
            System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(budgetMs);
        java.util.concurrent.CountDownLatch started = new java.util.concurrent.CountDownLatch(1);
        Thread stopper = new Thread(() -> {
            started.countDown();
            if (shouldStillStop == null || shouldStillStop.getAsBoolean()) {
                stopAction.run();
            }
        }, "daydream-native-stop");
        stopper.setDaemon(true);
        stopper.start();
        try {
            long remainNs = deadlineNs - System.nanoTime();
            if (remainNs > 0L) {
                started.await(remainNs, java.util.concurrent.TimeUnit.NANOSECONDS);
            }
            long joinMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(
                Math.max(0L, deadlineNs - System.nanoTime()));
            if (joinMs > 0L) {
                stopper.join(joinMs);
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
        if (stopper.isAlive()) {
            stopper.interrupt();
            return false;
        }
        return true;
    }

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


    // Only authenticated app-created launch requests enter the existing
    // account, catalog and grant checks. An Intent alone conveys no authority.
    private static final String OPEN="org.daydream.nativeapp.OPEN_DREAM";
    private static final String PIN_KEY="6fbe6d68012c377c20cfee41ae8ac264083ec352f5d754574af47172636c18e9";
    private static final String TARGET="[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\.[0-9a-f]{64}";
    private static String queued="";
    private static long deadline;
    private static synchronized String pendingDream(String ack) {
        if (android.os.SystemClock.elapsedRealtime() >= deadline ||
              (!ack.isEmpty() && queued.startsWith(ack+":"))) queued="";
        return queued;
    }
    static String sealReminder(String target) {
        if (!target.matches(TARGET)) return null;
        byte[] sealed=deviceSeal(PIN_KEY,1,target.getBytes(StandardCharsets.US_ASCII));
        return sealed==null?null:java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(sealed);
    }
    private static String reminder(String raw) {
        try {
            HotelActivity app=owner;
            if(app==null || (!app.foreground&&new org.json.JSONObject(raw).optString("op").equals("permission"))) return null;
            return ReminderReceiver.execute(app,raw);
        }catch(Exception ignored){return null;}
    }
    private static synchronized boolean pinDream(String title, String target) {
        HotelActivity activity=owner;
        if (activity==null || !activity.foreground || !"traveler".equals(BuildConfig.PRODUCT)
              || target==null || !target.matches(TARGET)) return false;
        ShortcutManager manager=activity.getSystemService(ShortcutManager.class);
        if (manager==null || !manager.isRequestPinShortcutSupported()) return false;
        String name=title.replaceAll("[\\p{Cc}\\p{Cf}]"," ").trim();
        if (name.isEmpty()) return false;
        String id=UUID.nameUUIDFromBytes(target.getBytes(StandardCharsets.US_ASCII)).toString();
        byte[] sealed=deviceSeal(PIN_KEY,1,target.getBytes(StandardCharsets.US_ASCII));
        if(sealed==null || activity!=owner || !activity.foreground)return false;
        Intent open=new Intent(activity,HotelActivity.class).setAction(OPEN).putExtra("route",java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(sealed));
        ShortcutInfo link=new ShortcutInfo.Builder(activity,id)
            .setShortLabel(name).setLongLabel(name)
            .setIcon(Icon.createWithResource(activity,activity.getApplicationInfo().icon))
            .setIntent(open).build();
        return manager.requestPinShortcut(link,null);
    }
    private void acceptShortcut(Intent incoming) {
        if (!"traveler".equals(BuildConfig.PRODUCT) || incoming==null || !OPEN.equals(incoming.getAction())) return;
        final String encoded;
        try {
            encoded=incoming.getStringExtra("route");
            incoming.removeExtra("route");
        } catch (RuntimeException invalid) {return;}
        if (encoded==null || encoded.length()!=172)return;
        kernel.execute(()->{
            byte[] envelope;
            try {envelope=java.util.Base64.getUrlDecoder().decode(encoded);}
            catch (IllegalArgumentException invalid) {return;}
            if(envelope.length!=129 || owner!=this)return;
            byte[] plain=deviceSeal(PIN_KEY,2,envelope);
            if(plain==null)return;
            String target=new String(plain,StandardCharsets.US_ASCII);
            if(!target.matches(TARGET))return;
            synchronized(HotelActivity.class) {
                if(owner!=this)return;
                queued=UUID.randomUUID().toString()+":"+target;
                deadline=android.os.SystemClock.elapsedRealtime()+600000;
            }
            runOnUiThread(()->{
                if(owner==this && browser!=null)
                    browser.evaluateJavascript("window.dispatchEvent(new Event('hotel-shortcut'))",null);
            });
        });
    }
    @Override protected void onNewIntent(Intent incoming){
        super.onNewIntent(incoming);
        if (owner == this) acceptShortcut(incoming);
        else setIntent(incoming);
    }
    private static volatile HotelActivity owner;
    private volatile boolean foreground;
    // JNI only. The activation is never passed through the business WebView.
    private static boolean openLogin(String url,int callback,boolean tunnel) {
        HotelActivity activity=owner;
        if(activity==null||!activity.foreground||activity.isFinishing()||activity.isDestroyed()||
            url==null||!LoginActivity.valid(Uri.parse(url))||callback<1024||callback>65535)return false;
        try{
            activity.startActivity(new Intent(activity, LoginActivity.class)
                .putExtra("target",url).putExtra("callback",callback)
                .putExtra("tunnel",tunnel?callback:0));
            return true;
        }catch(RuntimeException e){return false;}
    }
    private static boolean openApproval(String url,String token,int tunnel) {
        HotelActivity activity=owner;
        if(activity==null||!activity.foreground||activity.isFinishing()||activity.isDestroyed()||
            url==null||token==null||!ApprovalActivity.valid(Uri.parse(url)))return false;
        try {
            Intent target;
            if(token.isEmpty() && tunnel==0){
                target=new Intent(Intent.ACTION_VIEW,Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE);
            } else {
                if(tunnel==0?!token.matches("[A-Za-z0-9_-]{43}"):
                    (tunnel<1024||tunnel>65535||!token.isEmpty()))return false;
                target=new Intent(activity,ApprovalActivity.class)
                    .putExtra("target",url).putExtra("activation",token).putExtra("tunnel",tunnel);
            }
            activity.startActivity(target);
            return true;
        } catch (RuntimeException rejected){ return false; }
    }
    private static final int LOCAL_CONSENT_REQUEST = 0x4448;
    private static final int LOCAL_PASSWORD_REQUEST = 0x4449;
    private static final int LOCAL_LOGIN_REQUEST = 0x444A;
    private static final class PendingConsent {
        final String requestId;
        final boolean privacy;
        final long until;
        final java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
        final java.util.concurrent.atomic.AtomicInteger result;
        PendingConsent(String requestId, boolean privacy, long until) {
            this.requestId = requestId;
            this.privacy = privacy;
            this.until = until;
            this.result = new java.util.concurrent.atomic.AtomicInteger(privacy ? 0 : -1);
        }
        void complete(int choice) {
            result.set(choice);
            done.countDown();
        }
        void cancel() {
            done.countDown();
        }
    }
    static final class PendingLoginDecision {
        final String requestId;
        final long until;
        final java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
        volatile String decisionJson;
        PendingLoginDecision(String requestId, long until) {
            this.requestId = requestId;
            this.until = until;
        }
        synchronized void complete(String json) {
            if (done.getCount() == 0) return;
            this.decisionJson = json;
            done.countDown();
        }
        synchronized void cancel() {
            this.decisionJson = null;
            done.countDown();
        }
    }
    static final class PendingPassword {
        final String requestId;
        final long until;
        final java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
        private byte[] password;
        PendingPassword(String requestId, long until) {
            this.requestId = requestId;
            this.until = until;
        }
        synchronized void complete(byte[] secret) {
            if (done.getCount() == 0) {
                if (secret != null) java.util.Arrays.fill(secret, (byte) 0);
                return;
            }
            this.password = secret;
            done.countDown();
        }
        synchronized void cancel() {
            byte[] secret = this.password;
            this.password = null;
            if (secret != null) java.util.Arrays.fill(secret, (byte) 0);
            done.countDown();
        }
        synchronized byte[] takePassword() {
            byte[] secret = this.password;
            this.password = null;
            return secret;
        }
    }
    private volatile PendingConsent pendingConsent;
    private volatile PendingLoginDecision pendingLoginDecision;
    private volatile PendingPassword pendingPassword;

    void cancelPendingPrompts() {
        PendingConsent consent = pendingConsent;
        pendingConsent = null;
        if (consent != null) consent.cancel();
        PendingLoginDecision login = pendingLoginDecision;
        pendingLoginDecision = null;
        if (login != null) login.cancel();
        PendingPassword pwd = pendingPassword;
        pendingPassword = null;
        if (pwd != null) pwd.cancel();
    }

    // Called by Rust host via JNI only; password never enters WebView JS.
    private static byte[] promptPasswordForCreate(String summary) { return askPassword(summary, true); }
    private static byte[] promptPasswordForUnlock(String summary) { return askPassword(summary, false); }
    @SuppressWarnings("deprecation")
    private static byte[] askPassword(String summary, boolean create) {
        HotelActivity activity = owner;
        if (activity == null || summary == null ||
                android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            return null;
        }
        long until = android.os.SystemClock.elapsedRealtime() + 110000;
        PendingPassword pending = new PendingPassword(UUID.randomUUID().toString(), until);
        try {
            while (owner == activity && !activity.foreground &&
                    android.os.SystemClock.elapsedRealtime() < until) {
                Thread.sleep(150);
            }
            activity.runOnUiThread(() -> {
                if (activity != owner || !activity.foreground || activity.isDestroyed() ||
                        activity.isFinishing() || activity.pendingPassword != null ||
                        android.os.SystemClock.elapsedRealtime() >= until ||
                        pending.done.getCount() == 0) {
                    pending.cancel();
                    return;
                }
                activity.pendingPassword = pending;
                long remain = Math.max(1000L, until - android.os.SystemClock.elapsedRealtime());
                Intent intent = new Intent(activity, LocalConsentActivity.class)
                        .putExtra(LocalConsentActivity.EXTRA_MODE,
                                create ? LocalConsentActivity.MODE_PASSWORD_CREATE
                                        : LocalConsentActivity.MODE_PASSWORD_UNLOCK)
                        .putExtra(LocalConsentActivity.EXTRA_SUMMARY, summary)
                        .putExtra(LocalConsentActivity.EXTRA_REQUEST_ID, pending.requestId)
                        .putExtra(LocalConsentActivity.EXTRA_TIMEOUT_MS, remain);
                try {
                    activity.startActivityForResult(intent, LOCAL_PASSWORD_REQUEST);
                } catch (RuntimeException unavailable) {
                    if (activity.pendingPassword == pending) activity.pendingPassword = null;
                    pending.cancel();
                }
            });
            boolean finished = pending.done.await(
                    Math.max(0L, until - android.os.SystemClock.elapsedRealtime()),
                    java.util.concurrent.TimeUnit.MILLISECONDS);
            if (!finished) return null;
            byte[] secret = pending.takePassword();
            if (secret == null || secret.length == 0 || secret.length > 1024) {
                if (secret != null) java.util.Arrays.fill(secret, (byte) 0);
                return null;
            }
            byte[] copy = java.util.Arrays.copyOf(secret, secret.length);
            java.util.Arrays.fill(secret, (byte) 0);
            return copy;
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            return null;
        } finally {
            if (activity.pendingPassword == pending) activity.pendingPassword = null;
            pending.cancel();
        }
    }

    // Called by a Rust worker after the hotel confirmed the traveler identity.
    // Launches the isolated :localconsent process with FLAG_SECURE and zero JS bridge.
    @SuppressWarnings("deprecation")
    private static String chooseForLoginJson(String requestJson) {
        return launchLocalJsonDialog(requestJson, LocalConsentActivity.MODE_LOGIN, "本次登录的本机权限确认");
    }

    private static String manageLocalPermissionsJson(String requestJson) {
        return launchLocalJsonDialog(requestJson, LocalConsentActivity.MODE_MANAGE, "独立本机权限与隐私管理");
    }

    @SuppressWarnings("deprecation")
    private static String launchLocalJsonDialog(String requestJson, String mode, String title) {
        HotelActivity activity = owner;
        if (activity == null || requestJson == null ||
                android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            return null;
        }
        long until = android.os.SystemClock.elapsedRealtime() + 118000;
        PendingLoginDecision pending = new PendingLoginDecision(UUID.randomUUID().toString(), until);
        try {
            while (owner == activity && !activity.foreground &&
                    android.os.SystemClock.elapsedRealtime() < until) {
                Thread.sleep(150);
            }
            activity.runOnUiThread(() -> {
                if (activity != owner || !activity.foreground || activity.isDestroyed() ||
                        activity.isFinishing() || activity.pendingLoginDecision != null ||
                        android.os.SystemClock.elapsedRealtime() >= until ||
                        pending.done.getCount() == 0) {
                    pending.cancel();
                    return;
                }
                activity.pendingLoginDecision = pending;
                long remain = Math.max(1000L, until - android.os.SystemClock.elapsedRealtime());
                Intent intent = new Intent(activity, LocalConsentActivity.class)
                        .putExtra(LocalConsentActivity.EXTRA_MODE, mode)
                        .putExtra(LocalConsentActivity.EXTRA_TITLE, title)
                        .putExtra(LocalConsentActivity.EXTRA_REQUEST_JSON, requestJson)
                        .putExtra(LocalConsentActivity.EXTRA_REQUEST_ID, pending.requestId)
                        .putExtra(LocalConsentActivity.EXTRA_TIMEOUT_MS, remain);
                try {
                    activity.startActivityForResult(intent, LOCAL_LOGIN_REQUEST);
                } catch (RuntimeException unavailable) {
                    if (activity.pendingLoginDecision == pending) activity.pendingLoginDecision = null;
                    pending.cancel();
                }
            });
            boolean finished = pending.done.await(
                    Math.max(0L, until - android.os.SystemClock.elapsedRealtime()),
                    java.util.concurrent.TimeUnit.MILLISECONDS);
            return finished ? pending.decisionJson : null;
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            return null;
        } finally {
            if (activity.pendingLoginDecision == pending) activity.pendingLoginDecision = null;
            pending.cancel();
        }
    }
    private static int chooseForRead(String summary){return ask(summary,true);}
    @SuppressWarnings("deprecation")
    private static int ask(String summary, boolean privacy) {
        int cancelled = privacy ? 0 : -1;
        HotelActivity activity = owner;
        if (activity == null || summary == null ||
                android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            return cancelled;
        }
        long until = android.os.SystemClock.elapsedRealtime() + 110000;
        PendingConsent pending = new PendingConsent(UUID.randomUUID().toString(), privacy, until);
        try {
            while (owner == activity && !activity.foreground &&
                    android.os.SystemClock.elapsedRealtime() < until) {
                Thread.sleep(150);
            }
            activity.runOnUiThread(() -> {
                if (activity != owner || !activity.foreground || activity.isDestroyed() ||
                        activity.isFinishing() || activity.pendingConsent != null ||
                        android.os.SystemClock.elapsedRealtime() >= until ||
                        pending.done.getCount() == 0) {
                    pending.cancel();
                    return;
                }
                activity.pendingConsent = pending;
                long remain = Math.max(1000L, until - android.os.SystemClock.elapsedRealtime());
                Intent intent = new Intent(activity, LocalConsentActivity.class)
                        .putExtra(LocalConsentActivity.EXTRA_MODE,
                                privacy ? LocalConsentActivity.MODE_READ : LocalConsentActivity.MODE_LOGIN)
                        .putExtra(LocalConsentActivity.EXTRA_TITLE,
                                privacy ? "白日梦酒店 · 即将读取本地隐私数据" : "本次登录的本机权限")
                        .putExtra(LocalConsentActivity.EXTRA_SUMMARY, summary)
                        .putExtra(LocalConsentActivity.EXTRA_REQUEST_ID, pending.requestId)
                        .putExtra(LocalConsentActivity.EXTRA_TIMEOUT_MS, remain);
                try {
                    activity.startActivityForResult(intent, LOCAL_CONSENT_REQUEST);
                } catch (RuntimeException unavailable) {
                    if (activity.pendingConsent == pending) activity.pendingConsent = null;
                    pending.cancel();
                }
            });
            boolean finished = pending.done.await(
                    Math.max(0L, until - android.os.SystemClock.elapsedRealtime()),
                    java.util.concurrent.TimeUnit.MILLISECONDS);
            if (!finished) return cancelled;
            int choice = pending.result.get();
            return (choice >= 0 && choice <= 3) ? choice : cancelled;
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            return cancelled;
        } finally {
            if (activity.pendingConsent == pending) activity.pendingConsent = null;
            pending.cancel();
        }
    }
    @Override
    @SuppressWarnings("deprecation")
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == LOCAL_PASSWORD_REQUEST) {
            PendingPassword current = pendingPassword;
            pendingPassword = null;
            byte[] secret = data != null ? data.getByteArrayExtra(LocalConsentActivity.EXTRA_PASSWORD) : null;
            if (data != null) data.removeExtra(LocalConsentActivity.EXTRA_PASSWORD);
            if (current == null) {
                if (secret != null) java.util.Arrays.fill(secret, (byte) 0);
                return;
            }
            if (resultCode == RESULT_OK && data != null &&
                    current.requestId.equals(data.getStringExtra(LocalConsentActivity.EXTRA_REQUEST_ID)) &&
                    android.os.SystemClock.elapsedRealtime() < current.until &&
                    secret != null && secret.length > 0 && secret.length <= 1024) {
                current.complete(secret);
                return;
            }
            if (secret != null) java.util.Arrays.fill(secret, (byte) 0);
            current.cancel();
            return;
        }
        if (requestCode == LOCAL_LOGIN_REQUEST) {
            PendingLoginDecision current = pendingLoginDecision;
            pendingLoginDecision = null;
            if (current == null) return;
            if (resultCode == RESULT_OK && data != null &&
                    current.requestId.equals(data.getStringExtra(LocalConsentActivity.EXTRA_REQUEST_ID)) &&
                    android.os.SystemClock.elapsedRealtime() < current.until) {
                String json = data.getStringExtra(LocalConsentActivity.EXTRA_DECISION_JSON);
                if (json != null && !json.isEmpty() && json.length() <= 16384) {
                    current.complete(json);
                    return;
                }
            }
            current.cancel();
            return;
        }
        if (requestCode != LOCAL_CONSENT_REQUEST) return;
        PendingConsent current = pendingConsent;
        pendingConsent = null;
        if (current == null) return;
        if (resultCode == RESULT_OK && data != null &&
                current.requestId.equals(data.getStringExtra(LocalConsentActivity.EXTRA_REQUEST_ID)) &&
                android.os.SystemClock.elapsedRealtime() < current.until) {
            int choice = data.getIntExtra(LocalConsentActivity.EXTRA_CHOICE, current.privacy ? 0 : -1);
            if (choice >= 0 && choice <= 3) {
                current.complete(choice);
                return;
            }
        }
        current.cancel();
    }
    @Override protected void onResume() {
        super.onResume();
        foreground = true;
    }
    @Override protected void onPause() {
        foreground = false;
        super.onPause();
    }
    private NoticeGate.Launch launch;
    private NoticeGate activeNotice;
    private LinearLayout splashRoot;
    private TextView splashTitle;
    private ProgressBar splashSpinner;
    private TextView splashStatus;
    private boolean splashError;

    @Override public Object onRetainNonConfigurationInstance() {
        // Never serialize a temporary acknowledgment into Android's saved instance state.
        return launch;
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        DaydreamUi.applySystemBars(this, DaydreamUi.isNight(this));
        if (getResources().getConfiguration().smallestScreenWidthDp < 600) {
            setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_PORTRAIT);
        }
        Object previous = getLastNonConfigurationInstance();
        launch = previous instanceof NoticeGate.Launch ? (NoticeGate.Launch)previous : new NoticeGate.Launch();
        activeNotice = NoticeGate.enter(this, launch, this::openHotel);
    }
    @Override public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        boolean night = DaydreamUi.isNight(newConfig);
        DaydreamUi.applySystemBars(this, night);
        if (activeNotice != null && !activeNotice.isComplete()) {
            activeNotice.refreshTheme(night);
        } else if (browser != null) {
            int bg = DaydreamUi.canvas(night);
            if (browserHost != null) {
                browserHost.setBackgroundColor(bg);
            }
            browser.setBackgroundColor(bg);
        } else {
            applySplashTheme(night);
        }
    }
    private void showSplash() {
        boolean night = DaydreamUi.isNight(this);
        DaydreamUi.applySystemBars(this, night);
        splashError = false;

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        DaydreamUi.applySafeInsetsPadding(root, false);

        ImageView icon = new ImageView(this);
        icon.setImageResource(getApplicationInfo().icon);
        icon.setScaleType(ImageView.ScaleType.FIT_CENTER);
        icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        int iconSize = DaydreamUi.dp(this, 84);
        root.addView(icon, new LinearLayout.LayoutParams(iconSize, iconSize));

        TextView title = new TextView(this);
        title.setText(DaydreamUi.productDisplayName(BuildConfig.PRODUCT));
        title.setTextSize(22f);
        title.setTypeface(DaydreamUi.serifSemibold());
        title.setIncludeFontPadding(false);
        title.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(-2, -2);
        titleLp.topMargin = DaydreamUi.dp(this, 18);
        root.addView(title, titleLp);

        ProgressBar spinner = new ProgressBar(this, null, android.R.attr.progressBarStyle);
        spinner.setIndeterminate(true);
        int spinnerSize = DaydreamUi.dp(this, 36);
        LinearLayout.LayoutParams spinLp = new LinearLayout.LayoutParams(spinnerSize, spinnerSize);
        spinLp.topMargin = DaydreamUi.dp(this, 22);
        root.addView(spinner, spinLp);

        TextView subtitle = new TextView(this);
        subtitle.setText(DaydreamUi.splashSubtitle(BuildConfig.PRODUCT));
        subtitle.setTextSize(14f);
        subtitle.setTypeface(DaydreamUi.sansRegular());
        subtitle.setIncludeFontPadding(false);
        subtitle.setGravity(Gravity.CENTER);
        subtitle.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        int hPad = DaydreamUi.dp(this, 28);
        subtitle.setPadding(hPad, 0, hPad, 0);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(-2, -2);
        subLp.topMargin = DaydreamUi.dp(this, 14);
        root.addView(subtitle, subLp);

        splashRoot = root;
        splashTitle = title;
        splashSpinner = spinner;
        splashStatus = subtitle;
        applySplashTheme(night);
        setContentView(root);
        DaydreamUi.applySystemBars(this, night);
    }
    private void applySplashTheme(boolean night) {
        if (splashRoot == null) return;
        splashRoot.setBackgroundColor(DaydreamUi.canvas(night));
        if (splashTitle != null) splashTitle.setTextColor(DaydreamUi.text(night));
        if (splashSpinner != null) {
            splashSpinner.setIndeterminateTintList(ColorStateList.valueOf(DaydreamUi.primary(night)));
        }
        if (splashStatus != null) {
            splashStatus.setTextColor(splashError ? DaydreamUi.danger(night) : DaydreamUi.muted(night));
        }
    }
    private void showSplashError(String message) {
        if (isDestroyed() || isFinishing()) return;
        splashError = true;
        if (splashSpinner != null) splashSpinner.setVisibility(View.GONE);
        if (splashStatus != null) {
            splashStatus.setText(message);
            splashStatus.setTextColor(DaydreamUi.danger(DaydreamUi.isNight(this)));
        }
    }
    private void openHotel(String receipt) {
        activeNotice = null;
        System.loadLibrary("daydream_native");
        final long gen = runtimeGeneration.incrementAndGet();
        activityGeneration = gen;
        owner = this;
        SystemVerification.install(this, foreground);
        showSplash();
        acceptShortcut(getIntent());
        long versionCode = BuildConfig.VERSION_CODE;
        long lastUpdateTime = 0L;
        try {
            PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), 0);
            versionCode = info.getLongVersionCode();
            lastUpdateTime = info.lastUpdateTime;
        } catch (PackageManager.NameNotFoundException | RuntimeException ignored) {
        }
        final long resolvedVersionCode = versionCode;
        final long resolvedLastUpdateTime = lastUpdateTime;
        kernel.execute(()->{
            try {
                if (owner != this || !isCurrentGeneration(gen, runtimeGeneration.get())) return;
                File root = AssetCache.prepare(
                    getNoBackupFilesDir(),
                    resolvedVersionCode,
                    resolvedLastUpdateTime,
                    staging -> {
                        extract("index.html", staging);
                        extract("assets", staging);
                        extract("device", staging);
                    });
                if (owner != this || !isCurrentGeneration(gen, runtimeGeneration.get())) return;
                String url = start(root.getAbsolutePath(), BuildConfig.PRODUCT, receipt, gen);
                runOnUiThread(()->{
                    if (owner != this || !isCurrentGeneration(gen, runtimeGeneration.get())
                            || isDestroyed() || isFinishing()) return;
                    if (url == null) { showSplashError("客户端内核无法启动，请重新打开。"); return; }
                    show(url);
                });
            } catch(IOException e){
                runOnUiThread(()->{
                    if (owner == this && isCurrentGeneration(gen, runtimeGeneration.get())) {
                        showSplashError("无法加载界面，请检查存储空间。");
                    }
                });
            }
        });
    }
    private boolean isDebugBuild() {
        return (getApplicationInfo().flags & android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0;
    }
    private void show(String url){
        splashRoot = null;
        splashTitle = null;
        splashSpinner = null;
        splashStatus = null;
        boolean night = DaydreamUi.isNight(this);
        Uri entry=Uri.parse(url);
        SystemVerification.bind(this, entry.getPort());
        if (isDebugBuild()) {
            WebView.setWebContentsDebuggingEnabled(true);
        }
        browser=new WebView(this);
        browser.setBackgroundColor(DaydreamUi.canvas(night));
        WebSettings s=browser.getSettings();
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        if ("traveler".equals(BuildConfig.PRODUCT)) {
            s.setGeolocationEnabled(true);
            location = new LocationPermission(this, browser, entry);
            browser.setWebChromeClient(location);
        }
        browser.setWebViewClient(new WebViewClient(){
            @Override public boolean shouldOverrideUrlLoading(WebView w, WebResourceRequest req){
                Uri u=req.getUrl();
                if(entry.getScheme().equals(u.getScheme()) && entry.getAuthority().equals(u.getAuthority())) return false;
                if(req.isForMainFrame() && req.hasGesture() && "https".equals(u.getScheme())){
                    try {
                        Intent auth = new Intent(Intent.ACTION_VIEW,u).addCategory(Intent.CATEGORY_BROWSABLE);
                        if ("ddh-internal".equals(u.getFragment())) return true;
                        startActivity(auth);
                    }
                    catch(ActivityNotFoundException e){Toast.makeText(HotelActivity.this,"找不到系统浏览器",Toast.LENGTH_LONG).show();}
                }
                return true;
            }
        });
        browserHost = new FrameLayout(this);
        browserHost.setBackgroundColor(DaydreamUi.canvas(night));
        browserHost.addView(
            browser,
            new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT));
        DaydreamUi.applySafeInsetsPadding(browserHost, true);
        setContentView(browserHost);
        DaydreamUi.applySystemBars(this, night);
        browser.loadUrl(url);
    }
    @Override protected void onStop(){
        CaptureConsent.pause(this);
        if (location != null) {
            location.cancel();
            browser.evaluateJavascript("window.dispatchEvent(new Event('hotel-stop-location'))", null);
        }
        super.onStop();
    }
    @Override protected void onDestroy(){
        cancelPendingPrompts();
        CaptureConsent.release(this);
        if(owner==this) {
            final long stoppingGen = activityGeneration;
            owner=null;
            if (stoppingGen > 0L) {
                kernel.execute(() -> awaitBoundedShutdown(
                    () -> stop(stoppingGen),
                    () -> owner == null && isCurrentGeneration(stoppingGen, runtimeGeneration.get()),
                    STOP_TIMEOUT_MS));
            }
        }
        if(location!=null) location.cancel();
        if(browserHost!=null){browserHost.removeAllViews();browserHost=null;}
        if(browser!=null){browser.stopLoading();browser.destroy();}
        super.onDestroy();
    }
}
