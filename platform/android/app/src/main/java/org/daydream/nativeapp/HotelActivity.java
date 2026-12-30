package org.daydream.nativeapp;

import android.app.Activity;
import android.content.MutableContextWrapper;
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
    private static native long windowSession(long generation, int port);
    private HotelView browser;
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
        if (code == ReminderReceiver.REQUEST) ReminderReceiver.finishRequest(this);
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
    private volatile long loginAttempt;
    private static int loginRequest(long attempt) {
        return 0x7000 | ((int) attempt & 0xfff);
    }

    private static boolean openLogin(String url,int callback,boolean tunnel,long attempt) {
        HotelActivity activity=owner;
        if(activity==null||!activity.foreground||activity.isFinishing()||activity.isDestroyed()||
            url==null||!tunnel||!LoginActivity.valid(Uri.parse(url))||callback<1024||callback>65535)return false;
        try{
            activity.loginAttempt = attempt;
            activity.startActivityForResult(new Intent(activity, LoginActivity.class)
                .putExtra("target",url).putExtra("callback",callback)
                .putExtra("tunnel",callback), loginRequest(attempt));
            return true;
        } catch (RuntimeException unavailable) {
            if (activity.loginAttempt == attempt) activity.loginAttempt = 0;
            return false;
        }
    }
    private static boolean openApproval(String url,int tunnel) {
        HotelActivity activity=owner;
        if(activity==null||!activity.foreground||activity.isFinishing()||activity.isDestroyed()||
            url==null||!ApprovalActivity.valid(Uri.parse(url)))return false;
        try {
            Intent target;
            if(tunnel==0){
                target=new Intent(Intent.ACTION_VIEW,Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE);
            } else {
                if(tunnel<1024||tunnel>65535)return false;
                target=new Intent(activity,ApprovalActivity.class)
                    .putExtra("target",url).putExtra("tunnel",tunnel);
            }
            activity.startActivity(target);
            return true;
        } catch (RuntimeException rejected){ return false; }
    }
    private static final int LOCAL_CONSENT_REQUEST = 0x4448;
    private static final int LOCAL_PASSWORD_REQUEST = 0x4449;
    private static final int LOCAL_LOGIN_REQUEST = 0x444A;
    static final class PendingConsent {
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
        synchronized void complete(int choice) {
            if (done.getCount() == 0) return;
            result.set(choice);
            done.countDown();
        }
        synchronized void cancel() {
            result.set(privacy ? 0 : -1);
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
        // A late reply to a previous dialog must not cancel its successor.
        // Missing IDs (including Android cancellation) cannot approve a prompt.
        boolean receiveResult(String id, boolean approved, long now, byte[] secret) {
            if (approved && requestId.equals(id) && now < until &&
                    secret != null && secret.length > 0 && secret.length <= 1024) {
                complete(secret);
                return true;
            }
            if (secret != null) java.util.Arrays.fill(secret, (byte) 0);
            if (id != null && !requestId.equals(id)) return false;
            cancel();
            return true;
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
            pending.cancel();
            activity.runOnUiThread(() -> {
                if (activity.pendingPassword == pending) activity.pendingPassword = null;
            });
        }
    }

    // The native account backend supplies both endpoints. No WebView decision is accepted.
    private static int reviewConnection(String requestJson) {
        return "approve".equals(
                launchLocalJsonDialog(requestJson, LocalConsentActivity.MODE_ROUTE, "核对连接变更"))
                ? 1 : 0;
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
            pending.cancel();
            activity.runOnUiThread(() -> {
                if (activity.pendingLoginDecision == pending) activity.pendingLoginDecision = null;
            });
        }
    }
    private static int chooseForRead(String summary){return ask(summary,true,false,false);}
    private static int confirmAction(String summary){return ask(summary,true,true,false);}
    private static int chooseForNetwork(String summary){return ask(summary,true,false,true);}
    @SuppressWarnings("deprecation")
    private static int ask(String summary, boolean privacy, boolean confirmation, boolean network) {
        int cancelled = privacy ? 0 : -1;
        HotelActivity activity = owner;
        if (activity == null || summary == null ||
                android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            return cancelled;
        }
        long until = android.os.SystemClock.elapsedRealtime() + (confirmation ? 90000 : 110000);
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
                                confirmation ? LocalConsentActivity.MODE_CONFIRM :
                                network ? LocalConsentActivity.MODE_NETWORK :
                                privacy ? LocalConsentActivity.MODE_READ : LocalConsentActivity.MODE_LOGIN)
                        .putExtra(LocalConsentActivity.EXTRA_TITLE,
                                confirmation ? "白日梦酒店 · 仅限本次操作" :
                                network ? "白日梦酒店 · 确认梦境联网" :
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
            pending.cancel();
            activity.runOnUiThread(() -> {
                if (activity.pendingConsent == pending) activity.pendingConsent = null;
            });
        }
    }
    @Override
    @SuppressWarnings("deprecation")
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (location != null && location.files.receive(requestCode, resultCode, data)) {
            if (foreground) location.resumeFiles();
            return;
        }
        long attempt = loginAttempt;
        if (attempt != 0 && requestCode == loginRequest(attempt)) {
            loginAttempt = 0;
            if (resultCode != RESULT_OK && browser != null && !isFinishing() && !isDestroyed()) {
                // Only a generation number crosses into the app. The authorization
                // URL and all credential material stay inside the login process.
                browser.evaluateJavascript("window.dispatchEvent(new CustomEvent('hotel-login-ended',"
                    + "{detail:'" + Long.toUnsignedString(attempt) + "'}))", null);
            }
            return;
        }
        if (requestCode != LOCAL_PASSWORD_REQUEST && requestCode != LOCAL_LOGIN_REQUEST
                && requestCode != LOCAL_CONSENT_REQUEST) return;
        String returnedId = data == null ? null : data.getStringExtra(LocalConsentActivity.EXTRA_REQUEST_ID);
        if (requestCode == LOCAL_PASSWORD_REQUEST) {
            PendingPassword current = pendingPassword;
            byte[] secret = data != null ? data.getByteArrayExtra(LocalConsentActivity.EXTRA_PASSWORD) : null;
            if (data != null) data.removeExtra(LocalConsentActivity.EXTRA_PASSWORD);
            if (current == null) {
                if (secret != null) java.util.Arrays.fill(secret, (byte) 0);
            } else if (current.receiveResult(returnedId, resultCode == RESULT_OK,
                    android.os.SystemClock.elapsedRealtime(), secret)) {
                pendingPassword = null;
            }
            return;
        }
        if (requestCode == LOCAL_LOGIN_REQUEST) {
            PendingLoginDecision current = pendingLoginDecision;
            if (current == null || (returnedId != null && !current.requestId.equals(returnedId))) return;
            pendingLoginDecision = null;
            if (resultCode == RESULT_OK && data != null &&
                    current.requestId.equals(returnedId) &&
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
        PendingConsent current = pendingConsent;
        if (current == null || (returnedId != null && !current.requestId.equals(returnedId))) return;
        pendingConsent = null;
        if (resultCode == RESULT_OK && data != null &&
                current.requestId.equals(returnedId) &&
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
        pausedSession = -1;
        if (location != null) location.resumeFiles();
        applyOrientation(getResources().getConfiguration());
    }
    @Override protected void onPause() {
        foreground = false;
        sampleSession();
        super.onPause();
    }
    private NoticeGate.Launch launch;
    private NoticeGate activeNotice;
    private LinearLayout splashRoot;
    private TextView splashTitle;
    private ProgressBar splashSpinner;
    private TextView splashStatus;
    private boolean splashError;

    // A live view moves only between two incarnations of this Activity. Do not
    // place the page, any draft or a temporary acknowledgment in saved state.
    private static final class HotelView extends WebView {
        final MutableContextWrapper context;
        final Uri origin;
        String direction = "shell";
        WebMessagePort displayPort;

        void resetDisplay() {
            if (displayPort != null) release(displayPort::close);
            displayPort = null;
            direction = "shell";
        }

        // Transferred only to this WebView's local main document. The channel carries
        // display hints, never an account, grant, dream identity or business command.
        private boolean isHotelDocument(String url) {
            if (url == null) return false;
            Uri target = Uri.parse(url);
            return origin.getScheme().equals(target.getScheme())
                    && origin.getEncodedAuthority().equals(target.getEncodedAuthority())
                    && ("/".equals(target.getPath()) || "/index.html".equals(target.getPath()));
        }
        void connectDisplay(String url) {
            // Activation consumes the initial URL fragment before onPageFinished.
            if (displayPort != null || !"traveler".equals(BuildConfig.PRODUCT)
                    || !isHotelDocument(url) || !isHotelDocument(getUrl())) return;
            WebMessagePort[] channel = createWebMessageChannel();
            displayPort = channel[0];
            displayPort.setWebMessageCallback(new WebMessagePort.WebMessageCallback() {
                @Override public void onMessage(WebMessagePort port, WebMessage message) {
                    if (port != displayPort) return;
                    String request = message.getData();
                    if (!"portrait".equals(request) && !"landscape".equals(request)
                            && !"both".equals(request) && !"shell".equals(request)) return;
                    direction = request;
                    HotelActivity host = owner;
                    if (host != null && host.activeHotel(HotelView.this)) {
                        host.applyOrientation(host.getResources().getConfiguration());
                    }
                }
            });
            postWebMessage(new WebMessage("daydream-display-1", new WebMessagePort[]{channel[1]}), origin);
        }

        HotelView(MutableContextWrapper context, Uri origin) {
            super(context);
            this.context = context;
            this.origin = origin;
            setSaveEnabled(false);
        }

        void detach(HotelActivity host) {
            clearFocus();
            onPause();
            setWebChromeClient(null);
            setWebViewClient(new WebViewClient() {
                @Override public boolean shouldOverrideUrlLoading(WebView w, WebResourceRequest request) {
                    return true;
                }
            });
            host.browserHost.removeView(this);
            context.setBaseContext(host.getApplicationContext());
        }
    }

    // Main thread only. Taking the page disarms the timeout and clears the
    // retained object's reference. A refused or unclaimed page is released once.
    static final class Handoff<T> implements Runnable {
        final long generation, session, until;
        private final java.util.function.Consumer<T> dispose;
        private T page;

        Handoff(long generation, long session, long until, T page, java.util.function.Consumer<T> dispose) {
            this.generation = generation;
            this.session = session;
            this.until = until;
            this.page = page;
            this.dispose = dispose;
        }

        boolean eligible(long current, boolean vacant, long now) {
            return page != null && vacant && now < until && isCurrentGeneration(generation, current);
        }

        T take(long current, boolean vacant, long actualSession, long now) {
            if (!eligible(current, vacant, now) || session <= 0 || actualSession != session) {
                run();
                return null;
            }
            T live = page;
            page = null;
            return live;
        }

        @Override public void run() {
            T old = page;
            page = null;
            if (old != null) dispose.accept(old);
        }
    }

    private static final class RetainedWindow {
        final android.os.Handler timer = new android.os.Handler(android.os.Looper.getMainLooper());
        final NoticeGate.Launch launch;
        final String notice;
        final int port;
        final Handoff<HotelView> handoff;

        RetainedWindow(NoticeGate.Launch launch, long gen, long session, HotelView view) {
            this.launch = launch;
            notice = launch.approvedNotice();
            port = view.origin.getPort();
            handoff = new Handoff<>(gen, session, android.os.SystemClock.elapsedRealtime() + 2000, view,
                    old -> releasePage(old, gen));
        }

        void discard() {
            timer.removeCallbacksAndMessages(null);
            handoff.run();
        }
    }

    private RetainedWindow offered, claiming;
    private long pausedSession = -1;

    static long sample(long previous, long current) {
        if (current == -1) return previous;
        return previous == -1 || current == previous ? current : 0;
    }

    private void sampleSession() {
        if (browser == null || owner != this || !"traveler".equals(BuildConfig.PRODUCT)) {
            pausedSession = 0;
            return;
        }
        pausedSession = sample(pausedSession, windowSession(activityGeneration, browser.origin.getPort()));
    }

    @Override public Object onRetainNonConfigurationInstance() {
        if (!isChangingConfigurations() || isFinishing()
                || activeNotice != null || launch.approvedNotice() == null) return launch;
        if (claiming != null && claiming.handoff.eligible(runtimeGeneration.get(), owner == null,
                android.os.SystemClock.elapsedRealtime())) {
            // A second configuration change interrupted a busy retry. Only
            // cancel this Activity's callback, not the original timeout.
            RetainedWindow pending = claiming;
            pending.timer.removeCallbacksAndMessages(this);
            claiming = null;
            return pending;
        }
        if (owner != this || browser == null || !isCurrentGeneration(activityGeneration, runtimeGeneration.get())
                || loginAttempt != 0 || pendingConsent != null || pendingLoginDecision != null
                || pendingPassword != null) return launch;
        sampleSession();
        if (pausedSession <= 0 || !releasePrompts()) return launch;
        try {
            browser.detach(this);
            RetainedWindow retained = new RetainedWindow(launch, activityGeneration, pausedSession, browser);
            if (!retained.timer.postDelayed(retained.handoff, 2000)) return launch;
            owner = null;
            activityGeneration = 0;
            browser = null;
            browserHost = null;
            return retained;
        } catch (RuntimeException unavailable) {
            return launch; // Normal onDestroy still owns and releases the page.
        }
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, this::navigateBack);
        }
        DaydreamUi.applySystemBars(this, DaydreamUi.isNight(this));
        applyOrientation(getResources().getConfiguration());
        Object previous = getLastNonConfigurationInstance();
        if (previous instanceof RetainedWindow retained) {
            offered = retained;
            launch = retained.launch;
        } else {
            launch = previous instanceof NoticeGate.Launch ? (NoticeGate.Launch)previous : new NoticeGate.Launch();
        }
        activeNotice = NoticeGate.enter(this, launch, this::openHotel);
        // Notice review or failure did not synchronously approve a continuation.
        if (offered != null) {
            offered.discard();
            offered = null;
        }
    }
    private boolean backPending;

    @SuppressWarnings("deprecation")
    @Override public void onBackPressed() { navigateBack(); }

    private void navigateBack() {
        if (activeNotice != null && activeNotice.backToSummary()) return;
        WebView current = browser;
        if (current == null) {
            finish();
            return;
        }
        if (backPending || !activeHotel(current)) return;
        backPending = true;
        current.evaluateJavascript("window.dispatchEvent(new Event('hotel-back',{cancelable:true}))", result -> {
            backPending = false;
            if (activeHotel(current) && "true".equals(result)) moveTaskToBack(true);
        });
    }

    static int displayOrientation(int smallestWidth, String direction) {
        if (smallestWidth >= 600) return ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED;
        if ("landscape".equals(direction)) return ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE;
        if ("both".equals(direction)) return ActivityInfo.SCREEN_ORIENTATION_USER;
        return ActivityInfo.SCREEN_ORIENTATION_PORTRAIT;
    }

    private void applyOrientation(Configuration config) {
        HotelView page = browser;
        int desired = displayOrientation(config.smallestScreenWidthDp,
                page == null ? "shell" : page.direction);
        if (getRequestedOrientation() != desired) setRequestedOrientation(desired);
        if (page != null && page.displayPort != null) {
            String shape = config.smallestScreenWidthDp < 600 ? "phone" : "tablet";
            release(() -> page.displayPort.postMessage(new WebMessage(shape)));
        }
    }

    @Override public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        applyOrientation(newConfig);
        boolean night = DaydreamUi.isNight(newConfig);
        DaydreamUi.applySystemBars(this, night);
        if (activeNotice != null && !activeNotice.isComplete()) {
            activeNotice.refreshTheme(night);
        } else if (browser != null) {
            browser.getSettings().setTextZoom(Math.round(100 * newConfig.fontScale));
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
        if ("traveler".equals(BuildConfig.PRODUCT)) NetworkMonitor.install(getApplicationContext());
        if (offered != null) {
            RetainedWindow previous = offered;
            offered = null;
            if (previous.notice != null && previous.notice.equals(launch.approvedNotice())) {
                claiming = previous;
                resumeWindow(receipt, 8);
                return;
            }
            previous.discard();
            if (owner != null || !isCurrentGeneration(previous.handoff.generation, runtimeGeneration.get())) {
                finish();
                return;
            }
        }
        startHotel(receipt);
    }

    private void resumeWindow(String receipt, int retries) {
        RetainedWindow previous = claiming;
        if (previous == null) return;
        Handoff<HotelView> ticket = previous.handoff;
        if (isDestroyed() || isFinishing() || owner != null
                || !isCurrentGeneration(ticket.generation, runtimeGeneration.get())) {
            claiming = null;
            previous.discard();
            if (!isDestroyed() && !isFinishing()) finish();
            return;
        }
        long session = windowSession(ticket.generation, previous.port);
        if (session == -1 && retries > 0
                && ticket.eligible(runtimeGeneration.get(), owner == null, android.os.SystemClock.elapsedRealtime())) {
            if (retries == 8) showSplash();
            if (previous.timer.postDelayed(() -> resumeWindow(receipt, retries - 1), this, 32)) return;
        }
        claiming = null;
        previous.timer.removeCallbacksAndMessages(null);
        HotelView page = ticket.take(runtimeGeneration.get(), owner == null, session,
                android.os.SystemClock.elapsedRealtime());
        if (page != null) {
            try {
                activityGeneration = ticket.generation;
                owner = this;
                SystemVerification.install(this, foreground);
                page.context.setBaseContext(this);
                browser = page;
                mountBrowser();
                applyOrientation(getResources().getConfiguration());
                page.onResume();
                acceptShortcut(getIntent());
                return;
            } catch (RuntimeException unavailable) {
                owner = null;
                activityGeneration = 0;
                releasePrompts();
                clearContainer();
                releasePage(page, ticket.generation);
            }
        }
        startHotel(receipt);
    }

    private void startHotel(String receipt) {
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
    private void show(String url) {
        if (isDebugBuild()) WebView.setWebContentsDebuggingEnabled(true);
        Uri entry = Uri.parse(url);
        Uri origin = new Uri.Builder().scheme(entry.getScheme()).encodedAuthority(entry.getEncodedAuthority()).build();
        browser = new HotelView(new MutableContextWrapper(this), origin);
        mountBrowser();
        browser.loadUrl(url);
    }

    private void mountBrowser() {
        splashRoot = null;
        splashTitle = null;
        splashSpinner = null;
        splashStatus = null;
        boolean night = DaydreamUi.isNight(this);
        Uri entry = browser.origin;
        SystemVerification.bind(this, entry.getPort());
        browser.setBackgroundColor(DaydreamUi.canvas(night));
        WebSettings s=browser.getSettings();
        s.setTextZoom(Math.round(100 * getResources().getConfiguration().fontScale));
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
            @Override public void onPageStarted(WebView w, String target, android.graphics.Bitmap icon) {
                if (location != null) location.files.cancel();
                if (w == browser) {
                    browser.resetDisplay();
                    applyOrientation(getResources().getConfiguration());
                }
            }
            @Override public void onPageFinished(WebView w, String target) {
                if (w == browser) {
                    browser.connectDisplay(target);
                    applyOrientation(getResources().getConfiguration());
                }
            }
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
    }
    @Override protected void onStop(){
        sampleSession();
        CaptureConsent.pause(this);
        if (location != null) {
            location.cancel();
            browser.evaluateJavascript("window.dispatchEvent(new Event('hotel-stop-location'))", null);
        }
        super.onStop();
    }
    // A platform callback can already be invalid after a window goes
    // away. Always finish independent cleanup, never transfer on failure.
    private static boolean release(Runnable action) {
        try {
            action.run();
            return true;
        } catch (RuntimeException unavailable) {
            return false;
        }
    }
    private boolean releasePrompts() {
        cancelPendingPrompts();
        boolean ok = release(() -> CaptureConsent.release(this));
        if (location != null) {
            ok &= release(location.files::cancel);
            ok &= release(location::cancel);
            location = null;
        }
        return ok;
    }
    private void clearContainer() {
        if (browserHost != null) release(browserHost::removeAllViews);
        browserHost = null;
        browser = null;
    }
    private static void releasePage(HotelView page, long abandonedGeneration) {
        try {
            if (page != null) {
                release(page::resetDisplay);
                release(page::stopLoading);
                release(page::destroy);
            }
        } finally {
            if (abandonedGeneration > 0) {
                // Never claimed. The native slot rejects superseded generations.
                kernel.execute(() -> awaitBoundedShutdown(
                        () -> stop(abandonedGeneration), null, STOP_TIMEOUT_MS));
            }
        }
    }
    @Override protected void onDestroy(){
        ReminderReceiver.finishRequest(this);
        if (claiming != null) {
            claiming.discard();
            claiming = null;
        }
        releasePrompts();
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
        HotelView old = browser;
        clearContainer();
        releasePage(old, 0);
        super.onDestroy();
    }
}
