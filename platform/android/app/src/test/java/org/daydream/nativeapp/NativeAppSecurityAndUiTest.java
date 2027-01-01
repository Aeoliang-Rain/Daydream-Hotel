package org.daydream.nativeapp;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Pure-JVM unit tests for AssetCache, DaydreamUi, NoticeGate, LoginActivity, ApprovalActivity,
 * LocalConsentActivity, and HotelActivity latches/shutdown.
 * Runnable directly via javac + java against android.jar without needing Robolectric.
 */
public final class NativeAppSecurityAndUiTest {
    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("Expected true: " + msg);
        }
    }

    private static void assertFalse(boolean cond, String msg) {
        if (cond) {
            throw new AssertionError("Expected false: " + msg);
        }
    }

    private static void assertEquals(Object expected, Object actual, String msg) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(msg + ": expected=<" + expected + "> actual=<" + actual + ">");
        }
    }

    private static void writeFile(File file, String text) throws IOException {
        File parent = file.getParentFile();
        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
            throw new IOException("mkdirs failed: " + parent);
        }
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write(text.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static void populateBundle(File staging, String tag) throws IOException {
        writeFile(new File(staging, "index.html"), "<!doctype html><html>" + tag + "</html>");
        writeFile(new File(staging, "assets/app.js"), "console.log('" + tag + "');");
        writeFile(new File(staging, "device/worker.js"), "// " + tag);
    }

    private static void testApprovalValid() {
        String uuid = "12345678-1234-4abc-9def-0123456789ab";
        assertTrue(
                ApprovalActivity.validParts("https", "id.example.test", null, null, null, "/_ddh/privacy/" + uuid),
                "accept /_ddh/privacy/<uuid>");
        assertTrue(
                ApprovalActivity.validParts("https", "id.example.test", null, null, null, "/_ddh/manage/" + uuid),
                "accept /_ddh/manage/<uuid>");

        assertFalse(
                ApprovalActivity.validParts("http", "id.example.test", null, null, null, "/_ddh/manage/" + uuid),
                "reject http scheme");
        assertFalse(
                ApprovalActivity.validParts("https", "id.example.test", null, "x=1", null, "/_ddh/manage/" + uuid),
                "reject query string");
        assertFalse(
                ApprovalActivity.validParts("https", "id.example.test", null, null, "frag", "/_ddh/privacy/" + uuid),
                "reject fragment");
        assertFalse(
                ApprovalActivity.validParts("https", "id.example.test", "user:pass", null, null, "/_ddh/manage/" + uuid),
                "reject userInfo");
        assertFalse(
                ApprovalActivity.validParts("https", "", null, null, null, "/_ddh/manage/" + uuid),
                "reject empty host");
        assertFalse(
                ApprovalActivity.validParts("https", null, null, null, null, "/_ddh/manage/" + uuid),
                "reject null host");
        assertFalse(
                ApprovalActivity.validParts("https", "id.example.test", null, null, null, "/_ddh/other/" + uuid),
                "reject unknown path");
        assertFalse(
                ApprovalActivity.validParts("https", "id.example.test", null, null, null, "/_ddh/manage/../privacy/" + uuid),
                "reject path traversal");
        assertFalse(
                ApprovalActivity.validParts("https", "id.example.test", null, null, null, "/_ddh/manage/%2e%2e/privacy/" + uuid),
                "reject encoded path traversal");
        assertFalse(
                ApprovalActivity.validParts("https", "id.example.test", null, null, null, "/_ddh/manage/" + uuid + "/extra"),
                "reject trailing path segment");
        assertFalse(
                ApprovalActivity.validParts("https", "id.example.test", null, null, null, "/_ddh/manage/" + uuid.toUpperCase()),
                "reject uppercase uuid");
        assertTrue(ApprovalActivity.shouldAbortOnMainFrameError(true), "abort main-frame error to avoid leaking prompt URL");
        assertFalse(ApprovalActivity.shouldAbortOnMainFrameError(false), "ignore subresource error");
    }

    private static void testHotelGenerationGuard() {
        assertFalse(HotelActivity.isCurrentGeneration(0L, 0L), "generation 0 is never active");
        assertFalse(HotelActivity.isCurrentGeneration(-1L, -1L), "negative generation rejected");
        assertTrue(HotelActivity.isCurrentGeneration(2L, 2L), "matching positive generation active");
        assertFalse(HotelActivity.isCurrentGeneration(1L, 2L), "stale generation rejected after recreate");

        assertEquals(7L, HotelActivity.sample(7L, -1L), "busy can keep this pause's candidate");
        assertEquals(0L, HotelActivity.sample(7L, 0L), "logout clears the candidate");
        assertEquals(0L, HotelActivity.sample(7L, 8L), "another login cannot inherit a page");
        assertEquals(0L, HotelActivity.sample(0L, 7L), "invalidation is final for this pause");

        java.util.concurrent.atomic.AtomicInteger released = new java.util.concurrent.atomic.AtomicInteger();
        java.util.function.Supplier<HotelActivity.Handoff<String>> offer =
            () -> new HotelActivity.Handoff<>(2L, 7L, 100L, "page", old -> released.incrementAndGet());
        HotelActivity.Handoff<String> kept = offer.get();
        assertEquals("page", kept.take(2L, true, 7L, 99L), "same window and session");
        kept.run();
        assertEquals(null, kept.take(2L, true, 7L, 99L), "claim only once");
        assertEquals(0, released.get(), "old timeout cannot stop a claimed window");
        assertEquals(null, offer.get().take(3L, true, 7L, 99L), "new native runtime");
        assertEquals(null, offer.get().take(2L, false, 7L, 99L), "another owner");
        assertEquals(null, offer.get().take(2L, true, 0L, 99L), "session ended");
        assertEquals(null, offer.get().take(2L, true, 8L, 99L), "same user signed in again");
        assertEquals(null, offer.get().take(2L, true, -1L, 99L), "busy cannot confirm a session");
        assertEquals(null, offer.get().take(2L, true, 7L, 100L), "deadline");
        HotelActivity.Handoff<String> unclaimed = offer.get();
        assertTrue(unclaimed.eligible(2L, true, 90L), "another configuration change can keep the same ticket");
        assertFalse(unclaimed.eligible(2L, true, 100L), "a retry never extends the original deadline");
        unclaimed.run();
        unclaimed.run();
        assertEquals(null, unclaimed.take(2L, true, 7L, 99L), "expired page cannot be reclaimed");
        assertEquals(7, released.get(), "refused and unclaimed pages each released once");
    }

    private static void testCloudPermLabels() {
        assertEquals("云端隐私读取（高风险）", LocalConsentActivity.cloudPermLabel("cloudPrivacyRead"), "cloudPrivacyRead");
        assertEquals("付费与扣费（高风险）", LocalConsentActivity.cloudPermLabel("payment"), "payment");
        assertEquals("不可逆删除（高风险）", LocalConsentActivity.cloudPermLabel("destructiveDelete"), "destructiveDelete");
        assertEquals("代为对外发送（高风险）", LocalConsentActivity.cloudPermLabel("outboundSend"), "outboundSend");
        assertEquals("跨梦境委托（高风险）", LocalConsentActivity.cloudPermLabel("crossDreamDelegation"), "crossDreamDelegation");
        assertEquals("造梦空间发布与上架（高风险）", LocalConsentActivity.cloudPermLabel("studioPublish"), "studioPublish");
        assertEquals("unknownPerm", LocalConsentActivity.cloudPermLabel("unknownPerm"), "fallback");
    }

    private static void testRetentionCascade() {
        LocalConsentActivity.RetentionState offRemember =
                LocalConsentActivity.computeRetentionState(false, true, true, true, true, true);
        assertFalse(offRemember.rememberAccount, "rememberAccount off");
        assertFalse(offRemember.retainLocalData, "retainLocalData cascaded false");
        assertFalse(offRemember.keepLoggedIn, "keepLoggedIn cascaded false");
        assertFalse(offRemember.autoLogin, "autoLogin cascaded false");
        assertFalse(offRemember.backgroundOnline, "backgroundOnline cascaded false");
        assertFalse(offRemember.retainDeviceKeys, "retainDeviceKeys cascaded false");
        assertFalse(offRemember.retainLocalDataEnabled, "retainLocalData disabled");
        assertFalse(offRemember.keepLoggedInEnabled, "keepLoggedIn disabled");
        assertFalse(offRemember.autoLoginEnabled, "autoLogin disabled");
        assertFalse(offRemember.backgroundOnlineEnabled, "backgroundOnline disabled");
        assertFalse(offRemember.retainDeviceKeysEnabled, "retainDeviceKeys disabled");

        LocalConsentActivity.RetentionState offStay =
                LocalConsentActivity.computeRetentionState(true, true, false, true, true, true);
        assertTrue(offStay.rememberAccount, "rememberAccount stays true");
        assertTrue(offStay.retainLocalData, "retainLocalData stays true");
        assertFalse(offStay.keepLoggedIn, "keepLoggedIn false");
        assertFalse(offStay.autoLogin, "autoLogin cascaded false");
        assertFalse(offStay.backgroundOnline, "backgroundOnline cascaded false");
        assertTrue(offStay.retainDeviceKeys, "retainDeviceKeys stays true");
        assertTrue(offStay.retainLocalDataEnabled, "retainLocalData enabled");
        assertTrue(offStay.keepLoggedInEnabled, "keepLoggedIn enabled");
        assertFalse(offStay.autoLoginEnabled, "autoLogin disabled");
        assertFalse(offStay.backgroundOnlineEnabled, "backgroundOnline disabled");
        assertTrue(offStay.retainDeviceKeysEnabled, "retainDeviceKeys enabled");

        LocalConsentActivity.RetentionState allOn =
                LocalConsentActivity.computeRetentionState(true, true, true, true, true, true);
        assertTrue(allOn.autoLogin && allOn.backgroundOnline, "dependents stay on");
        assertTrue(allOn.autoLoginEnabled && allOn.backgroundOnlineEnabled, "dependents enabled");
    }

    private static void testCharArrayUtf8AndZeroing() {
        char[] pw = "秘密Pass!2026".toCharArray();
        byte[] encoded = LocalConsentActivity.encodeCharsUtf8(pw);
        assertTrue(
                Arrays.equals("秘密Pass!2026".getBytes(StandardCharsets.UTF_8), encoded),
                "UTF-8 bytes match");
        Arrays.fill(pw, '\0');
        Arrays.fill(encoded, (byte) 0);

        byte[] empty = LocalConsentActivity.encodeCharsUtf8(new char[0]);
        assertEquals(0, empty.length, "empty chars");
    }

    private static void testPendingLatchesCancelAndZero() {
        HotelActivity.PendingConsent consent = new HotelActivity.PendingConsent("read", true, 100);
        consent.cancel();
        consent.complete(3);
        assertEquals(0, consent.result.get(), "late read cannot restore cancelled consent");

        HotelActivity.PendingPassword next = new HotelActivity.PendingPassword("next", 100);
        byte[] old = {1, 2};
        assertFalse(next.receiveResult("old", true, 10, old), "ignore earlier prompt result");
        assertTrue(Arrays.equals(old, new byte[2]), "discarded result wiped");
        assertEquals(1L, next.done.getCount(), "next prompt stays active");
        byte[] accepted = {3, 4};
        assertTrue(next.receiveResult("next", true, 99, accepted), "accept current prompt");
        assertTrue(next.takePassword() == accepted, "result available once");
        assertEquals(null, next.takePassword(), "result consumed");
        Arrays.fill(accepted, (byte) 0);
        HotelActivity.PendingPassword expired = new HotelActivity.PendingPassword("end", 100);
        byte[] delayed = {5};
        assertTrue(expired.receiveResult("end", true, 100, delayed), "timeout settles current prompt");
        assertEquals(null, expired.takePassword(), "expired result ignored");
        assertEquals((byte) 0, delayed[0], "expired result wiped");
        assertEquals(0L, expired.done.getCount(), "timeout releases waiters");

        HotelActivity.PendingLoginDecision login = new HotelActivity.PendingLoginDecision("req-1", Long.MAX_VALUE);
        assertEquals(1L, login.done.getCount(), "login latch armed");
        login.cancel();
        assertEquals(0L, login.done.getCount(), "login latch released on cancel");
        assertEquals(null, login.decisionJson, "login decision null on cancel");
        login.complete("{\"late\":true}");
        assertEquals(null, login.decisionJson, "late complete ignored after cancel");

        byte[] secret = "top-secret-password".getBytes(StandardCharsets.UTF_8);
        HotelActivity.PendingPassword pwd = new HotelActivity.PendingPassword("req-2", Long.MAX_VALUE);
        pwd.complete(secret);
        assertEquals(0L, pwd.done.getCount(), "password latch released");
        pwd.cancel();
        assertEquals(null, pwd.takePassword(), "password cleared on cancel");
        for (byte b : secret) {
            assertEquals((byte) 0, b, "password byte zeroed on cancel");
        }

        byte[] lateSecret = "late-secret".getBytes(StandardCharsets.UTF_8);
        pwd.complete(lateSecret);
        for (byte b : lateSecret) {
            assertEquals((byte) 0, b, "late password bytes zeroed when already cancelled");
        }
    }

    private static void testAssetCacheSkipUpgradeAndRecovery() throws IOException {
        File base = Files.createTempDirectory("ddh-asset-cache-test").toFile();
        try {
            AtomicInteger extractCalls = new AtomicInteger(0);

            // 1. First install extracts into staging and atomically swaps into ui-101.
            File first = AssetCache.prepare(base, 101L, 1700000001000L, staging -> {
                extractCalls.incrementAndGet();
                populateBundle(staging, "v101-a");
            });
            assertEquals(1, extractCalls.get(), "first install extracts once");
            assertEquals("ui-101", first.getName(), "target dir name");
            assertTrue(
                    new File(first, ".ready-101-1700000001000").isFile(),
                    "atomic ready marker created");
            assertTrue(AssetCache.isReady(first, 101L, 1700000001000L), "cache is ready");

            // 2. Subsequent launch with identical versionCode + lastUpdateTime skips extraction.
            File second = AssetCache.prepare(base, 101L, 1700000001000L, staging -> {
                extractCalls.incrementAndGet();
                populateBundle(staging, "should-not-run");
            });
            assertEquals(1, extractCalls.get(), "cache hit skips re-extraction completely");
            assertEquals(first.getCanonicalPath(), second.getCanonicalPath(), "same target path");

            // 3. Reinstall with same versionCode but newer lastUpdateTime replaces atomically.
            File reinstalled = AssetCache.prepare(base, 101L, 1700000099000L, staging -> {
                extractCalls.incrementAndGet();
                populateBundle(staging, "v101-b");
            });
            assertEquals(2, extractCalls.get(), "reinstall triggers fresh extraction");
            assertFalse(
                    new File(reinstalled, ".ready-101-1700000001000").exists(),
                    "old ready marker removed on reinstall");
            assertTrue(
                    new File(reinstalled, ".ready-101-1700000099000").isFile(),
                    "new ready marker present");

            // 4. Version upgrade extracts into ui-102 and cleans up stale ui-101.
            File upgraded = AssetCache.prepare(base, 102L, 1700000200000L, staging -> {
                extractCalls.incrementAndGet();
                populateBundle(staging, "v102");
            });
            assertEquals(3, extractCalls.get(), "upgrade triggers extraction");
            assertEquals("ui-102", upgraded.getName(), "upgraded dir name");
            assertFalse(new File(base, "ui-101").exists(), "stale ui-101 cleaned up");

            // 5. Missing critical entry invalidates cache and triggers clean recovery.
            assertTrue(new File(upgraded, "index.html").delete(), "delete index.html");
            assertFalse(AssetCache.isReady(upgraded, 102L, 1700000200000L), "corrupted cache invalid");
            File repaired = AssetCache.prepare(base, 102L, 1700000200000L, staging -> {
                extractCalls.incrementAndGet();
                populateBundle(staging, "v102-repaired");
            });
            assertEquals(4, extractCalls.get(), "corrupted bundle re-extracted");
            assertTrue(AssetCache.isReady(repaired, 102L, 1700000200000L), "repaired cache valid");

            // 6. Failed extraction cleans staging dir and leaves valid existing bundle intact.
            boolean threw = false;
            try {
                AssetCache.prepare(base, 102L, 1700000300000L, staging -> {
                    writeFile(new File(staging, "index.html"), "partial");
                    throw new IOException("simulated disk full");
                });
            } catch (IOException expected) {
                threw = true;
            }
            assertTrue(threw, "failed extraction throws IOException");
            assertTrue(AssetCache.isReady(repaired, 102L, 1700000200000L), "existing bundle preserved");
            String[] dirs = base.list();
            assertEquals(1, dirs != null ? dirs.length : 0, "no leaked staging or old dirs remain");
        } finally {
            AssetCache.deleteRecursively(base);
        }
    }

    private static void testBoundedShutdownDoesNotStall() {
        AtomicBoolean ranFast = new AtomicBoolean(false);
        assertTrue(
                HotelActivity.awaitBoundedShutdown(() -> ranFast.set(true), () -> true, 200L),
                "fast shutdown returns true");
        assertTrue(ranFast.get(), "fast shutdown ran");

        AtomicBoolean ranStale = new AtomicBoolean(false);
        assertTrue(
                HotelActivity.awaitBoundedShutdown(() -> ranStale.set(true), () -> false, 200L),
                "stale shutdown skips stop cleanly");
        assertFalse(ranStale.get(), "stale shutdown does not clobber active owner");

        AtomicBoolean interrupted = new AtomicBoolean(false);
        long startNs = System.nanoTime();
        boolean finished = HotelActivity.awaitBoundedShutdown(() -> {
            try {
                Thread.sleep(5_000L);
            } catch (InterruptedException e) {
                interrupted.set(true);
            }
        }, () -> true, 80L);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        assertFalse(finished, "stalled shutdown times out cleanly");
        assertTrue(elapsedMs < 1_000L, "bounded shutdown returns promptly (" + elapsedMs + "ms)");
    }

    private static void testNoticeGateFontsAndGreetings() {
        assertEquals(
                null,
                NoticeGate.resolveFontAsset(
                        new String[] {"NotoSerifSC-subset.woff2", "app.js"},
                        "NotoSerifSC-subset",
                        "NotoSerifSC-VF-"),
                "skip woff2 files for Android Typeface.Builder");
        assertEquals(
                "NotoSerifSC-subset.ttf",
                NoticeGate.resolveFontAsset(
                        new String[] {"NotoSerifSC-VF-old.ttf", "NotoSerifSC-subset.ttf"},
                        "NotoSerifSC-subset",
                        "NotoSerifSC-VF-"),
                "prefer subset serif ttf when bundled");
        assertEquals(
                "NotoSansSC-VF-abc.otf",
                NoticeGate.resolveFontAsset(
                        new String[] {"NotoSansSC-VF-abc.otf"},
                        "NotoSansSC-VF-"),
                "accept otf font asset");
        assertEquals(
                null,
                NoticeGate.resolveFontAsset(null, "NotoSansSC-VF-"),
                "null asset listing returns null cleanly");

        assertEquals("初次见面，旅者", NoticeGate.greetingForProduct("traveler"), "traveler greeting");
        assertEquals("初次见面，造梦者", NoticeGate.greetingForProduct("studio"), "studio greeting");
        assertEquals("初次见面，管理员", NoticeGate.greetingForProduct("admin"), "admin greeting");

        assertTrue(NoticeGate.isPreviewVersion("0.3.2-preview"), "preview version detected");
        assertTrue(NoticeGate.isPreviewVersion("0.3.2-Preview"), "preview case-insensitive");
        assertFalse(NoticeGate.isPreviewVersion("0.3.2"), "stable version has no preview badge");
        assertFalse(NoticeGate.isPreviewVersion(null), "null version safe");

        assertEquals("正在打开白日梦酒店…", DaydreamUi.splashSubtitle("traveler"), "traveler splash");
        assertEquals("正在启动造梦空间…", DaydreamUi.splashSubtitle("studio"), "studio splash");
        assertEquals("正在启动酒店后台…", DaydreamUi.splashSubtitle("admin"), "admin splash");
    }

    private static void testLocalConsentUiAndSanitization() {
        assertTrue(LocalConsentActivity.MIN_OPTION_ROW_HEIGHT_DP >= 48, "option row minHeight >= 48dp");
        assertEquals(16, LocalConsentActivity.CARD_CORNER_RADIUS_DP, "16dp rounded card corners");
        assertEquals(12, LocalConsentActivity.FOOTER_BUTTON_GAP_DP, "12dp footer button gap");
        assertEquals(
                Math.round(1080 * 0.94f),
                LocalConsentActivity.computeDialogWidthPx(1080, 2.75f),
                "94% screen width on 1080px phone");
        assertEquals(
                Math.round(2340 * 0.92f),
                DaydreamUi.computeModalHeightPx(2340),
                "92% screen height for Login/Approval modal");
        assertEquals(48, DaydreamUi.TRUSTED_TOP_BAR_HEIGHT_DP, "48dp trusted top bar");
        assertEquals(2, DaydreamUi.PROGRESS_BAR_HEIGHT_DP, "2dp progress bar");

        assertEquals(0xFFF7F9FC, DaydreamUi.canvas(false), "Day canvas #f7f9fc");
        assertEquals(0xFFFCFDFF, DaydreamUi.surface(false), "Day surface #fcfdff");
        assertEquals(0xFF135CB9, DaydreamUi.primary(false), "Day primary #135cb9");
        assertEquals(0xFFFFFFFF, DaydreamUi.onPrimary(false), "Day onPrimary white");
        assertEquals(0xFF181E38, DaydreamUi.canvas(true), "Night canvas #181e38");
        assertEquals(0xFF202747, DaydreamUi.surface(true), "Night surface #202747");
        assertEquals(0xFFF5D285, DaydreamUi.primary(true), "Night primary #f5d285");
        assertEquals(0xFF181E38, DaydreamUi.onPrimary(true), "Night onPrimary #181e38");

        assertEquals("白日梦酒店", LocalConsentActivity.productDisplayName("traveler"), "traveler name");
        assertEquals("造梦空间", LocalConsentActivity.productDisplayName("studio"), "studio name");
        assertEquals("酒店后台", LocalConsentActivity.productDisplayName("admin"), "admin name");

        assertEquals(
                "白日梦酒店 · 独立本机权限与隐私管理",
                LocalConsentActivity.sanitizeSummary(
                        "白日梦酒店（traveler）· 独立本机权限与隐私管理", "traveler"),
                "replace traveler slug");
        assertEquals(
                "造梦空间 · 独立本机权限与隐私管理",
                LocalConsentActivity.sanitizeSummary(
                        "白日梦酒店（studio）· 独立本机权限与隐私管理", "studio"),
                "replace studio slug");
        assertEquals(
                "酒店后台 · 独立本机权限与隐私管理",
                LocalConsentActivity.sanitizeSummary(
                        "白日梦酒店（admin）· 独立本机权限与隐私管理", "admin"),
                "replace admin slug");

        String rawLoginSummary =
                "白日梦酒店 · https://hotel.example:8443\n"
                        + "旅者 小梦 · 550e8400-e29b-41d4-a716-446655440000\n"
                        + "登录预设：个人（个人/临时/无痕/脚本/自定义）\n"
                        + "仅限本次登录。不包含 AI。\n"
                        + "取消或关闭窗口将中止本次登录并撤销云端会话。";
        LocalConsentActivity.ContextSummary parsed =
                LocalConsentActivity.parseContextSummary(rawLoginSummary, "traveler");
        assertEquals("白日梦酒店", parsed.productName, "parsed product");
        assertEquals("hotel.example:8443", parsed.hotelHost, "parsed readable hotel host");
        assertEquals("小梦", parsed.travelerName, "parsed nickname without UUID");
        assertEquals(2, parsed.notes.size(), "redundant preset line omitted, 2 notes kept");
        for (String note : parsed.notes) {
            assertFalse(note.contains("550e8400-e29b-41d4-a716-446655440000"), "no raw UUID in notes");
        }

        assertEquals("剩余 105s", LocalConsentActivity.formatCountdown(105), "countdown pill format");
        assertEquals("已超时", LocalConsentActivity.formatCountdown(0), "countdown zero format");
    }

    private static void testLoginCallbackAndTrustedOrigin() {
        assertTrue(
                LoginActivity.isCallbackParts(
                        "http", "127.0.0.1:5459", "/client/callback", "code=abc&state=xyz", null, 5459),
                "allow /client/callback with query");
        assertTrue(
                LoginActivity.isCallbackDoneParts(
                        "http", "127.0.0.1:5459", "/client/callback/done", null, null, 5459),
                "allow /client/callback/done with null query and null fragment");
        assertFalse(
                LoginActivity.isCallbackDoneParts(
                        "http", "127.0.0.1:5459", "/client/callback/done", "code=abc", null, 5459),
                "reject /client/callback/done with query");
        assertFalse(
                LoginActivity.isCallbackDoneParts(
                        "http", "127.0.0.1:5459", "/client/callback/done", null, "frag", 5459),
                "reject /client/callback/done with fragment");
        assertFalse(
                LoginActivity.isCallbackDoneParts(
                        "https", "127.0.0.1:5459", "/client/callback/done", null, null, 5459),
                "reject https scheme for loopback callback/done");
        assertFalse(
                LoginActivity.isCallbackDoneParts(
                        "http", "127.0.0.1:9999", "/client/callback/done", null, null, 5459),
                "reject mismatched port for callback/done");

        assertEquals(
                "https://id.example.test:8443",
                DaydreamUi.formatTrustedOriginParts("https", "id.example.test:8443", "id.example.test"),
                "trusted bar displays scheme and host:port only");
    }

    private static void testWindowDirection() {
        assertEquals(android.content.pm.ActivityInfo.SCREEN_ORIENTATION_PORTRAIT,
                HotelActivity.displayOrientation(390, "shell"), "phone lobby");
        assertEquals(android.content.pm.ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE,
                HotelActivity.displayOrientation(390, "landscape"), "foreground landscape dream");
        assertEquals(android.content.pm.ActivityInfo.SCREEN_ORIENTATION_PORTRAIT,
                HotelActivity.displayOrientation(390, "shell"), "exit restores lobby");
        assertEquals(android.content.pm.ActivityInfo.SCREEN_ORIENTATION_PORTRAIT,
                HotelActivity.displayOrientation(599, "portrait"), "portrait lock");
        assertEquals(android.content.pm.ActivityInfo.SCREEN_ORIENTATION_USER,
                HotelActivity.displayOrientation(599, "both"), "unrestricted dream");
        for (String kind : new String[]{"portrait", "landscape", "both", "shell"}) {
            assertEquals(android.content.pm.ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED,
                    HotelActivity.displayOrientation(600, kind), "tablet rotates");
        }
    }

    public static void main(String[] args) throws Exception {
        testWindowDirection();
        testApprovalValid();
        testHotelGenerationGuard();
        testCloudPermLabels();
        testRetentionCascade();
        testCharArrayUtf8AndZeroing();
        testPendingLatchesCancelAndZero();
        testAssetCacheSkipUpgradeAndRecovery();
        testBoundedShutdownDoesNotStall();
        testNoticeGateFontsAndGreetings();
        testLocalConsentUiAndSanitization();
        testLoginCallbackAndTrustedOrigin();
        System.out.println("NativeAppSecurityAndUiTest: all assertions passed");
    }
}
