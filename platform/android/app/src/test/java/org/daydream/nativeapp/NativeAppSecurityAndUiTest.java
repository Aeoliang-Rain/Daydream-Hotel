package org.daydream.nativeapp;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Pure-JVM unit tests for ApprovalActivity, LocalConsentActivity, and HotelActivity latches.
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

    public static void main(String[] args) {
        testApprovalValid();
        testCloudPermLabels();
        testRetentionCascade();
        testCharArrayUtf8AndZeroing();
        testPendingLatchesCancelAndZero();
        System.out.println("NativeAppSecurityAndUiTest: all assertions passed");
    }
}
