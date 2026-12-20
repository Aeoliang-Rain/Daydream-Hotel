package org.daydream.nativeapp;

import android.Manifest;
import android.content.pm.PackageManager;
import android.webkit.PermissionRequest;

// Android system consent remains required even when the app prompt was waived.
// A platform request covers exactly one device of the active hotel shell.
final class CaptureConsent {
    static final int REQUEST = 6572;
    private static CaptureConsent active;
    private final HotelActivity owner;
    private final PermissionRequest request;
    private final String permission;
    private final String resource;
    private boolean cancelled;
    private boolean interrupted;

    private CaptureConsent(HotelActivity owner, PermissionRequest request, String permission, String resource) {
        this.owner = owner;
        this.request = request;
        this.permission = permission;
        this.resource = resource;
    }
    private boolean granted() {
        return owner.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED;
    }
    static void request(HotelActivity activity, PermissionRequest request) {
        String[] resources = request.getResources();
        if (active != null || resources.length != 1 || !activity.trustedCapture(request)) {
            request.deny();
            return;
        }
        String permission;
        if (PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(resources[0])) permission = Manifest.permission.RECORD_AUDIO;
        else if (PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(resources[0])) permission = Manifest.permission.CAMERA;
        else {
            request.deny();
            return;
        }
        active = new CaptureConsent(activity, request, permission, resources[0]);
        if (active.granted()) active.complete(true);
        else {
            try {
                activity.requestPermissions(new String[]{permission}, REQUEST);
            } catch (RuntimeException ignored) {
                if (active != null && active.request == request) active.complete(false);
            }
        }
    }
    static void finish(HotelActivity activity, String[] permissions, int[] results) {
        CaptureConsent current = active;
        if (current == null || current.owner != activity) return;
        boolean allowed = permissions.length == 1 && current.permission.equals(permissions[0])
            && results.length == 1 && results[0] == PackageManager.PERMISSION_GRANTED;
        activity.getWindow().getDecorView().post(() -> current.complete(allowed));
    }
    static void cancel(PermissionRequest request) {
        // Keep the operation reserved until its own system callback arrives.
        if (active != null && active.request == request) active.cancelled = true;
    }
    static void pause(HotelActivity activity) {
        if (active != null && active.owner == activity) active.interrupted = true;
    }
    static void release(HotelActivity activity) {
        if (active != null && active.owner == activity) active.complete(false);
    }
    private void complete(boolean allow) {
        if (active != this) return;
        active = null;
        if (cancelled) return;
        if (allow && !interrupted && granted() && owner.trustedCapture(request)) request.grant(new String[]{resource});
        else request.deny();
    }
}
