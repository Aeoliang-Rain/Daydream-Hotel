package org.daydream.nativeapp;

import android.app.Activity;
import android.content.ClipData;
import android.content.Intent;
import android.net.Uri;
import android.os.Process;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient.FileChooserParams;
import java.util.LinkedHashSet;
import java.util.concurrent.atomic.AtomicInteger;

// One transient system selection per live traveler document. Do not retain URI
// permissions, resolve filesystem paths, or install this on authentication pages.
final class DocumentPicker {
    private static final AtomicInteger next = new AtomicInteger(0x6000);
    private final HotelActivity activity;
    private int request;
    private boolean multiple, ready;
    private Uri[] result;
    private ValueCallback<Uri[]> pending;

    DocumentPicker(HotelActivity activity) { this.activity = activity; }

    boolean open(ValueCallback<Uri[]> callback, FileChooserParams params) {
        if (pending != null || params == null) return false;
        int mode = params.getMode();
        if (mode != FileChooserParams.MODE_OPEN && mode != FileChooserParams.MODE_OPEN_MULTIPLE) return false;
        multiple = mode == FileChooserParams.MODE_OPEN_MULTIPLE;
        request = next.getAndUpdate(n -> n >= 0x6fff ? 0x6000 : n + 1);
        pending = callback;
        String[] types = params.getAcceptTypes();
        String type = types != null && types.length == 1 && "audio/*".equals(types[0]) ? "audio/*" : "*/*";
        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE).setType(type)
            .putExtra(Intent.EXTRA_ALLOW_MULTIPLE, multiple)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try {
            activity.startActivityForResult(picker, request);
        } catch (RuntimeException unavailable) {
            cancel();
        }
        return true;
    }

    private boolean readable(Uri uri) {
        return uri != null && "content".equals(uri.getScheme()) && uri.getAuthority() != null
            && activity.checkUriPermission(uri, Process.myPid(), Process.myUid(),
                Intent.FLAG_GRANT_READ_URI_PERMISSION) == android.content.pm.PackageManager.PERMISSION_GRANTED;
    }

    boolean receive(int id, int code, Intent data) {
        if (pending == null || request != id || ready) return false;
        ready = true;
        if (code != Activity.RESULT_OK || data == null) return true;
        try {
            ClipData items = data.getClipData();
            int n = items == null ? 1 : items.getItemCount();
            if (n < 1 || n > (multiple ? 64 : 1)) return true;
            LinkedHashSet<Uri> selected = new LinkedHashSet<>();
            for (int i = 0; i < n; ++i) {
                Uri uri = items == null ? data.getData() : items.getItemAt(i).getUri();
                if (!readable(uri)) return true;
                selected.add(uri);
            }
            result = selected.toArray(new Uri[0]);
        } catch (RuntimeException unsupported) {
            result = null;
        }
        return true;
    }

    void resume(boolean current) {
        if (ready) finish(current ? result : null);
    }

    void cancel() { finish(null); }

    private void finish(Uri[] value) {
        ValueCallback<Uri[]> callback = pending;
        pending = null;
        result = null;
        ready = false;
        if (callback != null) callback.onReceiveValue(value);
    }
}
