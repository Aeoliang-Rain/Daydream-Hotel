package org.daydream.nativeapp;

import android.content.Intent;
import android.os.Binder;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.RemoteException;

import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

// Owned by the application process. Only this endpoint can name the Rust
// operation. The explicit activity gets a one-shot Binder, no network address,
// session, URL, or credentials. The private socket pair has no listening port.
final class ProtectedChannel extends Binder {
    private static final int OPEN = FIRST_CALL_TRANSACTION;
    private static final int STATUS = OPEN + 1;
    private static final int RELEASE = STATUS + 1;
    private static final String KEY = "org.daydream.nativeapp.view";
    static final int MAX_INPUT = 1024 * 1024 + 256;
    static final int MAX_REPLY = 4 * 1024 * 1024 + 32769;
    private static native int status(String operation);
    private static native void release(String operation);
    private static native byte[] exchange(String operation, byte[] request);

    private final String operation;
    private final boolean login;
    private final AtomicBoolean retired = new AtomicBoolean();
    private int owner;
    private volatile ParcelFileDescriptor socket;

    private ProtectedChannel(String operation, boolean login) {
        this.operation = operation;
        this.login = login;
    }

    static Intent attach(Intent target, String operation, boolean login) {
        Bundle args = new Bundle();
        args.putBinder(KEY, new ProtectedChannel(operation, login));
        return target.putExtras(args);
    }

    private void retire() {
        if (retired.compareAndSet(false, true)) {
            shut(socket);
            release(operation);
        }
    }

    private static void shut(Closeable handle) {
        if (handle != null) try { handle.close(); } catch (IOException ignored) {}
    }

    @Override protected synchronized boolean onTransact(int code, Parcel in, Parcel out, int flags)
            throws RemoteException {
        int pid = Binder.getCallingPid();
        if (Binder.getCallingUid() != Process.myUid() || pid <= 0 || pid == Process.myPid()
                || out == null || (flags & IBinder.FLAG_ONEWAY) != 0 || retired.get()) return false;
        if (code == OPEN) {
            if (owner != 0 || status(operation) != 1 || in.readInt() != (login ? 1 : 0)) return false;
            IBinder lifetime = in.readStrongBinder();
            if (lifetime == null || in.dataAvail() != 0) return false;
            owner = pid;
            try {
                ParcelFileDescriptor[] pair = ParcelFileDescriptor.createSocketPair();
                socket = pair[0];
                try (ParcelFileDescriptor peer = pair[1]) {
                    lifetime.linkToDeath(this::retire, 0);
                    out.writeNoException();
                    peer.writeToParcel(out, 0);
                    new Thread(this::serve, "hotel-view").start();
                    return true;
                }
            } catch (IOException | RuntimeException | RemoteException failure) {
                retire();
                return false;
            }
        }
        if (pid != owner || in.dataAvail() != 0) return false;
        if (code == STATUS) {
            out.writeNoException();
            out.writeInt(status(operation));
            return true;
        }
        if (code == RELEASE) {
            retire();
            out.writeNoException();
            return true;
        }
        return false;
    }

    private void serve() {
        try (ParcelFileDescriptor local = socket;
             DataInputStream in = reader(local);
             DataOutputStream out = writer(local)) {
            // At most one bounded operation per view is in flight. The native
            // layer also validates the verb, route, owner and lifetime.
            while (!retired.get() && status(operation) == 1) {
                int size = in.readInt();
                if (size < 1 || size > MAX_INPUT) return;
                byte[] request = new byte[size];
                byte[] response = null;
                try {
                    in.readFully(request);
                    response = exchange(operation, request);
                    if (response == null || response.length > MAX_REPLY) return;
                    out.writeInt(response.length);
                    out.write(response);
                    out.flush();
                } finally {
                    Arrays.fill(request, (byte) 0);
                    if (response != null) Arrays.fill(response, (byte) 0);
                }
            }
        } catch (IOException | RuntimeException ignored) {
            // Closing a view interrupts outstanding reads. Never log frames.
        } finally {
            retire();
        }
    }

    private static DataInputStream reader(ParcelFileDescriptor handle) {
        return new DataInputStream(new ParcelFileDescriptor.AutoCloseInputStream(handle));
    }
    private static DataOutputStream writer(ParcelFileDescriptor handle) {
        return new DataOutputStream(new ParcelFileDescriptor.AutoCloseOutputStream(handle));
    }

    static final class Client implements Closeable {
        private final Binder lifetime = new Binder();
        private final IBinder service;
        private final ParcelFileDescriptor handle;
        private final DataInputStream input;
        private final DataOutputStream output;
        private final AtomicBoolean closed = new AtomicBoolean();

        Client(Bundle args, boolean login) throws IOException, RemoteException {
            service = args.getBinder(KEY);
            if (service == null || service instanceof Binder) throw new IOException();
            Parcel request = Parcel.obtain(), answer = Parcel.obtain();
            try {
                request.writeInt(login ? 1 : 0);
                request.writeStrongBinder(lifetime);
                if (!service.transact(OPEN, request, answer, 0)) throw new IOException();
                answer.readException();
                handle = ParcelFileDescriptor.CREATOR.createFromParcel(answer);
                input = reader(handle);
                output = writer(handle);
            } finally {
                request.recycle();
                answer.recycle();
            }
        }

        synchronized byte[] call(byte[] request) throws IOException {
            byte[] reply = null;
            try {
                if (closed.get() || request.length < 1 || request.length > MAX_INPUT) throw new IOException();
                output.writeInt(request.length);
                output.write(request);
                output.flush();
                int length = input.readInt();
                if (length < 1 || length > MAX_REPLY) throw new IOException();
                reply = new byte[length];
                input.readFully(reply);
                return reply;
            } catch (IOException | RuntimeException error) {
                if (reply != null) Arrays.fill(reply, (byte) 0);
                close();
                throw new IOException();
            } finally {
                Arrays.fill(request, (byte) 0);
            }
        }

        int status() { return closed.get() ? 0 : control(STATUS); }

        private int control(int code) {
            Parcel request = Parcel.obtain(), answer = Parcel.obtain();
            try {
                if (service.transact(code, request, answer, 0)) {
                    answer.readException();
                    if (code == STATUS) return answer.readInt();
                }
            } catch (RemoteException | RuntimeException ignored) {
                // The application process is gone.
            } finally {
                request.recycle();
                answer.recycle();
            }
            return 0;
        }

        @Override public void close() {
            if (closed.compareAndSet(false, true)) {
                shut(handle);
                control(RELEASE);
            }
        }
    }
}
