import { type Account, context } from "../../../platform/sdk/src/client";
import { native, post, rpc } from "./connection";

export interface Identity {
  instanceId: string;
  userId: string;
  deviceId: string;
  identitySignPubKeyBase64: string;
  identityDhPubKeyBase64: string;
  revokedAt: string | null;
}
export interface Current {
  generation: string;
  device: Identity;
}
export interface Entry {
  device: Identity;
  fingerprint: string;
  state: "trusted" | "pending";
}
export type Action = "enroll" | "approve" | "revoke" | "requestRecovery";
export interface Recovery {
  request: string;
  user: string;
  name: string;
  device: string;
  fingerprint: string;
  expires: string;
}
export function assertAccount(account: Account) {
  if (!native && (!account.context || account.context !== context())) throw Error("DEVICE_CHANGED");
}
export async function fingerprint(device: Identity) {
  const data = new TextEncoder().encode(JSON.stringify(device, Object.keys(device).sort()));
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, "0")).join("");
}

const WORKER_IDLE_MS = 45_000;
const OP_TIMEOUT_MS = 15_000;
const PASSWORD_OP_TIMEOUT_MS = 30_000;

type NativeBase64Bytes = Uint8Array & { toBase64?: () => string };
function bytesToBase64(bytes: Uint8Array) {
  const nativeBytes = bytes as NativeBase64Bytes;
  if (typeof nativeBytes.toBase64 === "function") return nativeBytes.toBase64();
  let out = "";
  for (let i = 0; i < bytes.length; i += 8192)
    out += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(out);
}

const BINARY_ARG_FIELDS: Readonly<Record<string, string>> = {
  plaintext: "plaintextB64",
  aad: "aadB64",
  label: "labelB64",
  context: "contextB64",
  password: "passwordB64",
  dataKey: "dataKeyB64",
  keyBytes: "keyBytesB64",
};

function isUint8Array(value: unknown): value is Uint8Array {
  return (
    value instanceof Uint8Array ||
    (ArrayBuffer.isView(value) && Object.prototype.toString.call(value) === "[object Uint8Array]")
  );
}

function encodeArgsForNative(args: unknown): unknown {
  if (!args || typeof args !== "object" || Array.isArray(args)) return args;
  const input = args as Record<string, unknown>;
  let copy: Record<string, unknown> | undefined;
  for (const [field, b64Field] of Object.entries(BINARY_ARG_FIELDS)) {
    const value = input[field];
    if (isUint8Array(value)) {
      copy ??= { ...input };
      delete copy[field];
      copy[b64Field] = bytesToBase64(value);
    }
  }
  return copy ?? args;
}

type PendingOp = {
  expectedContext: string | undefined;
  timer: ReturnType<typeof setTimeout>;
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
};

type WorkerPoolEntry = {
  key: string;
  temporary: boolean;
  worker: Worker;
  nextId: number;
  pending: Map<number, PendingOp>;
  idleTimer: ReturnType<typeof setTimeout> | undefined;
};

let activePool: WorkerPoolEntry | undefined;

function teardownWorker(reason: string) {
  const entry = activePool;
  if (!entry) return;
  activePool = undefined;
  window.removeEventListener("ddh-session-ended", disposeDeviceWorker);
  window.removeEventListener("pagehide", disposeDeviceWorker);
  if (entry.idleTimer !== undefined) clearTimeout(entry.idleTimer);
  entry.worker.onmessage = null;
  entry.worker.onerror = null;
  entry.worker.onmessageerror = null;
  entry.worker.terminate();
  for (const pending of entry.pending.values()) {
    clearTimeout(pending.timer);
    pending.reject(Error(reason));
  }
  entry.pending.clear();
}

export function disposeDeviceWorker() {
  teardownWorker("DEVICE_CHANGED");
}

function scheduleIdle(entry: WorkerPoolEntry) {
  if (entry.idleTimer !== undefined) clearTimeout(entry.idleTimer);
  if (entry.temporary || entry.pending.size > 0 || activePool !== entry) return;
  entry.idleTimer = setTimeout(() => {
    if (activePool === entry && entry.pending.size === 0) {
      teardownWorker("DEVICE_UNAVAILABLE");
    }
  }, WORKER_IDLE_MS);
}

function getWorkerEntry(account: Account): WorkerPoolEntry {
  const temporary = account.loginChoices?.retention?.retainDeviceKeys !== true;
  const key = JSON.stringify([account.context ?? "", account.instance, account.id, temporary]);
  if (activePool && activePool.key !== key) {
    teardownWorker("DEVICE_CHANGED");
  }
  if (activePool) {
    if (activePool.idleTimer !== undefined) {
      clearTimeout(activePool.idleTimer);
      activePool.idleTimer = undefined;
    }
    return activePool;
  }
  const worker = new Worker("./device/worker.js", { type: "module" });
  const entry: WorkerPoolEntry = {
    key,
    temporary,
    worker,
    nextId: 1,
    pending: new Map(),
    idleTimer: undefined,
  };
  worker.onerror = () => {
    if (activePool === entry) teardownWorker("DEVICE_UNAVAILABLE");
  };
  worker.onmessageerror = () => {
    if (activePool === entry) teardownWorker("DEVICE_UNAVAILABLE");
  };
  worker.onmessage = ({ data }) => {
    if (!data || typeof data.id !== "number") return;
    const item = entry.pending.get(data.id);
    if (!item) return;
    entry.pending.delete(data.id);
    clearTimeout(item.timer);
    if (item.expectedContext !== context()) {
      if (activePool === entry) teardownWorker("DEVICE_CHANGED");
      item.reject(Error("DEVICE_CHANGED"));
      return;
    }
    if (data.ok === true) {
      item.resolve(data.value);
    } else {
      const code = typeof data.code === "string" && data.code ? data.code : "DEVICE_UNAVAILABLE";
      if (code === "DEVICE_CHANGED" || code === "NO_DEVICE") {
        if (activePool === entry) teardownWorker(code);
      }
      item.reject(Error(code));
    }
    scheduleIdle(entry);
  };
  activePool = entry;
  window.addEventListener("ddh-session-ended", disposeDeviceWorker);
  window.addEventListener("pagehide", disposeDeviceWorker);
  return entry;
}

// This private transport never crosses the dream bridge. The backend checks
// the actual invocation. A UI handle or a page-supplied approval is insufficient.
export function operation<T>(
  account: Account,
  op: string,
  generation?: string,
  args?: unknown,
  transfer: Transferable[] = [],
  business?: object,
) {
  // A delayed request from an old account must not evict the new account's worker.
  assertAccount(account);
  const invocation = business && {
    device: (args as { deviceId?: string } | undefined)?.deviceId,
    ...business,
  };
  if (native)
    return post("device", {
      instance: account.instance,
      user: account.id,
      op,
      generation,
      args: encodeArgsForNative(args),
      ...(invocation ? { business: invocation } : {}),
    }) as Promise<T>;
  if (!window.isSecureContext || typeof Worker === "undefined") throw Error("DEVICE_UNAVAILABLE");
  if (op === "permit" || op.startsWith("mls")) {
    if (!invocation) throw Error("ROOM_ACCESS_DENIED");
    return verifiedDeviceOperation<T>(account, op, generation, args, transfer, invocation);
  }
  return sendToDevice<T>(account, op, generation, args, transfer, invocation);
}

async function verifiedDeviceOperation<T>(
  account: Account,
  op: string,
  generation: string | undefined,
  args: unknown,
  transfer: Transferable[],
  business: object,
): Promise<T> {
  const { browserBackend, browserRequest } = await import("./browser/connection");
  assertAccount(account);
  if (!browserBackend()) return sendToDevice<T>(account, op, generation, args, transfer, business);
  // The device Worker constructs the request and compares its exact bytes.
  // Only the hotel browser backend can authorize it with the active login.
  const channel = new MessageChannel();
  channel.port1.onmessage = async ({ data }) => {
    channel.port1.onmessage = null;
    try {
      assertAccount(account);
      const proof = await browserRequest(
        "roomDeviceAuthorization",
        data,
        undefined,
        account.context,
      );
      assertAccount(account);
      channel.port1.postMessage(proof);
    } catch {
      channel.port1.postMessage(null);
    }
  };
  try {
    return await sendToDevice<T>(
      account,
      op,
      generation,
      args,
      [...transfer, channel.port2],
      business,
      channel.port2,
    );
  } finally {
    channel.port1.close();
  }
}

function sendToDevice<T>(
  account: Account,
  op: string,
  generation: string | undefined,
  args: unknown,
  transfer: Transferable[],
  business?: object,
  authorization?: MessagePort,
) {
  assertAccount(account);
  const entry = getWorkerEntry(account);
  const id = entry.nextId++;
  const timeoutMs = op.startsWith("password") ? PASSWORD_OP_TIMEOUT_MS : OP_TIMEOUT_MS;
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      if (!entry.pending.delete(id)) return;
      if (activePool === entry) teardownWorker("DEVICE_UNAVAILABLE");
      reject(Error("DEVICE_UNAVAILABLE"));
    }, timeoutMs);
    entry.pending.set(id, {
      expectedContext: account.context,
      timer,
      resolve: (value) => {
        if (op === "clear" && activePool === entry) teardownWorker("DEVICE_CHANGED");
        resolve(value as T);
      },
      reject,
    });
    try {
      entry.worker.postMessage(
        {
          id,
          temporary: entry.temporary,
          context: account.context,
          instance: account.instance,
          user: account.id,
          op,
          generation,
          args,
          ...(business ? { business } : {}),
          ...(authorization ? { authorization } : {}),
        },
        transfer,
      );
    } catch {
      entry.pending.delete(id);
      clearTimeout(timer);
      if (activePool === entry) teardownWorker("DEVICE_UNAVAILABLE");
      reject(Error("DEVICE_UNAVAILABLE"));
    }
  });
}
export function status(account: Account) {
  return operation<Current | null>(
    account,
    account.loginChoices?.retention?.retainDeviceKeys === true ? "status" : "create",
  );
}
export function createIdentity(account: Account) {
  return operation<Current>(account, "create");
}
export async function clearIdentity(
  account: Account,
  current: Current,
  approve: () => Promise<void>,
) {
  assertAccount(account);
  if (native) return operation<void>(account, "clear", current.generation);
  await approve();
  assertAccount(account);
  const { browserBackend, browserRequest } = await import("./browser/connection");
  assertAccount(account);
  if (!browserBackend()) return operation<void>(account, "clear", current.generation);
  // A single-use port passes a signed request, never a claimed success. The
  // device worker still obtains the approval directly from the hotel.
  const channel = new MessageChannel();
  channel.port1.onmessage = async ({ data }) => {
    channel.port1.onmessage = null;
    try {
      assertAccount(account);
      if (
        data.target?.deviceId !== current.device.deviceId ||
        data.target?.userId !== account.id ||
        data.target?.instanceId !== account.instance ||
        (await fingerprint(data.target)) !== (await fingerprint(current.device))
      ) {
        throw Error("DEVICE_CHANGED");
      }
      const authorization = await browserRequest<{ body: string; headers: Record<string, string> }>(
        "clearDeviceAuthorization",
        { target: data.target, nonce: data.nonce },
      );
      assertAccount(account);
      channel.port1.postMessage(authorization);
    } catch {
      channel.port1.postMessage(null);
    }
  };
  try {
    await operation<void>(account, "clear", current.generation, { port: channel.port2 }, [
      channel.port2,
    ]);
  } finally {
    channel.port1.close();
  }
}
export async function changeTrust(
  account: Account,
  current: Current,
  action: Action,
  target: Identity,
  approve: (nonce: string) => Promise<void>,
) {
  assertAccount(account);
  const challenge = await rpc<{ nonce: string }>("beginDevice", {
    signer: current.device.deviceId,
    action,
    target,
  });
  assertAccount(account);
  await approve(challenge.nonce);
  assertAccount(account);
  const signature = await operation<string>(account, "attest", current.generation, {
    action,
    target,
    challenge,
  });
  assertAccount(account);
  return rpc<{ request?: string; state: "pending" | "trusted" | "revoked" }>("confirmDevice", {
    nonce: challenge.nonce,
    signature,
  });
}
