import { acceptWebContext, context, signedOut, rpc as web } from "../../../platform/sdk/src/client";
import { observeEditions } from "./EditionEvents";
import { browserBackend, browserRequest, inspectSite, setBrowserRoute } from "./browser/connection";
// End one generation synchronously, before navigation or another tab's notification.
export function endWebSession(expected = context()) {
  if (native || !expected || expected !== context()) return;
  signedOut();
  window.dispatchEvent(new Event("ddh-session-ended"));
}
const boot =
  location.hostname === "127.0.0.1"
    ? /^#native=([a-zA-Z0-9_-]{43})(?:&open=([0-9a-f-]{36}\.[0-9a-f]{64}))?$/.exec(location.hash)
    : undefined;
const secret = boot?.[1];
export const desktopTarget = boot?.[2];
export const native = Boolean(secret);
// Live bindings. A boot fragment only requests activation. Never infer the native
// platform from an emulated user agent, and do not enable desktop controls early.
export let hostPlatform: "web" | "windows" | "android" = "web";
export let windowsClient = false;
if (native) history.replaceState(null, "", location.pathname);
const session = secret
  ? fetch("/client/activate", {
      method: "POST",
      headers: { "X-Native-Session": secret },
      redirect: "error",
    })
      .then(async (r): Promise<{ session: string; initial: string; context?: string } | null> => {
        if (!r.ok) return null;
        const result = await r.json();
        if (
          (result.platform !== "windows" && result.platform !== "android") ||
          typeof result.session !== "string" ||
          !result.session ||
          typeof result.initial !== "string"
        )
          return null;
        hostPlatform = result.platform;
        windowsClient = hostPlatform === "windows";
        return result;
      })
      .catch(() => null)
  : undefined;
let connected: boolean | undefined;
export function webInfo() {
  if (native) throw Error("CONNECTION");
  return inspectSite(connectivity);
}
export function hotelReachable() {
  return connected;
}
function connectivity(next: boolean) {
  if (connected === next) return;
  connected = next;
  window.dispatchEvent(new Event("hotel-connection"));
}
let nativeContext: string | undefined;
let usedInitial = false;
let reauthProfile: string | undefined;
export async function initialAccount() {
  if (usedInitial) {
    const target = reauthProfile;
    reauthProfile = undefined;
    return target ?? "new";
  }
  usedInitial = true;
  const start = await session;
  if (start?.initial === "live") nativeContext = start.context;
  return start?.initial ?? "new";
}
function restart(boot: string) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(boot)) throw Error("NATIVE_EXPIRED");
  nativeContext = undefined;
  // Force a fresh document even when returning to the same entry route.
  location.replace(`/?resume=${crypto.randomUUID()}#native=${boot}`);
}
export async function notificationStream(signal: AbortSignal) {
  const expected = native ? nativeContext : context();
  if (!expected) throw Error("ACCOUNT_CHANGED");
  if (!native && browserBackend()) {
    const stream = await browserRequest<ReadableStream<Uint8Array<ArrayBuffer>>>(
      "listen",
      {},
      signal,
      expected,
    );
    signal.addEventListener(
      "abort",
      () => {
        void stream.cancel().catch(() => {});
      },
      { once: true },
    );
    return stream;
  }
  const headers = new Headers({
    "X-Daydream": "4",
    "Content-Type": "application/json",
    "X-Daydream-Context": expected,
  });
  if (session) {
    const ticket = await session;
    if (!ticket) throw Error("NATIVE_EXPIRED");
    headers.set("X-Native-Session", ticket.session);
  }
  const res = await fetch(native ? "./client/push" : "./client/rpc", {
    method: "POST",
    redirect: "error",
    headers,
    body: JSON.stringify({ command: "pushListen" }),
    signal,
  });
  if (!res.ok || !res.body || !res.headers.get("content-type")?.startsWith("text/event-stream"))
    throw Error("PUSH_DISABLED");
  return res.body;
}
export async function sendPlayback(dream: string, grant: string, pcm: ArrayBuffer) {
  const expected = nativeContext;
  const trusted = await session;
  if (!trusted || !windowsClient || !expected || nativeContext !== expected)
    throw Error("ACCOUNT_CHANGED");
  const res = await fetch("./client/audio", {
    method: "POST",
    redirect: "error",
    headers: {
      "Content-Type": "application/octet-stream",
      "X-Daydream": "4",
      "X-Native-Session": trusted.session,
      "X-Daydream-Context": expected,
      "X-Dream-Id": dream,
      "X-Dream-Output": grant,
    },
    body: pcm,
  });
  if (!res.ok || nativeContext !== expected || !(await res.json()).playing)
    throw Error("OUTPUT_UNAVAILABLE");
}
export async function post(
  path: string,
  data?: unknown,
  signal?: AbortSignal,
  expected = native ? nativeContext : context(),
) {
  if (!native && browserBackend()) {
    try {
      const result = await browserRequest<unknown>(
        path,
        (data ?? {}) as Record<string, unknown>,
        signal,
        expected,
      );
      if (
        path === "logout" ||
        (path === "accounts" &&
          ["add", "switch", "clear", "reenter", "deselect", "reconfigure"].includes(
            (data as { action: string }).action,
          ))
      )
        endWebSession(expected);
      return result;
    } catch (e) {
      if (
        e instanceof Error &&
        (e.message === "SIGNED_OUT" || (path !== "accounts" && e.message === "ACCOUNT_CHANGED"))
      )
        endWebSession(expected);
      throw e;
    }
  }
  const headers = new Headers({ "X-Daydream": "4", "Content-Type": "application/json" });
  if (expected) headers.set("X-Daydream-Context", expected);
  if (session) {
    const token = await session;
    if (!token) throw Error("NATIVE_EXPIRED");
    headers.set("X-Native-Session", token.session);
  }
  const response = await fetch(`./client/${path}`, {
    method: "POST",
    headers,
    redirect: "error",
    body: JSON.stringify(data ?? {}),
    signal,
  });
  const text = await response.text();
  // Preserve `any` return typing matching the previous `response.json()`, including valid JSON
  // primitives such as `null` (uninitialized device status) and string signatures (`attest`).
  // biome-ignore lint/suspicious/noExplicitAny: matches Fetch Response.json() contract
  let v: any;
  if (text) {
    try {
      v = JSON.parse(text);
    } catch {
      if (response.ok) throw Error("INVALID_RESPONSE");
    }
  } else if (response.ok) {
    throw Error("INVALID_RESPONSE");
  }
  if (
    native &&
    path === "rpc" &&
    expected === nativeContext &&
    response.headers.get("x-hotel-offline") === "1"
  )
    connectivity(false);
  if (!response.ok) {
    const errObj = v && typeof v === "object" ? v : {};
    const code =
      typeof errObj.error === "string"
        ? errObj.error
        : response.status === 408
          ? "REQUEST_TIMEOUT"
          : response.status === 502 || response.status === 503
            ? "UPSTREAM_UNAVAILABLE"
            : "REQUEST_FAILED";
    if (native && code === "SIGNED_OUT" && expected === nativeContext) {
      if (windowsClient && typeof errObj.reauthProfile === "string" && errObj.reauthProfile) {
        reauthProfile = errObj.reauthProfile;
        if (expected) window.dispatchEvent(new Event("ddh-session-ended"));
      }
      nativeContext = undefined;
    }
    if (!native && (code === "SIGNED_OUT" || (path !== "accounts" && code === "ACCOUNT_CHANGED")))
      endWebSession(expected);
    const err = Error(code);
    if (response.status === 409 && code === "MLS_EPOCH_CONFLICT") {
      Object.assign(err, {
        error: code,
        currentEpoch: errObj.currentEpoch,
        missingCommits: errObj.missingCommits,
      });
    }
    throw err;
  }
  if (native && path === "rpc" && (data as { command?: string })?.command === "me") {
    if (
      !v ||
      typeof v !== "object" ||
      typeof v.context !== "string" ||
      expected !== nativeContext ||
      (expected && expected !== v.context)
    )
      throw Error("ACCOUNT_CHANGED");
    reauthProfile = undefined;
    nativeContext = v.context;
    connectivity(!v.disconnected);
  }
  if (native && (path === "logout" || path === "accounts") && v && typeof v === "object" && v.boot)
    restart(v.boot);
  if (
    !native &&
    (path === "logout" ||
      (path === "accounts" &&
        ["add", "clear", "switch", "reenter", "deselect", "reconfigure"].includes(
          (data as { action: string })?.action,
        )))
  )
    endWebSession(expected);
  return v;
}
const rawRpc: typeof web = async <T>(
  command: string,
  data?: unknown,
  signal?: AbortSignal,
): Promise<T> => {
  if (native) return post("rpc", { command, data }, signal);
  const expected = context();
  if (browserBackend()) {
    const result = (await post("rpc", { command, data: data ?? {} }, signal, expected)) as T;
    if (command === "me") {
      if (expected !== context()) throw Error("ACCOUNT_CHANGED");
      acceptWebContext((result as { context?: unknown })?.context);
      await setBrowserRoute(undefined);
      connectivity(!(result as { disconnected?: boolean }).disconnected);
    }
    return result;
  }
  return web<T>(command, data, signal).then(
    (result) => {
      connectivity(true);
      return result;
    },
    (e) => {
      if (e instanceof Error && (e.message === "ACCOUNT_CHANGED" || e.message === "SIGNED_OUT"))
        endWebSession(expected);
      if (!signal?.aborted && e instanceof TypeError) connectivity(false);
      throw e;
    },
  );
};

export const rpc: typeof web = observeEditions(rawRpc);
