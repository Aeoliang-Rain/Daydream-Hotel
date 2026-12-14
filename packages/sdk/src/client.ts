import type { ApiEnvelope, ApiPaginatedSuccess } from "@daydream/contracts";
import { clearAuthenticatedAssets, invalidateAuthenticatedAsset } from "./asset-cache.js";

import { SandboxClearRequestQuerySchema, SandboxClearResultDtoSchema } from "@daydream/contracts";
import { DaydreamApiError } from "./public.js";
export { DaydreamApiError };
export interface DaydreamConnectionInfo {
  readonly origin: string;
  readonly headerName: string;
  readonly connectionGeneration: number;
}

export type ConnectionChanged = { code: "CONNECTION_CHANGED" };
export interface DaydreamBridge {
  // Only advertise this when request atomically compares and pins the connection.
  readonly supportsExpectedConnection: true;
  openConnectionSettings?: () => Promise<{ status: "updated" | "cancelled" } | boolean>;
  getConnectionInfo(): DaydreamConnectionInfo | null | Promise<DaydreamConnectionInfo | null>;
  isGateReady(): boolean;
  request(req: {
    expectedConnection: DaydreamConnectionInfo;
    path: string;
    method: string;
    headers?: Record<string, string>;
    body?: ArrayBuffer;
  }): Promise<
    ConnectionChanged | { status: number; headers: Record<string, string>; body: ArrayBuffer }
  >;
}
declare global {
  interface Window {
    __DAYDREAM_BRIDGE__?: DaydreamBridge;
  }
}
export interface SdkClientConfig {
  apiBaseUrl: string;
  authMode?: "bearer" | "cookie";
  allowBridge?: boolean;
  requireBridge?: boolean;
  hasBearerToken?: () => boolean;
  getBearerToken?: () => string | null;
  setBearerToken?: (token: string | null) => void;
  maxUploadSizeMb?: number;
}
let config: SdkClientConfig = { apiBaseUrl: "" };
let csrf: string | null = null;
let sessionGeneration = 0;
export const currentSession = () => sessionGeneration;
let reconfiguring = false;
let reconfigureEpoch = 0;
const resets = new Set<() => void>();
export function onSessionReset(fn: () => void) {
  resets.add(fn);
  return () => {
    resets.delete(fn);
  };
}
let upgradeRequired = false;
const activeBridge = () =>
  config.allowBridge === false ? undefined : globalThis.window?.__DAYDREAM_BRIDGE__;
function supportsComparison(bridge: DaydreamBridge) {
  return (
    bridge.supportsExpectedConnection === true &&
    typeof bridge.getConnectionInfo === "function" &&
    typeof bridge.isGateReady === "function" &&
    typeof bridge.request === "function"
  );
}
export function bridgeNeedsUpgrade() {
  const bridge = activeBridge();
  return upgradeRequired || (!!bridge && !supportsComparison(bridge));
}
export const supportsBridgeConnectionSettings = () =>
  typeof activeBridge()?.openConnectionSettings === "function";
export async function readBridgeConnectionInfo() {
  try {
    const bridge = activeBridge();
    if (!bridge || !supportsComparison(bridge)) return null;
    const value = await bridge.getConnectionInfo();
    if (!value || typeof value.origin !== "string" || typeof value.headerName !== "string")
      return null;
    const { origin, connectionGeneration } = value;
    if (!Number.isSafeInteger(connectionGeneration) || connectionGeneration < 1) {
      if (bridge === activeBridge()) upgradeRequired = true;
      return null;
    }
    const headerName = value.headerName.toLowerCase();
    const url = new URL(origin);
    if (
      url.origin !== origin ||
      !(
        url.protocol === "https:" ||
        (url.protocol === "http:" &&
          ["localhost", "127.0.0.1"].includes(url.hostname) &&
          ["localhost", "127.0.0.1"].includes(globalThis.location?.hostname))
      ) ||
      !/^[a-z0-9-]+$/.test(headerName) ||
      /^(x-daydream-|x-forwarded-|(?:host|origin|cookie|set-cookie|authorization|content-type|content-length|accept|user-agent|referer|x-internal-proxy-\x73ecret|x-real-ip|connection|transfer-encoding|via|forwarded)$)/.test(
        headerName,
      )
    )
      return null;
    return Object.freeze({ origin, headerName, connectionGeneration });
  } catch {
    return null;
  }
}
const pendingKey = "dh_connection_pending";
const bindingKey = "dh_session_binding";
const fingerprint = (info: DaydreamConnectionInfo | null) =>
  info && `${info.origin}\n${info.headerName}\n${info.connectionGeneration}`;
function persist(store: Storage, key: string, value: string | null) {
  if (value === null) store.removeItem(key);
  else store.setItem(key, value);
  if (store.getItem(key) !== value) throw Error("连接状态存储不可用");
}
function isolateConnection() {
  gateLocked = true;
  try {
    const store = window.sessionStorage;
    if (activeBridge() && store.getItem(pendingKey) === null) persist(store, pendingKey, "locked");
  } catch {
    // Storage may be inaccessible. Still retire the in-memory session.
  }
  try {
    clearLocalSession();
  } catch {
    // A failed erase must leave the storage fence and the in-memory lock intact.
  }
}
function quarantine(signal?: AbortSignal | null): never {
  isolateConnection();
  signal?.throwIfAborted();
  throw Error(
    bridgeNeedsUpgrade() ? "连接已锁定，请升级原生客户端" : "连接仍被锁定，请检查客户端配置",
  );
}
function eraseCredentials() {
  clearLocalSession();
  if ((config.getBearerToken || config.setBearerToken) && config.getBearerToken?.() !== null)
    throw Error("无法确认会话已清除");
}

// Notifications shorten the lifetime of stale views. Native admission remains
// authoritative for suspended tabs, missing channels and out-of-order snapshots.
let channel: BroadcastChannel | undefined;
const peerPanels = new Set<string>();
function watchConnection() {
  channel?.close();
  channel = undefined;
  peerPanels.clear();
  if (!activeBridge()) return;
  try {
    channel = new window.BroadcastChannel("dh_connection");
    channel.onmessage = ({ data }) => {
      if (!data || typeof data.id !== "string") return;
      if (data.phase === "opening") {
        peerPanels.add(data.id);
        reconfigureEpoch++;
        return;
      }
      peerPanels.delete(data.id);
      try {
        if (
          data.binding &&
          data.binding === window.sessionStorage.getItem(bindingKey) &&
          (data.phase === "cancelled" || data.phase === "updated")
        )
          return;
      } catch {
        // An unverifiable binding must not keep the session alive.
      }
      reconfigureEpoch++;
      isolateConnection();
    };
  } catch {
    // Native WebViews can disable BroadcastChannel.
  }
}
function notifyPeers(
  id: string,
  phase: "opening" | "cancelled" | "updated" | "unknown",
  binding?: string,
) {
  try {
    channel?.postMessage({ id, phase, binding });
  } catch {
    // Delivery is best effort. Do not send credentials over this channel.
  }
}

export async function openBridgeConnectionSettingsAndReset() {
  const bridge = activeBridge();
  if (reconfiguring || !bridge?.openConnectionSettings) throw Error("无法打开连接设置");
  if (!supportsComparison(bridge)) return quarantine();
  reconfiguring = true;
  const epoch = ++reconfigureEpoch;
  let fence: string | undefined;
  try {
    const store = window.sessionStorage;
    const pending = store.getItem(pendingKey);
    const bound = store.getItem(bindingKey);
    fence = crypto.randomUUID();
    persist(store, pendingKey, fence);
    const previous = await readBridgeConnectionInfo();
    const before = fingerprint(previous);
    const check = () => {
      if (
        epoch !== reconfigureEpoch ||
        bridge !== activeBridge() ||
        !supportsComparison(bridge) ||
        store.getItem(pendingKey) !== fence
      )
        throw Error();
    };
    check();
    notifyPeers(fence, "opening");
    const outcome = await bridge.openConnectionSettings();
    check();
    const current = await readBridgeConnectionInfo();
    const after = fingerprint(current);
    check();
    if (!current || !after || bridge.isGateReady() !== true) throw Error();
    if (outcome === false || (typeof outcome === "object" && outcome?.status === "cancelled")) {
      if (
        pending !== null ||
        before !== after ||
        bound !== after ||
        store.getItem(bindingKey) !== bound
      )
        throw Error();
      persist(store, pendingKey, null);
      notifyPeers(fence, "cancelled", after);
      return { updated: false };
    }
    if (outcome !== true && outcome?.status !== "updated") throw Error();
    if (previous && current.connectionGeneration <= previous.connectionGeneration) throw Error();
    gateLocked = true;
    eraseCredentials();
    check();
    if (fingerprint(await readBridgeConnectionInfo()) !== after) throw Error();
    check();
    persist(store, bindingKey, after);
    if (bridge.isGateReady() !== true) throw Error();
    persist(store, pendingKey, null);
    peerPanels.clear();
    gateLocked = false;
    notifyPeers(fence, "updated", after);
    return { updated: true };
  } catch {
    if (fence) notifyPeers(fence, "unknown");
    return quarantine();
  } finally {
    reconfiguring = false;
  }
}

// Order writes by request start. A new sign-in fences older credentials
// without retiring the active session until the sign-in actually succeeds.
let credentialWriteSeq = 0;
let latestAuthSeq = 0;
let lastRenewalSeq = 0;
let lastChallengeSeq = 0;
let gateLocked = false;
let challenge: string | null = null;
let token: string | null = null;
function replaceSession(next: string | null) {
  sessionGeneration++;
  csrf = null;
  latestAuthSeq = ++credentialWriteSeq;
  token = next;
  challenge = null;
  clearAuthenticatedAssets();
  for (const fn of resets) fn();
}
export function configureDaydreamSdk(next: Partial<SdkClientConfig>) {
  const base = (next.apiBaseUrl ?? "").replace(/\/$/, "");
  if (base && (new URL(base).origin !== base || !/^https?:\/\//.test(base)))
    throw new Error("无效 API 源");
  const max = next.maxUploadSizeMb ?? 15;
  if (!Number.isInteger(max) || max < 1 || max > 25)
    throw new Error("上传上限必须为 1 至 25 MiB 的整数");
  reconfigureEpoch++;
  config = { ...next, apiBaseUrl: base, maxUploadSizeMb: max };
  upgradeRequired = false;
  watchConnection();
  replaceSession(null);
  gateLocked = false;
}
export function maxUploadBytes() {
  return (config.maxUploadSizeMb ?? 15) * 1048576;
}
export function clearLocalSession() {
  replaceSession(null);
  config.setBearerToken?.(null);
}
export function passkeyAvailable(protocol = location.protocol) {
  return ["https:", "http:"].includes(protocol) && typeof PublicKeyCredential !== "undefined";
}
export function isGateLocked() {
  return gateLocked || peerPanels.size > 0;
}
function lock(signal?: AbortSignal | null): never {
  gateLocked = true;
  challenge = null;
  signal?.throwIfAborted();
  throw new Error("平台连接已锁定，请核对客户端配置后重新打开");
}
function target(input: string) {
  const base = config.apiBaseUrl || globalThis.location?.origin;
  const path =
    base && base !== "null" && input.startsWith(`${base}/`) ? input.slice(base.length) : input;
  const raw = path.split("?")[0] ?? "";
  if (
    !path.startsWith("/api/") ||
    raw === "/api/" ||
    /[\\#\s]/.test(path) ||
    [...path].some((ch) => ch.charCodeAt(0) < 32) ||
    /\/\/|%(?:2f|5c|25|2e|3f|23|00)/i.test(raw) ||
    new URL(path, "https://local.invalid").pathname !== raw
  )
    throw new Error("拒绝不可信 API 路径");
  return path;
}
export function resolveApiUrl(path: string) {
  return config.apiBaseUrl + target(path);
}
function fileIdFor(route: string) {
  return /^\/api\/v1\/files\/([\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12})$/i
    .exec(route)?.[1]
    ?.toLowerCase();
}
export function resolveFileUrl(input: string) {
  const id = fileIdFor(target(input).split("?")[0] ?? "");
  if (!id) throw new Error("文件地址无效");
  return `${config.apiBaseUrl}/api/v1/files/${id}`;
}
function invalidResponseStatus(status: number) {
  return (
    !Number.isInteger(status) ||
    status < 200 ||
    status > 599 ||
    status === 204 ||
    status === 205 ||
    (status >= 300 && status < 400)
  );
}

function checkBinding(
  bridge: DaydreamBridge | undefined,
  connection: DaydreamConnectionInfo | null,
  initialize = false,
) {
  try {
    if (config.allowBridge === false && !config.requireBridge) return;
    if (bridge !== activeBridge()) throw Error();
    const store = globalThis.window?.sessionStorage;
    if (
      bridge &&
      (!store || !connection || !supportsComparison(bridge) || bridge.isGateReady() !== true)
    )
      throw Error();
    if (!store) return;
    if (store.getItem(pendingKey) !== null) throw Error();
    const identity = fingerprint(connection) ?? `web\n${config.apiBaseUrl || location.origin}`;
    const bound = store.getItem(bindingKey);
    if (bound === identity) return;
    // Bootstrap only an empty credential store. Never adopt an unbound session.
    if (
      !initialize ||
      bound !== null ||
      token ||
      challenge ||
      "dh_session" in store ||
      (config.getBearerToken && config.hasBearerToken?.() !== false)
    )
      throw Error();
    persist(store, bindingKey, identity);
  } catch {
    quarantine();
  }
}

async function transport(input: string, init: RequestInit, kind: "json" | "pages" | "file") {
  if (reconfiguring || peerPanels.size) throw Error("连接设置中");
  const epoch = reconfigureEpoch;
  const assertConfig = () => {
    if (epoch !== reconfigureEpoch || reconfiguring) throw Error("连接已变更");
  };
  const path = target(input);
  const route = path.split("?")[0] ?? "";
  const file = fileIdFor(route);
  const method = (init.method ?? "GET").toUpperCase();
  if (method === "DELETE" && route.startsWith("/api/v1/files/") && !file)
    throw new Error("文件地址无效");
  if (kind === "file" && (!file || method !== "GET")) throw new Error("文件地址无效");
  const { signal } = init;
  signal?.throwIfAborted();
  const bridge = typeof window !== "undefined" ? activeBridge() : undefined;
  if (gateLocked) lock();
  const generation = sessionGeneration;
  const explicit =
    method === "POST" &&
    /^\/api\/v1\/auth\/(login|register-with-invite|passkey\/verify-authentication)$/.test(route);
  const writeSeq = ++credentialWriteSeq;
  if (explicit || (method === "POST" && route === "/api/v1/auth/logout")) latestAuthSeq = writeSeq;
  if (config.requireBridge && !bridge) lock();
  const connection = bridge ? await readBridgeConnectionInfo() : null;
  assertConfig();
  if (generation !== sessionGeneration) throw Error("会话已变更");
  if (gateLocked) lock();
  checkBinding(bridge, connection, true);
  signal?.throwIfAborted();
  const bearer = config.authMode === "bearer" || !!config.getBearerToken || !!bridge;
  const headers = new Headers(init.headers);
  headers.delete("cookie");
  headers.delete("X-Daydream-CSRF");
  if (!bearer && csrf && !["GET", "HEAD"].includes(method)) headers.set("X-Daydream-CSRF", csrf);
  headers.delete("X-Daydream-Passkey-Challenge");
  if (!(init.body instanceof FormData) && !headers.has("Content-Type"))
    headers.set("Content-Type", "application/json");
  if (bearer) {
    headers.set("X-Daydream-Auth-Mode", "bearer");
    let session: string | null;
    try {
      session = config.getBearerToken ? config.getBearerToken() : token;
    } catch {
      return quarantine();
    }
    if (session) headers.set("Authorization", `Bearer ${session}`);
    if (
      method === "POST" &&
      /^\/api\/v1\/auth\/passkey\/verify-(authentication|registration)$/.test(route) &&
      challenge
    ) {
      headers.set("X-Daydream-Passkey-Challenge", challenge);
      challenge = null;
    }
  }
  // Once dispatched, the session still owns gate checks and confirmed deletions
  // even when the caller no longer wants the result or a refreshed token.
  const assertSession = () => {
    if (generation !== sessionGeneration) throw new Error("会话已变更");
  };
  let res: Response;
  if (bridge) {
    const encoded = init.body == null ? null : new Response(init.body, { headers });
    const body = await encoded?.arrayBuffer();
    assertSession();
    assertConfig();
    if (gateLocked) lock();
    if (!connection) return quarantine();
    checkBinding(bridge, connection);
    signal?.throwIfAborted();
    if (explicit && writeSeq !== latestAuthSeq) throw new Error("认证请求已被取代");
    try {
      const result = await bridge.request({
        expectedConnection: connection,
        path,
        method,
        headers: Object.fromEntries(encoded?.headers ?? headers),
        body,
      });
      if ("code" in result) throw result;
      const { status, headers: responseHeaders, body: bytes } = result;
      // Even an empty ArrayBuffer counts as a body. These endpoints always
      // require an envelope or a marked download, never a bodyless response.
      if (
        invalidResponseStatus(status) ||
        !(bytes instanceof ArrayBuffer) ||
        !responseHeaders ||
        typeof responseHeaders !== "object" ||
        Array.isArray(responseHeaders) ||
        Object.values(responseHeaders).some((value) => typeof value !== "string")
      ) {
        throw new Error("无效的原生桥响应");
      }
      res = new Response(bytes, { status, headers: responseHeaders });
    } catch (error) {
      // A late failure from an old session must not lock the new session.
      assertSession();
      if (
        error &&
        typeof error === "object" &&
        "code" in error &&
        error.code === "CONNECTION_CHANGED"
      )
        return quarantine(signal);
      lock(signal);
    }
  } else {
    res = await fetch(config.apiBaseUrl + path, {
      ...init,
      method,
      headers,
      credentials: bearer ? "omit" : "include",
      redirect: "error",
      cache: "no-store",
    });
  }
  assertSession();
  if (res.redirected || invalidResponseStatus(res.status)) lock(signal);
  const mime = res.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
  let result: unknown;
  if (kind === "file" && res.ok) {
    if (
      res.headers.get("X-Daydream-File") !== file ||
      !mime ||
      ![
        "image/webp",
        "image/jpeg",
        "image/gif",
        "image/png",
        "text/plain",
        "application/pdf",
        "application/json",
      ].includes(mime)
    )
      lock(signal);
    result = await res.blob();
  } else {
    const payload: ApiEnvelope<unknown> | null =
      mime === "application/json"
        ? await res.json().catch((error) => {
            // A fetch body can disconnect after headers. A complete but invalid reply still locks.
            if (!bridge) {
              signal?.throwIfAborted();
              if (error instanceof TypeError) throw error;
            }
            return null;
          })
        : null;
    assertSession();
    if (!payload || typeof payload !== "object" || payload.ok !== res.ok) lock(signal);
    if (!payload.ok) {
      if (typeof payload.error?.code !== "string" || typeof payload.error.message !== "string")
        lock(signal);
      signal?.throwIfAborted();
      throw new DaydreamApiError(
        payload.error.code,
        payload.error.message,
        res.status,
        payload.error.details,
      );
    }
    if (!("data" in payload) || kind === "file") lock(signal);
    if (kind === "pages" && (!Array.isArray(payload.data) || !("meta" in payload) || !payload.meta))
      lock(signal);
    result = kind === "pages" ? payload : payload.data;
  }
  if (method === "DELETE" && file) {
    if (!result || typeof result !== "object" || !("deleted" in result) || result.deleted !== true)
      lock(signal);
    invalidateAuthenticatedAsset(path);
  }
  assertSession();
  if (method === "DELETE" && route.startsWith("/api/v1/storage/sandbox/")) {
    const dto = SandboxClearResultDtoSchema.safeParse(result);
    const query = new URL(path, "https://local.invalid").searchParams;
    const expected = Number(query.get("expectedGeneration"));
    if (
      !dto.success ||
      dto.data.targetSlug !== route.split("/").pop() ||
      (dto.data.partitionKey === null
        ? expected !== 1 ||
          dto.data.generation !== 0 ||
          dto.data.deletedFileIds.length !== 0 ||
          headers.get("X-Daydream-Caller-Scope") !== dto.data.targetSlug
        : dto.data.partitionKey !== headers.get("X-Daydream-Caller-Scope") ||
          dto.data.generation !== expected + 1) ||
      expected !== Number(headers.get("X-Daydream-Sandbox-Gen")) ||
      query.size !== 2 ||
      !SandboxClearRequestQuerySchema.safeParse(Object.fromEntries(query)).success ||
      String(expected) !== headers.get("X-Daydream-Sandbox-Gen") ||
      new Set(dto.data.deletedFileIds).size !== dto.data.deletedFileIds.length
    )
      lock(signal);
    for (const id of dto.data.deletedFileIds) invalidateAuthenticatedAsset(`/api/v1/files/${id}`);
  }
  // A request pinned to the previous connection can complete after a switch.
  // Never adopt that response under a different binding, even without notifications.
  assertConfig();
  if (bridge) {
    const current = await readBridgeConnectionInfo();
    assertSession();
    assertConfig();
    if (fingerprint(current) !== fingerprint(connection)) return quarantine(signal);
    checkBinding(bridge, connection);
  }
  if (!bearer) {
    if (route === "/api/v1/auth/logout" || res.status === 401) csrf = null;
    else if (res.ok && res.headers.has("X-Daydream-CSRF"))
      csrf = res.headers.get("X-Daydream-CSRF");
  }
  const next = res.headers.get("X-Daydream-Session-Token");
  const expectsChallenge =
    bearer && /^\/api\/v1\/auth\/passkey\/generate-(authenticate|register)-options$/.test(route);
  const nextChallenge = res.headers.get("X-Daydream-Passkey-Challenge");
  if (gateLocked || (explicit && bearer && !next) || (expectsChallenge && !nextChallenge))
    lock(signal);
  assertConfig();
  signal?.throwIfAborted();
  if (explicit) {
    if (writeSeq !== latestAuthSeq) throw new Error("认证请求已被取代");
    // Cookie mode relies on the successful response. In bearer mode the
    // configured store must accept the new token before retiring the session.
    if (bearer) config.setBearerToken?.(next);
    replaceSession(bearer ? next : null);
    return result;
  }
  if (writeSeq <= latestAuthSeq) return result;
  if (bearer && next && writeSeq > lastRenewalSeq) {
    config.setBearerToken?.(next);
    token = next;
    lastRenewalSeq = writeSeq;
  }
  if (expectsChallenge && writeSeq > lastChallengeSeq) {
    challenge = nextChallenge;
    lastChallengeSeq = writeSeq;
  }
  return result;
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const route = target(path).split("?")[0] ?? "";
  const epoch = reconfigureEpoch;
  const logout = init.method?.toUpperCase() === "POST" && route === "/api/v1/auth/logout";
  const generation = sessionGeneration;
  try {
    return (await transport(path, init, "json")) as T;
  } finally {
    if (logout && !reconfiguring && epoch === reconfigureEpoch && generation === sessionGeneration)
      clearLocalSession();
  }
}
export async function apiFetchPaginated<T>(path: string, init: RequestInit = {}) {
  return (await transport(path, init, "pages")) as Pick<ApiPaginatedSuccess<T>, "data" | "meta">;
}
export type AssetOptions = {
  callerScope?: string;
  sandboxGeneration?: number;
  signal?: AbortSignal;
};
export function scopeHeaders({
  callerScope,
  sandboxGeneration,
}: AssetOptions): Record<string, string> {
  return {
    ...(callerScope ? { "X-Daydream-Caller-Scope": callerScope } : {}),
    ...(sandboxGeneration !== undefined
      ? { "X-Daydream-Sandbox-Gen": String(sandboxGeneration) }
      : {}),
  };
}
export async function authenticatedBlob(path: string, options: AssetOptions = {}) {
  return (await transport(
    path,
    { headers: scopeHeaders(options), signal: options.signal },
    "file",
  )) as Blob;
}
