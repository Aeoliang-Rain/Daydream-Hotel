import type { ApiEnvelope, ApiPaginatedSuccess } from "@daydream/contracts";
import { clearAuthenticatedAssets, invalidateAuthenticatedAsset } from "./asset-cache.js";

import { SandboxClearRequestQuerySchema, SandboxClearResultDtoSchema } from "@daydream/contracts";
import { DaydreamApiError } from "./public.js";
export { DaydreamApiError };
export type { DaydreamErrorCode } from "./public.js";
import type { NativeAdapter, SafeConnectionSnapshot } from "./desktop-bridge.js";

export interface SdkClientConfig {
  apiBaseUrl: string;
  bridge?: NativeAdapter;
  requireBridge?: boolean;
  maxUploadSizeMb?: number;
}
let config: SdkClientConfig = { apiBaseUrl: "" };
let csrf: string | null = null;
let sessionGeneration = 0;
let reconfigureEpoch = 0;
let gateLocked = false;
let credentialWriteSeq = 0;
let latestAuthSeq = 0;
let binding: string | undefined;
export const currentSession = () => sessionGeneration;
const resets = new Set<(opts: { wipeStorage: boolean }) => void>();
export function onSessionReset(fn: (opts: { wipeStorage: boolean }) => void) {
  resets.add(fn);
  return () => {
    resets.delete(fn);
  };
}
export const nativeHost = () => config.bridge;

function quarantine(signal?: AbortSignal | null): never {
  gateLocked = true;
  clearLocalSession();
  return lock(signal);
}
function validBaseUrl(raw: string) {
  if (!raw || /[\p{Cc}?#]/u.test(raw)) return;
  try {
    const url = new URL(raw);
    if (
      (url.protocol !== "http:" && url.protocol !== "https:") ||
      !url.hostname ||
      url.username ||
      url.password ||
      url.search ||
      url.hash
    )
      return;
    return url;
  } catch {
    return;
  }
}
function fingerprint(snapshot: SafeConnectionSnapshot) {
  const { instanceId, connectionGeneration, profile } = snapshot;
  if (
    !Number.isSafeInteger(connectionGeneration) ||
    connectionGeneration < 1 ||
    !instanceId ||
    profile.instanceId !== instanceId ||
    !validBaseUrl(profile.services.platformOrigin)
  )
    throw Error();
  return JSON.stringify([instanceId, profile.services.platformOrigin, connectionGeneration]);
}
export function clearLocalSession(wipeStorage = true) {
  sessionGeneration++;
  csrf = null;
  latestAuthSeq = ++credentialWriteSeq;
  clearAuthenticatedAssets();
  for (const fn of resets) fn({ wipeStorage });
}
export function configureDaydreamSdk(
  next: Partial<SdkClientConfig>,
  opts?: { wipeStorage?: boolean },
) {
  const base = (next.apiBaseUrl ?? "").replace(/\/+$/, "");
  if (base && !validBaseUrl(base)) throw new Error("无效 API 源");
  const max = next.maxUploadSizeMb ?? 15;
  if (!Number.isInteger(max) || max < 1 || max > 25)
    throw new Error("上传上限必须为 1 至 25 MiB 的整数");
  reconfigureEpoch++;
  config = { ...next, apiBaseUrl: base, maxUploadSizeMb: max };
  binding = undefined;
  clearLocalSession(opts?.wipeStorage ?? true);
  gateLocked = false;
}
export function maxUploadBytes() {
  return (config.maxUploadSizeMb ?? 15) * 1048576;
}

export function passkeyAvailable(protocol = location.protocol) {
  return ["https:", "http:"].includes(protocol) && typeof PublicKeyCredential !== "undefined";
}
export function isGateLocked() {
  return gateLocked;
}
function lock(signal?: AbortSignal | null): never {
  gateLocked = true;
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
const RECOVERABLE_BRIDGE_ERROR_MESSAGES: Record<string, string> = {
  REQUEST_FORBIDDEN: "请求被原生宿主拒绝",
  SERVICE_UNAVAILABLE: "服务暂时不可用，请稍后重试",
  TIMEOUT: "请求超时，请稍后重试",
  PAYLOAD_TOO_LARGE: "请求内容过大",
};
function recoverableBridgeMessage(code: unknown) {
  return typeof code === "string" &&
    Object.prototype.hasOwnProperty.call(RECOVERABLE_BRIDGE_ERROR_MESSAGES, code)
    ? RECOVERABLE_BRIDGE_ERROR_MESSAGES[code]
    : undefined;
}

async function pinned(bridge: NativeAdapter, session: number, signal?: AbortSignal | null) {
  try {
    if (bridge.bridgeVersion !== 2) throw Error();
    const value = await bridge.getConnectionSnapshot();
    const key = fingerprint(value);
    if (bridge !== nativeHost() || session !== sessionGeneration) throw Error();
    binding ??= key;
    if (binding !== key) throw Error();
    return value.connectionGeneration;
  } catch {
    if (session !== sessionGeneration) throw Error("会话已变更");
    return quarantine(signal);
  }
}
function encodeBody(bytes: ArrayBuffer) {
  const input = new Uint8Array(bytes);
  let string = "";
  for (let i = 0; i < input.length; i += 32768)
    string += String.fromCharCode(...input.subarray(i, i + 32768));
  return btoa(string);
}

async function transport(
  input: string,
  init: RequestInit,
  kind: "json" | "pages" | "file" | "chat" | "raw",
  maxBytes = 0,
) {
  const epoch = reconfigureEpoch;
  const assertConfig = () => {
    if (epoch !== reconfigureEpoch) throw Error("连接已变更");
  };
  const path = target(input);
  const route = path.split("?")[0] ?? "";
  const file = fileIdFor(route);
  const method = (init.method ?? "GET").toUpperCase();
  if (method === "DELETE" && route.startsWith("/api/v1/files/") && !file)
    throw new Error("文件地址无效");
  if (
    kind === "chat" &&
    (method !== "GET" ||
      !/^\/api\/v1\/chat\/media\/[0-9a-f-]{36}\/(original|thumbnail)$/.test(path))
  )
    throw new Error("聊天媒体地址无效");
  if (kind === "file" && (!file || method !== "GET")) throw new Error("文件地址无效");
  if (
    kind === "raw" &&
    (method !== "GET" ||
      !/^\/api\/v1\/catalog(?:\/|$)/.test(route) ||
      !Number.isSafeInteger(maxBytes) ||
      maxBytes < 1)
  )
    throw new Error("目录地址无效");
  const { signal } = init;
  signal?.throwIfAborted();
  const bridge = nativeHost();
  if (gateLocked) lock();
  const generation = sessionGeneration;
  const explicit =
    method === "POST" &&
    /^\/api\/v1\/auth\/(login|register-with-invite|passkey\/verify-authentication)$/.test(route);
  const writeSeq = ++credentialWriteSeq;
  if (explicit || (method === "POST" && route === "/api/v1/auth/logout")) latestAuthSeq = writeSeq;
  if (config.requireBridge && !bridge) lock();
  const expectedGeneration = bridge ? await pinned(bridge, generation, signal) : 0;
  assertConfig();
  if (generation !== sessionGeneration) throw Error("会话已变更");
  if (gateLocked) lock();

  signal?.throwIfAborted();
  const headers = new Headers(init.headers);
  const mediaUpload = method === "POST" && route === "/api/v1/chat/media/upload";
  const allowedBridgeHeader = (key: string, value: string) => {
    if (
      ["content-type", "accept", "x-daydream-caller-scope", "x-daydream-sandbox-gen"].includes(key)
    )
      return true;
    if (!mediaUpload) return false;
    if (key === "x-daydream-idempotency-key") return /^[\w-]{1,100}$/.test(value);
    if (key === "x-daydream-media-declare") return /^orig=\d{1,8};thumb=\d{1,5}$/.test(value);
    return false;
  };
  if (bridge && [...headers.entries()].some(([key, value]) => !allowedBridgeHeader(key, value)))
    throw Error("禁止保留请求头");
  headers.delete("cookie");
  headers.delete("X-Daydream-CSRF");
  if (!bridge && csrf && !["GET", "HEAD"].includes(method)) headers.set("X-Daydream-CSRF", csrf);
  headers.delete("X-Daydream-Passkey-Challenge");
  if (!(init.body instanceof FormData) && !headers.has("Content-Type"))
    headers.set("Content-Type", "application/json");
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

    signal?.throwIfAborted();
    if (explicit && writeSeq !== latestAuthSeq) throw new Error("认证请求已被取代");
    let bridgeResult: { status: number; headers: Record<string, string>; bodyBase64: string };
    try {
      bridgeResult = await bridge.apiRequest({
        expectedGeneration,
        path,
        method,
        headers: Object.fromEntries(encoded?.headers ?? headers),
        bodyBase64: body ? encodeBody(body) : undefined,
      });
    } catch (error) {
      // A late failure from an old session must not lock the new session.
      assertSession();
      const code =
        error && typeof error === "object" && "code" in error
          ? (error as { code?: unknown }).code
          : undefined;
      if (code === "CONNECTION_CHANGED") return quarantine(signal);
      if (
        code === "REQUEST_FORBIDDEN" ||
        code === "SERVICE_UNAVAILABLE" ||
        code === "TIMEOUT" ||
        code === "PAYLOAD_TOO_LARGE"
      ) {
        const recoverable = recoverableBridgeMessage(code);
        if (recoverable) throw new DaydreamApiError(code, recoverable, 0);
      }
      lock(signal);
    }
    try {
      const { status, headers: responseHeaders, bodyBase64 } = bridgeResult;
      if (typeof bodyBase64 !== "string") throw Error();
      const bytes = Uint8Array.from(atob(bodyBase64), (ch) => ch.charCodeAt(0));
      const noContent = kind === "raw" && status === 204;
      // Even an empty ArrayBuffer counts as a body. These endpoints always
      // require an envelope or a marked download, never a bodyless response.
      if (
        (invalidResponseStatus(status) && !noContent) ||
        !responseHeaders ||
        typeof responseHeaders !== "object" ||
        Array.isArray(responseHeaders) ||
        Object.values(responseHeaders).some((value) => typeof value !== "string")
      ) {
        throw new Error("无效的原生桥响应");
      }
      res = noContent
        ? new Response(null, { status, headers: responseHeaders })
        : new Response(bytes, { status, headers: responseHeaders });
    } catch {
      assertSession();
      lock(signal);
    }
  } else {
    res = await fetch(config.apiBaseUrl + path, {
      ...init,
      method,
      headers,
      credentials: "include",
      redirect: "error",
      cache: "no-store",
    });
  }
  let result: unknown;
  try {
    assertSession();
    const rawNoContent = kind === "raw" && res.status === 204;
    if (res.redirected || (invalidResponseStatus(res.status) && !rawNoContent)) lock(signal);
    const mime = res.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
    if (kind === "raw") {
      if (rawNoContent) {
        result = new Uint8Array();
      } else if (res.status === 200) {
        const length = res.headers.get("content-length");
        if (length !== null && (!/^(?:0|[1-9]\d*)$/.test(length) || Number(length) > maxBytes))
          throw new Error("CATALOG_UNAVAILABLE");
        const bytes = new Uint8Array(await res.arrayBuffer());
        if (bytes.length > maxBytes) throw new Error("CATALOG_UNAVAILABLE");
        result = bytes;
      } else {
        throw new Error("CATALOG_UNAVAILABLE");
      }
    } else if (kind === "chat" && res.ok) {
      if (mime !== "application/octet-stream") lock(signal);
      result = await res.blob();
    } else if (kind === "file" && res.ok) {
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
      if (!("data" in payload) || kind === "file" || kind === "chat") lock(signal);
      if (
        kind === "pages" &&
        (!Array.isArray(payload.data) || !("meta" in payload) || !payload.meta)
      )
        lock(signal);
      result = kind === "pages" ? payload : payload.data;
    }
    if (method === "DELETE" && file) {
      if (
        !result ||
        typeof result !== "object" ||
        !("deleted" in result) ||
        result.deleted !== true
      )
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
  } catch (error) {
    if (!bridge || error instanceof DaydreamApiError) throw error;
    if (kind === "raw" && error instanceof Error && error.message === "CATALOG_UNAVAILABLE")
      throw error;
    if (signal?.aborted && error === signal.reason && !gateLocked) {
      assertSession();
      throw error;
    }
    assertSession();
    lock(signal);
  }
  // A request pinned to the previous connection can complete after a switch.
  // Never adopt that response under a different binding, even without notifications.
  assertConfig();
  if (bridge) await pinned(bridge, generation, signal);
  assertSession();
  if (!bridge) {
    if (route === "/api/v1/auth/logout" || res.status === 401) csrf = null;
    else if (res.ok && res.headers.has("X-Daydream-CSRF"))
      csrf = res.headers.get("X-Daydream-CSRF");
  }
  assertConfig();
  if (gateLocked) lock(signal);
  signal?.throwIfAborted();
  if (explicit) {
    if (writeSeq !== latestAuthSeq) throw new Error("认证请求已被取代");
    clearLocalSession();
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
    if (logout && epoch === reconfigureEpoch && generation === sessionGeneration)
      clearLocalSession();
  }
}
export async function apiFetchPaginated<T>(path: string, init: RequestInit = {}) {
  return (await transport(path, init, "pages")) as Pick<ApiPaginatedSuccess<T>, "data" | "meta">;
}
export async function apiFetchBytes(path: string, maxBytes: number, signal?: AbortSignal) {
  return (await transport(path, { signal }, "raw", maxBytes)) as Uint8Array;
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

export async function chatMedia(
  mediaId: string,
  variant: "original" | "thumbnail",
  signal?: AbortSignal,
) {
  return (await transport(`/api/v1/chat/media/${mediaId}/${variant}`, { signal }, "chat")) as Blob;
}
const decryptedUrls = new Map<string, Set<string>>();
export function chatObjectUrl(id: string, blob: Blob) {
  const urls = decryptedUrls.get(id) ?? new Set<string>();
  const url = URL.createObjectURL(blob);
  urls.add(url);
  decryptedUrls.set(id, urls);
  return url;
}
export function clearChatMedia(id?: string) {
  for (const [key, urls] of decryptedUrls)
    if (!id || key === id) {
      for (const url of urls) URL.revokeObjectURL(url);
      decryptedUrls.delete(key);
    }
}
onSessionReset(() => clearChatMedia());
