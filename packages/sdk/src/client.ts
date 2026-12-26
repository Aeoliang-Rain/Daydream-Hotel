import type { ApiEnvelope, ApiPaginatedSuccess } from "@daydream/contracts";
import { clearAuthenticatedAssets, invalidateAuthenticatedAsset } from "./asset-cache.js";

import { SandboxClearRequestQuerySchema, SandboxClearResultDtoSchema } from "@daydream/contracts";
import { DaydreamApiError, type DaydreamErrorCode } from "./public.js";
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
function isRedirectStatus(status: number) {
  return status >= 300 && status < 400;
}
const RECOVERABLE_BRIDGE_ERROR_MESSAGES: Record<string, string> = {
  AUTH_REQUIRED: "登录状态已失效，请重新登录",
  UNAUTHORIZED: "登录状态已失效，请重新登录",
  VALIDATION_FAILED: "请求参数无效",
  REQUEST_FORBIDDEN: "请求被原生宿主拒绝",
  RESOURCE_NOT_FOUND: "资源不存在",
  CONFLICT_VERSION: "数据版本冲突，请刷新后重试",
  RATE_LIMITED: "请求过于频繁，请稍后重试",
  SERVICE_UNAVAILABLE: "服务暂时不可用，请稍后重试",
  TIMEOUT: "请求超时，请稍后重试",
  PAYLOAD_TOO_LARGE: "请求内容过大",
  CONNECTION_CHANGED: "连接已变更，请刷新连接状态",
  CATALOG_UNAVAILABLE: "目录数据暂时不可用",
};
function recoverableBridgeMessage(code: unknown) {
  return typeof code === "string" &&
    Object.prototype.hasOwnProperty.call(RECOVERABLE_BRIDGE_ERROR_MESSAGES, code)
    ? RECOVERABLE_BRIDGE_ERROR_MESSAGES[code]
    : undefined;
}
function isAuthFailure(code: string, status: number) {
  return status === 401 || code === "AUTH_REQUIRED" || code === "UNAUTHORIZED";
}
function statusErrorCode(status: number): DaydreamErrorCode {
  if (status === 400 || status === 422) return "VALIDATION_FAILED";
  if (status === 401) return "AUTH_REQUIRED";
  if (status === 403) return "REQUEST_FORBIDDEN";
  if (status === 404) return "RESOURCE_NOT_FOUND";
  if (status === 408 || status === 504) return "TIMEOUT";
  if (409 === status) return "CONFLICT_VERSION";
  if (status === 413) return "PAYLOAD_TOO_LARGE";
  if (status === 429) return "RATE_LIMITED";
  if (status >= 500 && status <= 599) return "SERVICE_UNAVAILABLE";
  if (status >= 400 && status <= 499) return "REQUEST_FORBIDDEN";
  return "SERVICE_UNAVAILABLE";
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
      (!/^\/api\/v1\/catalog(?:\/|$)/.test(route) && route !== "/api/v1/meta/source") ||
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
      if (code === "PROTOCOL_VIOLATION") lock(signal);
      signal?.throwIfAborted();
      if (typeof code === "string") {
        const message =
          recoverableBridgeMessage(code) ??
          (typeof (error as { message?: unknown }).message === "string"
            ? (error as { message: string }).message
            : "请求失败，请稍后重试");
        if (code === "CONNECTION_CHANGED") {
          clearLocalSession(false);
          throw new DaydreamApiError(code as DaydreamErrorCode, message, 0);
        }
        if (isAuthFailure(code, 0)) {
          clearLocalSession(false);
          throw new DaydreamApiError(
            "AUTH_REQUIRED",
            recoverableBridgeMessage("AUTH_REQUIRED")!,
            0,
          );
        }
        throw new DaydreamApiError(code as DaydreamErrorCode, message, 0);
      }
      throw new DaydreamApiError("SERVICE_UNAVAILABLE", "请求失败，请稍后重试", 0);
    }
    try {
      const { status, headers: responseHeaders, bodyBase64 } = bridgeResult;
      if (typeof bodyBase64 !== "string") throw Error();
      const bytes = Uint8Array.from(atob(bodyBase64), (ch) => ch.charCodeAt(0));
      const rawKind = kind === "raw";
      const nullBody = status === 204 || status === 205 || status === 304 || status === 101;
      // Even an empty ArrayBuffer counts as a body. These endpoints always
      // require an envelope or a marked download, never a bodyless response.
      if (
        !Number.isInteger(status) ||
        status < 200 ||
        status > 599 ||
        isRedirectStatus(status) ||
        !responseHeaders ||
        typeof responseHeaders !== "object" ||
        Array.isArray(responseHeaders) ||
        Object.values(responseHeaders).some((value) => typeof value !== "string")
      ) {
        throw new Error("无效的原生桥响应");
      }
      res = nullBody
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
    const catalogRaw = /^\/api\/v1\/catalog(?:\/|$)/.test(route);
    const rawNoContent = kind === "raw" && res.status === 204 && catalogRaw;
    const failApi = (
      code: string,
      message: string,
      status: number,
      details?: Record<string, unknown>,
    ): never => {
      signal?.throwIfAborted();
      if (isAuthFailure(code, status)) {
        clearLocalSession(false);
        throw new DaydreamApiError(
          "AUTH_REQUIRED",
          recoverableBridgeMessage("AUTH_REQUIRED") ?? "登录状态已失效，请重新登录",
          status,
          details,
        );
      }
      if (code === "CONNECTION_CHANGED") clearLocalSession(false);
      throw new DaydreamApiError(code as DaydreamErrorCode, message, status, details);
    };
    if (res.redirected) lock(signal);
    if (isRedirectStatus(res.status)) lock(signal);
    const mime = res.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
    if (kind === "raw") {
      const rawCode = catalogRaw ? "CATALOG_UNAVAILABLE" : "SERVICE_UNAVAILABLE";
      const rawMessage = catalogRaw ? "目录数据暂时不可用" : "源信息读取失败";
      if (rawNoContent) {
        result = new Uint8Array();
      } else if (res.status === 200) {
        const length = res.headers.get("content-length");
        if (length !== null && (!/^(?:0|[1-9]\d*)$/.test(length) || Number(length) > maxBytes))
          failApi(rawCode, rawMessage, res.status);
        const bytes = new Uint8Array(await res.arrayBuffer());
        if (bytes.length > maxBytes) failApi(rawCode, rawMessage, res.status);
        result = bytes;
      } else {
        if (isAuthFailure(statusErrorCode(res.status), res.status))
          failApi(
            "AUTH_REQUIRED",
            recoverableBridgeMessage("AUTH_REQUIRED") ?? "登录已失效",
            res.status,
          );
        failApi(rawCode, rawMessage, res.status);
      }
    } else if (kind === "chat" && res.status === 200) {
      if (mime !== "application/octet-stream") lock(signal);
      result = await res.blob();
    } else if (kind === "file" && res.status === 200) {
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
      const payload: ApiEnvelope<unknown> | Record<string, unknown> | null =
        mime === "application/json"
          ? await res.json().catch((error) => {
              if (!bridge) {
                signal?.throwIfAborted();
                if (error instanceof TypeError) throw error;
              }
              return null;
            })
          : null;
      assertSession();
      const envelope =
        payload && typeof payload === "object" && !Array.isArray(payload)
          ? (payload as { ok?: unknown; data?: unknown; meta?: unknown; error?: unknown })
          : null;
      const apiError =
        envelope &&
        envelope.ok === false &&
        envelope.error &&
        typeof envelope.error === "object" &&
        typeof (envelope.error as { code?: unknown }).code === "string" &&
        typeof (envelope.error as { message?: unknown }).message === "string"
          ? (envelope.error as { code: string; message: string; details?: unknown })
          : null;
      if (!res.ok) {
        if (apiError)
          failApi(
            apiError.code,
            apiError.message,
            res.status,
            apiError.details as Record<string, unknown> | undefined,
          );
        failApi(
          statusErrorCode(res.status),
          recoverableBridgeMessage(statusErrorCode(res.status)) ?? `请求失败 (${res.status})`,
          res.status,
        );
      }
      if (!envelope || envelope.ok !== true) {
        if (apiError)
          failApi(
            apiError.code,
            apiError.message,
            res.status,
            apiError.details as Record<string, unknown> | undefined,
          );
        failApi("SERVICE_UNAVAILABLE", "响应格式无效", res.status);
      }
      const env = envelope!;
      if (kind === "pages") {
        if (!Array.isArray(env.data) || !("meta" in env) || !env.meta)
          failApi("SERVICE_UNAVAILABLE", "分页响应无效", res.status);
        result = env;
      } else {
        if (!("data" in env)) failApi("SERVICE_UNAVAILABLE", "响应缺少数据", res.status);
        result = env.data;
      }
    }
    if (method === "DELETE" && file) {
      if (
        !result ||
        typeof result !== "object" ||
        !("deleted" in result) ||
        result.deleted !== true
      )
        failApi("SERVICE_UNAVAILABLE", "响应格式无效", res.status);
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
    if (error instanceof DaydreamApiError) throw error;
    if (!bridge) throw error;
    if (signal?.aborted && error === signal.reason && !gateLocked) {
      assertSession();
      throw error;
    }
    if (gateLocked) throw error;
    assertSession();
    throw new DaydreamApiError("SERVICE_UNAVAILABLE", "响应处理失败，请稍后重试", 0);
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
/**
 * Reads the raw JSON body of `/api/v1/meta/source` without treating it as an
 * API envelope. Only this exact path is allowed; parse/transport failures are
 * reported as recoverable API errors and never lock the bridge gate.
 */
export async function apiFetchRawJson<T>(path: string): Promise<T> {
  if (path !== "/api/v1/meta/source") {
    throw new DaydreamApiError("SERVICE_UNAVAILABLE", "源信息地址无效", 0);
  }
  let bytes: Uint8Array;
  try {
    bytes = await apiFetchBytes(path, 262144);
  } catch (error) {
    if (error instanceof DaydreamApiError) throw error;
    throw new DaydreamApiError("SERVICE_UNAVAILABLE", "源信息读取失败", 0);
  }
  try {
    const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (value === null || typeof value !== "object" || Array.isArray(value)) throw Error();
    return value as T;
  } catch {
    throw new DaydreamApiError("SERVICE_UNAVAILABLE", "源信息解析失败", 0);
  }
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
export function revokeChatObjectUrl(id: string, url: string) {
  const urls = decryptedUrls.get(id);
  if (urls) {
    urls.delete(url);
    if (!urls.size) decryptedUrls.delete(id);
  }
  URL.revokeObjectURL(url);
}
export function clearChatMedia(id?: string) {
  for (const [key, urls] of decryptedUrls)
    if (!id || key === id) {
      for (const url of urls) URL.revokeObjectURL(url);
      decryptedUrls.delete(key);
    }
}
onSessionReset(() => clearChatMedia());
