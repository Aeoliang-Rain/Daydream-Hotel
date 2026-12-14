import type { ConsentDecision } from "@daydream/contracts";
import { isAllowedEgressRequestHeader, isAllowedEgressResponseHeader } from "@daydream/contracts";
import { decodeBase64, encodeBase64, toArrayBuffer, toUint8Array } from "./bytes.js";
import { DaydreamError } from "./errors.js";
import { getRuntimeState, rpc } from "./runtime.js";

export type NetMethod = "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE";

export interface NetRequestInit {
  method?: string;
  headers?: Record<string, string> | Headers;
  body?: string | Uint8Array | ArrayBuffer | Blob | Record<string, unknown> | unknown[] | null;
  query?: Record<string, string>;
  timeoutMs?: number;
  signal?: AbortSignal;
  endpointId?: string;
  contentType?: string;
}

export type NetHeaders = Record<string, string> & {
  get(name: string): string | null;
};

export interface NetResponse {
  status: number;
  ok: boolean;
  headers: NetHeaders;
  text(): Promise<string>;
  json<T = unknown>(): Promise<T>;
  arrayBuffer(): Promise<ArrayBuffer>;
  blob(): Promise<Blob>;
}

export interface NetAccessStatus {
  available: boolean;
  granted: boolean;
  consent: ConsentDecision | null;
  endpoints: string[];
  maxRequestBytes?: number;
  maxResponseBytes?: number;
  maxTimeoutMs?: number;
  maxConcurrency?: number;
  maxRatePerMin?: number;
  [key: string]: unknown;
}

const NET_METHODS: readonly string[] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];

function netLimit(
  key: "maxNetRequestBytes" | "maxNetResponseBytes" | "maxNetTimeoutMs",
  fallback: number,
): number {
  const limits = getRuntimeState().limits;
  const value = limits[key];
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : fallback;
}

function normalizeConsent(value: unknown): ConsentDecision | null {
  return value === "granted" || value === "revoked" ? value : null;
}

function normalizeNetStatus(raw: unknown): NetAccessStatus {
  const record =
    raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
  const consentRaw = normalizeConsent(record.consent ?? record.decision);
  const available =
    typeof record.available === "boolean"
      ? record.available
      : typeof record.enabled === "boolean"
        ? record.enabled
        : true;
  const granted = typeof record.granted === "boolean" ? record.granted : consentRaw === "granted";
  const consent = consentRaw ?? (granted ? "granted" : null);
  const endpoints: string[] = [];
  if (Array.isArray(record.endpoints)) {
    for (const item of record.endpoints) {
      if (typeof item === "string") {
        endpoints.push(item);
      } else if (item && typeof item === "object") {
        const id = (item as Record<string, unknown>).id;
        if (typeof id === "string") endpoints.push(id);
      }
    }
  }
  return {
    ...record,
    available,
    granted,
    consent,
    endpoints,
  } as NetAccessStatus;
}

function grantedFromAck(raw: unknown): boolean {
  if (typeof raw === "boolean") return raw;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  const record = raw as Record<string, unknown>;
  if (typeof record.granted === "boolean") return record.granted;
  const decision = normalizeConsent(record.decision ?? record.consent);
  return decision === "granted";
}

function hasControlCharacters(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function hasControlOrSpace(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 0x20 || code === 0x7f) return true;
  }
  return false;
}

function parseNetUrl(raw: string): URL {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 4096) {
    throw new DaydreamError("NET_BLOCKED", "Invalid egress URL");
  }
  if (raw.includes("#") || raw.includes("\\") || hasControlOrSpace(raw)) {
    throw new DaydreamError("NET_BLOCKED", "Invalid egress URL");
  }
  if (!raw.startsWith("https://")) {
    throw new DaydreamError("NET_BLOCKED", "Only HTTPS URLs are allowed");
  }
  const rest = raw.slice("https://".length);
  const authorityEnd = rest.search(/[/?]/);
  const authority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd);
  if (
    authority.length === 0 ||
    authority.includes("@") ||
    authority.includes(":") ||
    authority.includes("*")
  ) {
    throw new DaydreamError("NET_BLOCKED", "Invalid egress URL authority");
  }
  const remainder = authorityEnd === -1 ? "" : rest.slice(authorityEnd);
  const rawPath = remainder.split("?")[0] ?? "";
  const lowerPath = rawPath.toLowerCase();
  if (rawPath.includes("..") || lowerPath.includes("%2e") || lowerPath.includes("%2f")) {
    throw new DaydreamError("NET_BLOCKED", "Egress path is not allowed");
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new DaydreamError("NET_BLOCKED", "Invalid egress URL");
  }
  if (url.protocol !== "https:") {
    throw new DaydreamError("NET_BLOCKED", "Only HTTPS URLs are allowed");
  }
  if (url.username || url.password || url.hash || url.port !== "") {
    throw new DaydreamError("NET_BLOCKED", "Unsafe egress URL components");
  }
  return url;
}

function normalizeMethod(method: string | undefined): NetMethod {
  const upper = (method ?? "GET").toUpperCase();
  if (!NET_METHODS.includes(upper)) {
    throw new DaydreamError("NET_BLOCKED", "Unsupported HTTP method");
  }
  return upper as NetMethod;
}

function collectHeaders(input: NetRequestInit["headers"]): Record<string, string> {
  const headers: Record<string, string> = {};
  if (!input) return headers;
  if (typeof Headers !== "undefined" && input instanceof Headers) {
    input.forEach((value, key) => {
      headers[key.toLowerCase()] = value;
    });
    return headers;
  }
  if (typeof input === "object" && !Array.isArray(input)) {
    for (const [name, value] of Object.entries(input)) {
      if (typeof value === "string") headers[name.toLowerCase()] = value;
    }
  }
  return headers;
}

function validateHeaders(headers: Record<string, string>): void {
  for (const [name, value] of Object.entries(headers)) {
    if (!isAllowedEgressRequestHeader(name)) {
      throw new DaydreamError("NET_BLOCKED", "Request header is not allowed");
    }
    if (value.length > 512) {
      throw new DaydreamError("VALIDATION_FAILED", "Invalid request header value");
    }
    if (hasControlCharacters(value)) {
      throw new DaydreamError("VALIDATION_FAILED", "Invalid request header value");
    }
  }
}

function validateContentType(value: string): string {
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > 128 ||
    hasControlCharacters(value)
  ) {
    throw new DaydreamError("VALIDATION_FAILED", "Invalid content type");
  }
  return value;
}

interface EncodedBody {
  body?: unknown;
  bodyBase64?: string;
  contentType?: string;
}

async function encodeRequestBody(init: NetRequestInit): Promise<EncodedBody> {
  const body = init.body;
  if (body === undefined || body === null) return {};
  const maxBytes = netLimit("maxNetRequestBytes", 1048576);
  if (typeof body === "string") {
    const bytes = new TextEncoder().encode(body);
    if (bytes.length > maxBytes) {
      throw new DaydreamError("PAYLOAD_TOO_LARGE", "Request body exceeds the size limit");
    }
    return { body, contentType: init.contentType };
  }
  if (typeof Blob !== "undefined" && body instanceof Blob) {
    if (body.size > maxBytes) {
      throw new DaydreamError("PAYLOAD_TOO_LARGE", "Request body exceeds the size limit");
    }
    const bytes = new Uint8Array(await body.arrayBuffer());
    return {
      bodyBase64: encodeBase64(bytes),
      contentType: init.contentType ?? (body.type.length > 0 ? body.type : undefined),
    };
  }
  const rawBytes = toUint8Array(body);
  if (rawBytes) {
    if (rawBytes.length > maxBytes) {
      throw new DaydreamError("PAYLOAD_TOO_LARGE", "Request body exceeds the size limit");
    }
    return {
      bodyBase64: encodeBase64(rawBytes),
      contentType: init.contentType,
    };
  }
  if (typeof body === "object") {
    let serialized: string | undefined;
    try {
      serialized = JSON.stringify(body);
    } catch {
      throw new DaydreamError("VALIDATION_FAILED", "Request body is not serializable");
    }
    if (typeof serialized !== "string") {
      throw new DaydreamError("VALIDATION_FAILED", "Request body is not serializable");
    }
    if (new TextEncoder().encode(serialized).length > maxBytes) {
      throw new DaydreamError("PAYLOAD_TOO_LARGE", "Request body exceeds the size limit");
    }
    return {
      body,
      contentType: init.contentType ?? "application/json",
    };
  }
  throw new DaydreamError("VALIDATION_FAILED", "Unsupported request body type");
}

function buildQuery(
  url: URL,
  extra: Record<string, string> | undefined,
): Record<string, string> | undefined {
  const query: Record<string, string> = {};
  url.searchParams.forEach((value, key) => {
    query[key] = value;
  });
  if (extra) {
    for (const [key, value] of Object.entries(extra)) {
      if (typeof value === "string") query[key] = value;
    }
  }
  const entries = Object.entries(query);
  if (entries.length === 0) return undefined;
  for (const [key, value] of entries) {
    if (key.length > 512 || value.length > 512) {
      throw new DaydreamError("VALIDATION_FAILED", "Query parameter exceeds the size limit");
    }
  }
  return query;
}

function matchesPath(pathname: string, declared: string): boolean {
  if (declared === "/") return pathname.startsWith("/");
  if (pathname === declared) return true;
  const prefix = declared.endsWith("/") ? declared : `${declared}/`;
  return pathname.startsWith(prefix);
}

function findEndpoint(
  endpointId: string | undefined,
  url: URL,
  method: string,
): { id: string } | null {
  const endpoints = getRuntimeState().endpoints;
  if (endpoints.length === 0) return null;
  if (endpointId !== undefined) {
    const match = endpoints.find((endpoint) => endpoint.id === endpointId);
    if (
      !match ||
      match.origin !== url.origin ||
      !match.methods.some((item) => item.toUpperCase() === method) ||
      !match.paths.some((path) => matchesPath(url.pathname, path))
    ) {
      throw new DaydreamError("NET_NOT_DECLARED", "Egress endpoint is not declared");
    }
    return { id: match.id };
  }
  const match = endpoints.find(
    (endpoint) =>
      endpoint.origin === url.origin &&
      endpoint.methods.some((item) => item.toUpperCase() === method) &&
      endpoint.paths.some((path) => matchesPath(url.pathname, path)),
  );
  if (!match) {
    throw new DaydreamError("NET_NOT_DECLARED", "Egress endpoint is not declared");
  }
  return { id: match.id };
}

function createNetHeaders(record: Record<string, string>): NetHeaders {
  const normalized: Record<string, string> = {};
  for (const [name, value] of Object.entries(record)) {
    if (isAllowedEgressResponseHeader(name)) {
      normalized[name.toLowerCase()] = value;
    }
  }
  const headers = { ...normalized } as NetHeaders;
  Object.defineProperty(headers, "get", {
    value: (name: string): string | null => normalized[name.toLowerCase()] ?? null,
    enumerable: false,
  });
  return headers;
}

function headersFromRecord(raw: unknown): Record<string, string> {
  const headers: Record<string, string> = {};
  if (!raw) return headers;
  if (typeof Headers !== "undefined" && raw instanceof Headers) {
    raw.forEach((value, key) => {
      headers[key] = value;
    });
    return headers;
  }
  if (typeof raw === "object" && !Array.isArray(raw)) {
    for (const [name, value] of Object.entries(raw)) {
      if (typeof value === "string") headers[name] = value;
    }
  }
  return headers;
}

async function bytesFromResponse(raw: unknown): Promise<Uint8Array> {
  if (typeof Response !== "undefined" && raw instanceof Response) {
    return new Uint8Array(await raw.arrayBuffer());
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return new Uint8Array();
  const record = raw as Record<string, unknown>;
  if (typeof record.base64 === "string") {
    try {
      return decodeBase64(record.base64);
    } catch {
      throw new DaydreamError("VALIDATION_FAILED", "Invalid net response encoding");
    }
  }
  if (typeof record.bodyBase64 === "string") {
    try {
      return decodeBase64(record.bodyBase64);
    } catch {
      throw new DaydreamError("VALIDATION_FAILED", "Invalid net response encoding");
    }
  }
  if (typeof record.text === "string") {
    return new TextEncoder().encode(record.text);
  }
  if (record.json !== undefined) {
    return new TextEncoder().encode(JSON.stringify(record.json ?? null) ?? "null");
  }
  const body = record.body;
  if (body !== undefined && body !== null) {
    if (typeof Blob !== "undefined" && body instanceof Blob) {
      return new Uint8Array(await body.arrayBuffer());
    }
    if (typeof body === "string") {
      return new TextEncoder().encode(body);
    }
    const bytes = toUint8Array(body);
    if (bytes) return bytes;
    return new TextEncoder().encode(JSON.stringify(body) ?? "null");
  }
  return new Uint8Array();
}

async function buildNetResponse(raw: unknown): Promise<NetResponse> {
  if (typeof Response !== "undefined" && raw instanceof Response) {
    const bytes = new Uint8Array(await raw.arrayBuffer());
    const headers = headersFromRecord(raw.headers);
    return makeNetResponse(raw.status, headers, bytes);
  }
  const record =
    raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
  const status =
    typeof record.status === "number" && Number.isInteger(record.status) ? record.status : 200;
  const headers = headersFromRecord(record.headers);
  if (
    typeof record.contentType === "string" &&
    record.contentType.length > 0 &&
    !Object.keys(headers).some((name) => name.toLowerCase() === "content-type")
  ) {
    headers["content-type"] = record.contentType;
  }
  const bytes = await bytesFromResponse(record);
  const maxBytes = netLimit("maxNetResponseBytes", 8388608);
  if (bytes.length > maxBytes) {
    throw new DaydreamError("NET_RESPONSE_TOO_LARGE", "Response body exceeds the size limit");
  }
  return makeNetResponse(status, headers, bytes);
}

function makeNetResponse(
  status: number,
  rawHeaders: Record<string, string>,
  bytes: Uint8Array,
): NetResponse {
  const headers = createNetHeaders(rawHeaders);
  const decoder = new TextDecoder();
  return {
    status,
    ok: status >= 200 && status < 300,
    headers,
    text: async (): Promise<string> => decoder.decode(bytes),
    json: async <T = unknown>(): Promise<T> => JSON.parse(decoder.decode(bytes)) as T,
    arrayBuffer: async (): Promise<ArrayBuffer> => toArrayBuffer(bytes),
    blob: async (): Promise<Blob> =>
      new Blob([toArrayBuffer(bytes)], {
        type: headers["content-type"] ?? "",
      }),
  };
}

async function withAbort<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) throw abortError(signal);
  return new Promise<T>((resolve, reject) => {
    const cleanup = (): void => {
      signal.removeEventListener("abort", onAbort);
    };
    const onAbort = (): void => {
      cleanup();
      reject(abortError(signal));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        cleanup();
        resolve(value);
      },
      (error: unknown) => {
        cleanup();
        reject(error);
      },
    );
  });
}

function abortError(signal: AbortSignal): Error {
  const reason = signal.reason;
  if (reason instanceof Error) return reason;
  const error = new Error("The operation was aborted");
  error.name = "AbortError";
  return error;
}

export interface NetApi {
  getAccessStatus(): Promise<NetAccessStatus>;
  requestAccess(): Promise<boolean>;
  request(url: string, init?: NetRequestInit): Promise<NetResponse>;
}

/** Declared third-party HTTPS egress helpers. */
export const net: NetApi = {
  async getAccessStatus(): Promise<NetAccessStatus> {
    return normalizeNetStatus(await rpc<unknown>("net.status", {}));
  },

  async requestAccess(): Promise<boolean> {
    return grantedFromAck(await rpc<unknown>("net.requestAccess", {}));
  },

  async request(url: string, init: NetRequestInit = {}): Promise<NetResponse> {
    const parsed = parseNetUrl(url);
    const method = normalizeMethod(init.method);
    const headers = collectHeaders(init.headers);
    const contentTypeInput =
      init.contentType === undefined ? undefined : validateContentType(init.contentType);
    const body = await encodeRequestBody(init);
    const contentType = contentTypeInput ?? body.contentType;
    if (contentType !== undefined && headers["content-type"] === undefined) {
      headers["content-type"] = contentType;
    }
    validateHeaders(headers);
    const endpoint = findEndpoint(init.endpointId, parsed, method);
    const maxTimeout = Math.min(netLimit("maxNetTimeoutMs", 15000), 15000);
    const args: Record<string, unknown> = {
      endpointId: endpoint?.id ?? init.endpointId ?? "default",
      path: parsed.pathname,
      method,
      timeoutMs: Math.min(Math.max(init.timeoutMs ?? 10000, 100), Math.max(maxTimeout, 100)),
    };
    if (endpoint === null) args.url = parsed.toString();
    const query = buildQuery(parsed, init.query);
    if (query) args.query = query;
    if (Object.keys(headers).length > 0) args.headers = headers;
    if (body.body !== undefined) args.body = body.body;
    if (body.bodyBase64 !== undefined) args.bodyBase64 = body.bodyBase64;
    if (contentType !== undefined) args.contentType = contentType;
    const response = await withAbort(rpc<unknown>("net.request", args), init.signal);
    return buildNetResponse(response);
  },
};
