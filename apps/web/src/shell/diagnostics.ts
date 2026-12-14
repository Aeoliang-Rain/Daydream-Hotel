export type DiagnosticLevel = "debug" | "info" | "warn" | "error";

export type DiagnosticInput =
  | string
  | {
      level?: DiagnosticLevel;
      event?: string;
      message?: string;
      data?: unknown;
      [key: string]: unknown;
    };

export interface DiagnosticEntry {
  timestamp: string;
  level: DiagnosticLevel;
  event: string;
  message?: string;
  data?: unknown;
}

const MAX_ENTRIES = 100;
const MAX_STRING_LENGTH = 2048;
const MAX_ARRAY_ITEMS = 50;
const MAX_OBJECT_KEYS = 50;
const MAX_DEPTH = 6;
const entries: DiagnosticEntry[] = [];
const levels: readonly DiagnosticLevel[] = ["debug", "info", "warn", "error"];

function isSensitiveKey(key: string) {
  const normalized = key.toLowerCase();
  return (
    normalized.startsWith("x-") ||
    normalized.includes("header") ||
    normalized.includes("authorization") ||
    normalized.includes("cookie") ||
    normalized.includes("password") ||
    normalized.includes("passwd") ||
    normalized.includes("passphrase") ||
    normalized.includes("pwd") ||
    normalized.includes("secret") ||
    normalized.includes("token") ||
    normalized.includes("csrf") ||
    normalized.includes("credential") ||
    normalized.includes("apikey") ||
    normalized.includes("api-key") ||
    normalized.includes("api_key") ||
    normalized.includes("privatekey") ||
    normalized.includes("private-key") ||
    normalized.includes("private_key") ||
    normalized === "session" ||
    normalized.includes("sessionid") ||
    normalized.includes("session-id") ||
    normalized.includes("session_id") ||
    normalized.includes("密码") ||
    normalized.includes("令牌") ||
    normalized.includes("凭据")
  );
}

function sanitizeString(value: string) {
  let text = value
    .replace(
      /((?:"|')?(?:authorization|proxy-authorization|cookie|set-cookie|password|passwd|pwd|passphrase|secret|token|csrf|api[_-]?key|private[_-]?key|x-[a-z0-9-]+|密码|令牌|凭据)(?:"|')?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/gi,
      '$1"[REDACTED]"',
    )
    .replace(
      /\b(Authorization|Proxy-Authorization|Cookie|Set-Cookie)\s*[:=]\s*[^\r\n]+/gi,
      "$1: [REDACTED]",
    )
    .replace(/\b(X-[A-Za-z0-9-]+)\s*[:=]\s*[^\r\n]+/gi, "$1: [REDACTED]")
    .replace(
      /\b(password|passwd|pwd|passphrase|secret|token|csrf|api[_-]?key|private[_-]?key)\s*[:=]\s*[^\s,;}\]]+/gi,
      "$1=[REDACTED]",
    )
    .replace(/(密码|口令|令牌|凭据)\s*[:=：]\s*[^\s,;}\]]+/g, "$1=[REDACTED]")
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}/gi, "$1 [REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[REDACTED]")
    .replace(
      /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
      "[REDACTED]",
    );
  text = Array.from(text)
    .filter((ch) => {
      const code = ch.charCodeAt(0);
      return code === 9 || code === 10 || code === 13 || code >= 32;
    })
    .join("");
  if (text.length > MAX_STRING_LENGTH) text = `${text.slice(0, MAX_STRING_LENGTH)}…[truncated]`;
  return text;
}

function sanitizeValue(value: unknown, depth = 0, seen = new WeakSet<object>()): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") return sanitizeString(value);
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "function") return "[Function]";
  if (typeof value === "symbol") return sanitizeString(String(value));
  if (depth >= MAX_DEPTH) return "[Depth limit]";
  if (value instanceof Error) {
    return {
      name: sanitizeString(value.name),
      message: sanitizeString(value.message),
      stack: value.stack ? sanitizeString(value.stack) : undefined,
    };
  }
  if (typeof value !== "object") return sanitizeString(String(value));
  if (seen.has(value)) return "[Circular]";
  seen.add(value);
  if (Array.isArray(value)) {
    const result = value
      .slice(0, MAX_ARRAY_ITEMS)
      .map((item) => sanitizeValue(item, depth + 1, seen));
    if (value.length > MAX_ARRAY_ITEMS) result.push("[Truncated]");
    return result;
  }
  const result: Record<string, unknown> = {};
  const keys = Object.keys(value).slice(0, MAX_OBJECT_KEYS);
  for (const key of keys) {
    const safeKey = sanitizeString(key).slice(0, 128);
    if (isSensitiveKey(key)) {
      result[safeKey] = "[REDACTED]";
      continue;
    }
    result[safeKey] = sanitizeValue((value as Record<string, unknown>)[key], depth + 1, seen);
  }
  if (Object.keys(value).length > MAX_OBJECT_KEYS) result.truncated = true;
  return result;
}

export function recordDiagnostic(input: DiagnosticInput) {
  const timestamp = new Date().toISOString();
  let entry: DiagnosticEntry;
  if (typeof input === "string") {
    entry = {
      timestamp,
      level: "info",
      event: "diagnostic",
      message: sanitizeString(input),
    };
  } else {
    const level = input.level && levels.includes(input.level) ? input.level : "info";
    const event = sanitizeString(String(input.event ?? "diagnostic")).slice(0, 128);
    const message = typeof input.message === "string" ? sanitizeString(input.message) : undefined;
    let data: unknown;
    if ("data" in input) {
      data = sanitizeValue(input.data);
    } else {
      const rest: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(input)) {
        if (key === "level" || key === "event" || key === "message" || key === "data") continue;
        rest[key] = value;
      }
      if (Object.keys(rest).length > 0) data = sanitizeValue(rest);
    }
    entry = {
      timestamp,
      level,
      event,
      ...(message !== undefined ? { message } : {}),
      ...(data !== undefined ? { data } : {}),
    };
  }
  entries.push(entry);
  if (entries.length > MAX_ENTRIES) entries.splice(0, entries.length - MAX_ENTRIES);
}

let hooksInstalled = false;
let removeHooks: (() => void) | undefined;

export function installGlobalDiagnosticHooks() {
  if (hooksInstalled || typeof window === "undefined") return () => {};
  hooksInstalled = true;
  const onError = (event: ErrorEvent) => {
    const error = event.error;
    recordDiagnostic({
      level: "error",
      event: "window.error",
      message: event.message || (error instanceof Error ? error.message : "脚本错误"),
      data: {
        filename: event.filename,
        lineno: event.lineno,
        colno: event.colno,
        stack: error instanceof Error ? error.stack : undefined,
      },
    });
  };
  const onUnhandledRejection = (event: PromiseRejectionEvent) => {
    const reason = event.reason;
    recordDiagnostic({
      level: "error",
      event: "window.unhandledrejection",
      message: reason instanceof Error ? reason.message : String(reason),
      data: {
        stack: reason instanceof Error ? reason.stack : undefined,
      },
    });
  };
  window.addEventListener("error", onError);
  window.addEventListener("unhandledrejection", onUnhandledRejection);
  removeHooks = () => {
    window.removeEventListener("error", onError);
    window.removeEventListener("unhandledrejection", onUnhandledRejection);
    hooksInstalled = false;
    removeHooks = undefined;
  };
  return removeHooks;
}

export function clearDiagnostics() {
  entries.length = 0;
}

export function exportSanitizedDiagnostics(meta?: Record<string, unknown> | string) {
  const exported = {
    schemaVersion: 1,
    exportedAt: new Date().toISOString(),
    meta: meta === undefined ? {} : sanitizeValue(meta),
    entries: entries.map((entry) => sanitizeValue(entry)),
  };
  let serialized = JSON.stringify(exported, null, 2);
  const maxExportLength = 200_000;
  if (serialized.length > maxExportLength)
    serialized = `${serialized.slice(0, maxExportLength)}\n…[truncated]`;
  return serialized;
}
