import type { Context } from "hono";
import type { ApiEnv } from "../types.js";

interface RecordedHeader {
  name: string;
  value: string;
  append: boolean;
}

const DEFAULT_SECURITY_HEADERS: ReadonlyArray<readonly [string, string]> = [
  ["Cache-Control", "private, no-store"],
  ["Referrer-Policy", "no-referrer"],
  ["X-Content-Type-Options", "nosniff"],
];

const contextHeaders = new WeakMap<object, RecordedHeader[]>();

function keyFor(c: Context<ApiEnv>): object {
  return c;
}

/**
 * Sets a header on Hono's context AND records it so routes returning raw
 * `new Response(...)` instances never lose middleware headers (such as
 * `Set-Cookie`, `X-Daydream-CSRF`, `nosniff`, `Referrer-Policy`, or `Pragma`).
 */
export function setPreservedHeader(
  c: Context<ApiEnv>,
  name: string,
  value: string,
  options?: { append?: boolean },
): void {
  const append = options?.append === true;
  c.header(name, value, append ? { append: true } : undefined);
  const key = keyFor(c);
  let list = contextHeaders.get(key);
  if (!list) {
    list = [];
    contextHeaders.set(key, list);
  }
  if (!append) {
    const lower = name.toLowerCase();
    for (let i = list.length - 1; i >= 0; i--) {
      if (list[i]!.name.toLowerCase() === lower) list.splice(i, 1);
    }
  }
  list.push({ name, value, append });
}

export function recordPreservedHeader(
  c: Context<ApiEnv>,
  name: string,
  value: string,
  append = false,
): void {
  const key = keyFor(c);
  let list = contextHeaders.get(key);
  if (!list) {
    list = [];
    contextHeaders.set(key, list);
  }
  if (!append) {
    const lower = name.toLowerCase();
    for (let i = list.length - 1; i >= 0; i--) {
      if (list[i]!.name.toLowerCase() === lower) list.splice(i, 1);
    }
  }
  list.push({ name, value, append });
}

function mergeHeadersInto(headers: Headers, recorded: readonly RecordedHeader[] | undefined): void {
  for (const [name, value] of DEFAULT_SECURITY_HEADERS) {
    if (!headers.has(name)) headers.set(name, value);
  }
  if (!recorded) return;
  for (const entry of recorded) {
    if (entry.name.toLowerCase() === "set-cookie") {
      const existing = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : [];
      if (!existing.includes(entry.value)) headers.append("Set-Cookie", entry.value);
      continue;
    }
    if (entry.append) {
      headers.append(entry.name, entry.value);
    } else if (!headers.has(entry.name)) {
      headers.set(entry.name, entry.value);
    }
  }
}

/**
 * Ensures `c.res` preserves security defaults and context-recorded headers even
 * when a downstream handler bypassed Hono helpers by returning `new Response(...)`.
 */
export function applyPreservedHeaders(c: Context<ApiEnv>): void {
  const res = c.res;
  if (!res) return;
  const recorded = contextHeaders.get(keyFor(c));
  try {
    mergeHeadersInto(res.headers, recorded);
  } catch {
    const cloned = new Headers(res.headers);
    mergeHeadersInto(cloned, recorded);
    c.res = new Response(res.body, {
      status: res.status,
      statusText: res.statusText,
      headers: cloned,
    });
  }
}

/**
 * Helper for streaming / binary routes constructing a `Response` directly while
 * preserving middleware security, CSRF, and session cookie headers.
 */
export function createRawResponse(
  c: Context<ApiEnv>,
  body: ConstructorParameters<typeof Response>[0],
  init: ResponseInit = {},
): Response {
  const headers = new Headers(init.headers);
  mergeHeadersInto(headers, contextHeaders.get(keyFor(c)));
  return new Response(body, { ...init, headers });
}
