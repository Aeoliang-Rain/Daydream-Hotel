// This module also runs in the browser backend. It never reads the network,
// clipboard, account store, cookies or ambient browser settings.
export type ConnectionDraft = {
  entry: string;
  proxy: string;
  headers: Record<string, string>;
};
export type ConnectionPolicy = {
  entry: string;
  proxies: string[];
  headers: string[];
  cookies: string[];
};
export type ConnectionInput = { entry: string; proxy: string; headers: string };
export type InviteField = {
  kind: "entry" | "proxy" | "headers" | "cookies";
  name: string;
  value: string;
};

const maxBytes = 48 * 1024;
const maxText = (maxBytes * 4) / 3;
const maxHeaders = 16;
const maxValue = 2048;
const products = ["traveler", "studio", "admin"];
const token = /^[!#$%&'*+.^_\x60|~0-9A-Za-z-]+$/;
const reserved = /^x-(?:forwarded|(?:daydream|native|loopback|identity|hotel)(?:-|$))/i;

// Only a field name may be shown for a scope error. Never put input values in
// an error message that could be copied across the worker/transport boundary.
export class ConnectionScopeError extends Error {
  readonly field?: string;
  constructor(code: string, field?: string) {
    super(code);
    this.field = field;
  }
}

function reject(code: string): never {
  // Parser exceptions (especially URL and JSON errors) may include the input.
  throw new Error(code);
}

function record(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === null || prototype === Object.prototype;
}

// Both wire formats have exactly one object. JSON.parse accepts duplicate keys
// (including escape-equivalent names). Count member separators outside strings
// before trusting the resulting object. Arrays of [name, value] need no colons.
function parseObject(source: string, code: string) {
  if (source.length > maxText) reject("CONNECTION_SIZE");
  let object: unknown;
  try {
    object = JSON.parse(source);
  } catch {
    reject(code);
  }
  if (!record(object)) reject(code);
  let quoted = false;
  let count = 0;
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (quoted && c === "\\") i++;
    else if (c === '"') quoted = !quoted;
    else if (!quoted && c === ":") count++;
  }
  if (count !== Object.keys(object).length) reject("CONNECTION_DUPLICATE");
  return Object.assign(Object.create(null) as Record<string, unknown>, object);
}

function endpoint(raw: unknown, field: "entry" | "proxy", mode: "native" | "web" | "invite") {
  const code = field === "entry" ? "CONNECTION_ENTRY" : "CONNECTION_PROXY";
  if (
    typeof raw !== "string" ||
    raw.length > maxValue ||
    !/^https?:\/\/[^/\\\s?#]+\/?$/i.test(raw) ||
    /\p{Cc}/u.test(raw)
  )
    reject(code);
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    reject(code);
  }
  const loopback =
    mode !== "invite" && (mode === "web" || field === "proxy") && url.hostname === "127.0.0.1";
  const privateProxy = field === "proxy" && mode === "native";
  if (
    !url.hostname ||
    url.port === "0" ||
    url.pathname !== "/" ||
    (!privateProxy && (url.username || url.password || raw.includes("@"))) ||
    (url.protocol !== "https:" && !loopback)
  )
    reject(code);
  return url.origin;
}

type Pair = [string, string];

function cookiePairs(raw: string): Pair[] {
  const names = new Set<string>();
  return raw.split(";").map((pair) => {
    const text = pair.trim();
    const i = text.indexOf("=");
    const name = text.slice(0, i);
    const value = text.slice(i + 1);
    const octets =
      value.length >= 2 && value.startsWith('"') && value.endsWith('"')
        ? value.slice(1, -1)
        : value;
    if (
      i < 1 ||
      !token.test(name) ||
      /^(?:__Host-|__Secure-|ddh-)/i.test(name) ||
      !/^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*$/.test(octets)
    )
      reject("CONNECTION_COOKIES");
    if (names.has(name)) reject("CONNECTION_DUPLICATE");
    names.add(name);
    return [name, value];
  });
}

function checkHeaders(
  raw: unknown,
  product: string,
  policy?: ConnectionPolicy,
): Record<string, string> {
  if (!record(raw) || Object.keys(raw).length > maxHeaders) reject("CONNECTION_HEADERS");
  const names = new Set<string>();
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(raw)) {
    const lower = name.toLowerCase();
    if (names.has(lower)) reject("CONNECTION_DUPLICATE");
    names.add(lower);
    if (
      !token.test(name) ||
      typeof value !== "string" ||
      value.length > maxValue ||
      !/^[ -~]*$/.test(value) ||
      value.trim() !== value
    )
      reject("CONNECTION_HEADERS");
    if (lower === "cookie") {
      const pairs = cookiePairs(value);
      if (policy) {
        const locked = pairs.find(([cookie]) => !policy.cookies.includes(cookie));
        if (locked) throw new ConnectionScopeError("CONNECTION_COOKIES", locked[0]);
      }
      headers.Cookie = value;
      continue;
    }
    if (lower === "x-hotel-product") {
      if (!products.includes(product) || value !== product) reject("CONNECTION_PRODUCT");
    } else if (!lower.startsWith("x-") || reserved.test(lower)) reject("CONNECTION_HEADERS");
    if (policy && !policy.headers.some((item) => item.toLowerCase() === lower))
      throw new ConnectionScopeError("CONNECTION_HEADERS", name);
    headers[name] = value;
  }
  return headers;
}

function checkDraft(
  raw: unknown,
  product: string,
  policy?: ConnectionPolicy,
  allowMissingEntry = false,
): ConnectionDraft {
  if (
    !record(raw) ||
    Object.keys(raw).length !== 3 ||
    !Object.hasOwn(raw, "entry") ||
    !Object.hasOwn(raw, "proxy") ||
    !Object.hasOwn(raw, "headers") ||
    typeof raw.entry !== "string" ||
    typeof raw.proxy !== "string" ||
    !products.includes(product)
  )
    reject("CONNECTION_FORMAT");
  const mode = policy ? "web" : "native";
  const entry =
    allowMissingEntry && !raw.entry && !policy ? "" : endpoint(raw.entry, "entry", mode);
  if (policy && entry !== endpoint(policy.entry, "entry", mode))
    throw new ConnectionScopeError("CONNECTION_ENTRY");
  if (raw.proxy) {
    endpoint(raw.proxy, "proxy", mode);
    if (policy && !policy.proxies.includes(raw.proxy))
      throw new ConnectionScopeError("CONNECTION_PROXY");
  }
  return { entry, proxy: raw.proxy, headers: checkHeaders(raw.headers, product, policy) };
}

export function validConnectionPolicy(value: unknown): value is ConnectionPolicy {
  if (
    !record(value) ||
    ![value.headers, value.proxies, value.cookies].every(
      (list) => Array.isArray(list) && list.every((item) => typeof item === "string"),
    )
  )
    return false;
  try {
    endpoint(value.entry, "entry", "web");
    for (const proxy of value.proxies as string[]) endpoint(proxy, "proxy", "web");
    return true;
  } catch {
    return false;
  }
}

// Called again by the browser backend with its own site policy.
export function checkWebConnection(
  raw: unknown,
  policy: ConnectionPolicy,
  product: string,
): ConnectionDraft {
  if (!validConnectionPolicy(policy)) reject("CONNECTION_FORMAT");
  try {
    return checkDraft(raw, product, policy);
  } catch (error) {
    if (error instanceof Error && error.message === "CONNECTION_DUPLICATE")
      reject("CONNECTION_HEADERS");
    throw error;
  }
}

export function readConnection(
  input: ConnectionInput,
  product: string,
  policy?: ConnectionPolicy,
  allowMissingEntry = false,
) {
  const headers = parseObject(input.headers.trim() ? input.headers : "{}", "CONNECTION_JSON");
  return checkDraft({ ...input, headers }, product, policy, allowMissingEntry);
}

// Public routing labels only. A valid private connection header, proxy or cookie
// is NOT automatically shareable. In particular, never copy a raw Cookie header.
// A site can define its own route or public namespace. Credential-like names
// are ineligible even inside that namespace, including split or mixed-case names.
const privateName =
  /account|assertion|auth|bearer|cookie|credential|csrf|device|digest|fingerprint|grant|identity|jwt|key|login|nonce|password|passwd|permission|private|proof|secret|session|signature|ticket|token|trust|user|xsrf/i;
const privateSegment = /^(?:access|id|mfa|otp|pass|pin|pwd|role|sid|sig|sso|uid)$/;
function publicRoute(kind: "headers" | "cookies", name: string, value: string, product: string) {
  if (kind === "headers" && name.toLowerCase() === "x-hotel-product") {
    if (!products.includes(product) || value !== product) reject("CONNECTION_PRODUCT");
    return true;
  }
  if (kind === "headers" && (!/^x-/i.test(name) || reserved.test(name))) return false;
  const label = kind === "headers" ? name.slice(2) : name;
  if (
    name.length > 64 ||
    !/^[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*$/.test(label) ||
    !/^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/.test(value)
  )
    return false;
  const parts = label.toLowerCase().split(/[-_]/);
  const custom = parts.filter((part) => part !== "route" && part !== "public");
  return (
    parts.length > custom.length &&
    !custom.some((part) => privateSegment.test(part)) &&
    !privateSegment.test(custom.join("")) &&
    !privateName.test(custom.join(""))
  );
}

export function inviteFields(draft: ConnectionDraft, product: string): InviteField[] {
  const fields: InviteField[] = [];
  for (const kind of ["entry", "proxy"] as const) {
    const value = draft[kind];
    if (!value) continue;
    try {
      endpoint(value, kind, "invite");
    } catch {
      continue; // Local or credential-bearing addresses stay private.
    }
    fields.push({ kind, name: kind === "entry" ? "酒店入口" : "代理地址", value });
  }
  for (const [name, value] of Object.entries(checkHeaders(draft.headers, product))) {
    if (name === "Cookie") {
      for (const [cookie, label] of cookiePairs(value)) {
        if (publicRoute("cookies", cookie, label, product))
          fields.push({ kind: "cookies", name: cookie, value: label });
      }
    } else if (publicRoute("headers", name, value, product))
      fields.push({ kind: "headers", name, value });
  }
  return fields;
}

function readPairs(value: unknown, kind: "headers" | "cookies", product: string): Pair[] {
  const code = kind === "headers" ? "CONNECTION_HEADERS" : "CONNECTION_COOKIES";
  // Cookies share one header and its byte limit. Even "a=b" needs three bytes.
  const count = kind === "headers" ? maxHeaders : Math.floor(maxValue / 3);
  if (!Array.isArray(value) || !value.length || value.length > count) reject(code);
  const names = new Set<string>();
  return value.map((pair) => {
    if (
      !Array.isArray(pair) ||
      pair.length !== 2 ||
      typeof pair[0] !== "string" ||
      typeof pair[1] !== "string" ||
      !publicRoute(kind, pair[0], pair[1], product)
    )
      reject(code);
    const name = kind === "headers" ? pair[0].toLowerCase() : pair[0];
    if (names.has(name)) reject("CONNECTION_DUPLICATE");
    names.add(name);
    return [pair[0], pair[1]];
  });
}

function invitation(
  raw: Record<string, unknown>,
  product: string,
  policy?: ConnectionPolicy,
): ConnectionDraft {
  if (raw.type !== "ddh.connection" || raw.v !== 1) reject("INVITE_VERSION");
  const keys = Object.keys(raw);
  if (keys.some((key) => !["type", "v", "entry", "headers", "proxy", "cookies"].includes(key)))
    reject("CONNECTION_FORMAT");
  if (keys.length === 2) reject("INVITE_EMPTY");
  if ("entry" in raw) endpoint(raw.entry, "entry", "invite");
  if ("proxy" in raw) endpoint(raw.proxy, "proxy", "invite");
  const headers = Object.fromEntries(
    "headers" in raw ? readPairs(raw.headers, "headers", product) : [],
  );
  if ("cookies" in raw)
    headers.Cookie = readPairs(raw.cookies, "cookies", product)
      .map(([key, value]) => `${key}=${value}`)
      .join("; ");
  return checkDraft(
    { entry: raw.entry ?? policy?.entry ?? "", proxy: raw.proxy ?? "", headers },
    product,
    policy,
    true,
  );
}

export function encodeInvite(selected: InviteField[], product: string): string {
  if (selected.some(({ kind }) => !["entry", "headers", "proxy", "cookies"].includes(kind)))
    reject("CONNECTION_FORMAT");
  const raw: Record<string, unknown> = { type: "ddh.connection", v: 1 };
  for (const key of ["entry", "headers", "proxy", "cookies"] as const) {
    const matches = selected.filter(({ kind }) => kind === key);
    if (!matches.length) continue;
    if (key === "entry" || key === "proxy") {
      if (matches.length !== 1) reject("CONNECTION_DUPLICATE");
      raw[key] = matches[0]?.value;
    } else raw[key] = matches.map(({ name, value }) => [name, value]);
  }
  invitation(raw, product);
  const bytes = new TextEncoder().encode(JSON.stringify(raw));
  if (bytes.length > maxBytes) reject("CONNECTION_SIZE");
  return btoa(String.fromCharCode(...bytes));
}

export function decodeInvite(
  text: string,
  product: string,
  policy?: ConnectionPolicy,
): ConnectionDraft {
  if (typeof text !== "string" || !text) reject("INVITE_ENCODING");
  if (text.length > maxText) reject("CONNECTION_SIZE");
  if (text.length % 4) reject("INVITE_ENCODING");
  let source: string;
  try {
    const bytes = atob(text);
    // atob alone tolerates whitespace, missing padding and nonzero padding bits.
    if (bytes.length > maxBytes || btoa(bytes) !== text) reject("INVITE_ENCODING");
    source = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      Uint8Array.from(bytes, (c) => c.charCodeAt(0)),
    );
  } catch {
    reject("INVITE_ENCODING");
  }
  return invitation(parseObject(source, "CONNECTION_FORMAT"), product, policy);
}
