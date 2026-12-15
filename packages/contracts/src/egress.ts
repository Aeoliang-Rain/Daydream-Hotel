import { z } from "zod";

export const EGRESS_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"] as const;
export type EgressMethod = (typeof EGRESS_METHODS)[number];
export const EgressMethodSchema = z.enum(EGRESS_METHODS);

export const EGRESS_SENDS_CATEGORIES = [
  "none",
  "user_input",
  "user_profile",
  "member_list",
  "app_data",
  "files",
] as const;
export type EgressSendsCategory = (typeof EGRESS_SENDS_CATEGORIES)[number];
export const EgressSendsCategorySchema = z.enum(EGRESS_SENDS_CATEGORIES);

export const EGRESS_RECEIVES_TYPES = ["json", "text", "image", "binary"] as const;
export type EgressReceivesType = (typeof EGRESS_RECEIVES_TYPES)[number];
export const EgressReceivesTypeSchema = z.enum(EGRESS_RECEIVES_TYPES);

export const MAX_NET_ENDPOINTS = 8;
export const MAX_NET_PATHS_PER_ENDPOINT = 16;
export const MAX_NET_REQUEST_BYTES = 1048576;
export const MAX_NET_RESPONSE_BYTES = 8388608;
export const MAX_NET_TIMEOUT_MS = 15000;
export const MAX_NET_CONCURRENCY = 4;
export const MAX_NET_RATE_PER_MIN = 60;

const RATIONALE_EMOJI_PATTERN =
  /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u;

export const RationaleStringSchema = z
  .string()
  .regex(/^[^\p{Cc}]*$/u, "说明不能包含控制字符")
  .trim()
  .min(4)
  .max(160)
  .refine((value) => !RATIONALE_EMOJI_PATTERN.test(value), "说明不能包含 Emoji");
export type RationaleString = z.infer<typeof RationaleStringSchema>;

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const RESERVED_LOCAL_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".lan",
  ".home.arpa",
  ".intranet",
  ".corp",
  ".localdomain",
  ".invalid",
] as const;

export class EgressError extends Error {
  constructor(
    readonly code: "NET_BLOCKED" | "NET_NOT_DECLARED",
    message: string = code,
  ) {
    super(message);
    this.name = "EgressError";
  }
}

function blocked(message?: string): never {
  throw new EgressError("NET_BLOCKED", message);
}

function forbiddenOriginSet(forbiddenOrigins?: Iterable<string>): Set<string> {
  const result = new Set<string>();
  if (!forbiddenOrigins) return result;
  for (const entry of forbiddenOrigins) {
    if (typeof entry !== "string") continue;
    const trimmed = entry.trim().toLowerCase();
    if (!trimmed) continue;
    result.add(trimmed);
    result.add(trimmed.replace(/\/+$/, ""));
    try {
      result.add(new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`).origin);
    } catch {
      // Ignore malformed configured entries; valid origins remain blocked by exact host match.
    }
  }
  return result;
}

export function validateEgressOrigin(raw: string, forbiddenOrigins?: Iterable<string>): string {
  if (
    typeof raw !== "string" ||
    raw.length < 9 ||
    raw.length > 261 ||
    hasControlChars(raw) ||
    /\s/.test(raw) ||
    raw.includes("*") ||
    raw.includes("@")
  )
    blocked();
  let parsedUrl: URL | null = null;
  try {
    parsedUrl = new URL(raw);
  } catch {
    parsedUrl = null;
  }
  if (!parsedUrl) blocked();
  const url = parsedUrl;
  if (url.protocol !== "https:" || url.username !== "" || url.password !== "") blocked();
  if (url.port !== "" || raw.includes(":443")) blocked();
  if (
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== "" ||
    raw.endsWith("/") ||
    raw.includes("?") ||
    raw.includes("#")
  )
    blocked();
  if (raw !== url.origin) blocked();

  const host = url.hostname.toLowerCase();
  if (
    !host ||
    host.length > 253 ||
    host.startsWith("[") ||
    host.includes("]") ||
    host.includes(":") ||
    host.includes("*") ||
    host === "localhost" ||
    host.endsWith(".localhost")
  )
    blocked();
  const labels = host.split(".");
  if (labels.length < 2) blocked();
  if (labels.some((label) => !DNS_LABEL.test(label))) blocked();
  const finalLabel = labels[labels.length - 1]!;
  if (/^\d+$/.test(finalLabel)) blocked();
  if (labels.every((label) => /^(?:0x[0-9a-f]+|\d+)$/i.test(label))) blocked();
  if (RESERVED_LOCAL_SUFFIXES.some((suffix) => host.endsWith(suffix) || host === suffix.slice(1)))
    blocked();
  if (forbiddenOriginSet(forbiddenOrigins).has(url.origin.toLowerCase())) blocked();
  return url.origin;
}

const PATH_FORBIDDEN = /(?:\.\.|%2e|%2E|%2f|%2F|[?#\\])/;

export const NetEndpointPathSchema = z
  .string()
  .min(1)
  .max(256)
  .refine(
    (path) => path.startsWith("/") && !PATH_FORBIDDEN.test(path) && !hasControlChars(path),
    "路径必须以 / 开头且不能包含穿越或控制字符",
  );

const NET_ENDPOINT_ID = /^[a-z][a-z0-9_-]{0,63}$/;
export const NetEndpointIdSchema = z.string().regex(NET_ENDPOINT_ID);

const purposeText = z
  .string()
  .trim()
  .min(4)
  .max(160)
  .refine(
    (s) =>
      !/[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u.test(s),
    "用途说明不能包含 Emoji",
  );

const unique = <T>(values: readonly T[]) => new Set(values).size === values.length;

export const NetEndpointDeclarationSchema = z
  .object({
    id: NetEndpointIdSchema,
    origin: z
      .string()
      .min(1)
      .max(261)
      .superRefine((raw, ctx) => {
        try {
          validateEgressOrigin(raw);
        } catch (error) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: error instanceof Error ? error.message : "NET_BLOCKED",
          });
        }
      }),
    paths: z.array(NetEndpointPathSchema).min(1).max(MAX_NET_PATHS_PER_ENDPOINT).refine(unique),
    methods: z.array(EgressMethodSchema).min(1).max(EGRESS_METHODS.length).refine(unique),
    purpose: purposeText,
    sends: z
      .array(EgressSendsCategorySchema)
      .min(1)
      .max(EGRESS_SENDS_CATEGORIES.length)
      .refine(unique)
      .refine((values) => !values.includes("none") || values.length === 1),
    receives: z
      .array(EgressReceivesTypeSchema)
      .min(1)
      .max(EGRESS_RECEIVES_TYPES.length)
      .refine(unique),
  })
  .strict();
export type NetEndpointDeclaration = z.infer<typeof NetEndpointDeclarationSchema>;

export const NetPermissionsSchema = z
  .object({
    rationale: RationaleStringSchema.optional(),
    endpoints: z
      .array(NetEndpointDeclarationSchema)
      .min(1)
      .max(MAX_NET_ENDPOINTS)
      .refine((endpoints) => unique(endpoints.map((endpoint) => endpoint.id))),
  })
  .strict();
export type NetPermissions = z.infer<typeof NetPermissionsSchema>;

const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const X_HEADER_NAME = /^x-[a-z0-9]+(?:-[a-z0-9]+)*$/;
const FORBIDDEN_X_HEADER_SEGMENTS = new Set([
  "daydream",
  "internal",
  "forwarded",
  "http",
  "original",
  "rewrite",
  "real",
  "proxy",
  "method",
  "sec",
  "host",
  "origin",
  "referer",
  "cookie",
  "authorization",
  "csrf",
  "xsrf",
  "accel",
  "envoy",
  "remote",
  "client",
  "cluster",
  "override",
  "gateway",
  "cf",
  "amzn",
  "google",
  "azure",
]);

const EGRESS_REQUEST_HEADER_ALLOWLIST = new Set([
  "accept",
  "accept-language",
  "content-type",
  "authorization",
  "if-none-match",
  "if-modified-since",
]);

const EGRESS_RESPONSE_HEADER_ALLOWLIST = new Set([
  "content-type",
  "content-length",
  "etag",
  "last-modified",
  "cache-control",
  "retry-after",
]);

function isSafeXHeader(lower: string): boolean {
  if (!X_HEADER_NAME.test(lower)) return false;
  const second = lower.split("-")[1];
  return second !== undefined && !FORBIDDEN_X_HEADER_SEGMENTS.has(second);
}

function normalizeHeaderName(name: string): string | null {
  if (typeof name !== "string" || !HEADER_NAME.test(name)) return null;
  return name.toLowerCase();
}

export function isAllowedEgressRequestHeader(name: string): boolean {
  const lower = normalizeHeaderName(name);
  if (!lower) return false;
  return EGRESS_REQUEST_HEADER_ALLOWLIST.has(lower) || isSafeXHeader(lower);
}

export function isAllowedEgressResponseHeader(name: string): boolean {
  const lower = normalizeHeaderName(name);
  if (!lower || lower === "set-cookie") return false;
  return EGRESS_RESPONSE_HEADER_ALLOWLIST.has(lower) || isSafeXHeader(lower);
}

function matchesPath(pathname: string, declaredPath: string): boolean {
  if (declaredPath === "/") return pathname.startsWith("/");
  if (pathname === declaredPath) return true;
  const prefix = declaredPath.endsWith("/") ? declaredPath : `${declaredPath}/`;
  return pathname.startsWith(prefix);
}

export function matchDeclaredEndpoint(
  rawUrl: string,
  method: string,
  endpoints: readonly NetEndpointDeclaration[],
  forbiddenOrigins?: Iterable<string>,
): NetEndpointDeclaration {
  if (
    typeof rawUrl !== "string" ||
    typeof method !== "string" ||
    hasControlChars(rawUrl) ||
    rawUrl.includes("#")
  )
    blocked();
  const match = /^https:\/\/([^/?#]+)/.exec(rawUrl);
  if (!match) blocked();
  const authority = match[1]!;
  if (authority.includes("@") || authority.includes(":")) blocked();
  const origin = validateEgressOrigin(`https://${authority}`, forbiddenOrigins);
  let parsedUrl: URL | null = null;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    parsedUrl = null;
  }
  if (!parsedUrl) blocked();
  const url = parsedUrl;
  if (
    url.protocol !== "https:" ||
    url.username !== "" ||
    url.password !== "" ||
    url.port !== "" ||
    url.hash !== ""
  )
    blocked();
  const rest = rawUrl.slice("https://".length + authority.length);
  const queryAt = rest.indexOf("?");
  const rawPath = queryAt === -1 ? rest : rest.slice(0, queryAt);
  if (rawPath.includes("..") || /%2e|%2f/i.test(rawPath) || rawPath.includes("\\")) blocked();
  const upperMethod = method.toUpperCase();
  for (const endpoint of endpoints) {
    if (endpoint.origin !== origin) continue;
    if (!endpoint.methods.includes(upperMethod as EgressMethod)) continue;
    if (endpoint.paths.some((path) => matchesPath(url.pathname, path))) return endpoint;
  }
  throw new EgressError("NET_NOT_DECLARED");
}

export interface NormalizedNetEndpoint {
  id: string;
  origin: string;
  paths: string[];
  methods: string[];
  purpose: string;
  sends: string[];
  receives: string[];
}

export interface NormalizedNetPermissions {
  rationale: string | null;
  endpoints: NormalizedNetEndpoint[];
}

const lexical = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export function normalizeNetPermissions(net: NetPermissions): NormalizedNetPermissions {
  return {
    rationale: net.rationale !== undefined && net.rationale.length > 0 ? net.rationale : null,
    endpoints: net.endpoints
      .map((endpoint) => ({
        id: endpoint.id,
        origin: endpoint.origin,
        paths: [...endpoint.paths].sort(lexical),
        methods: [...endpoint.methods].sort(lexical),
        purpose: endpoint.purpose,
        sends: [...endpoint.sends].sort(lexical),
        receives: [...endpoint.receives].sort(lexical),
      }))
      .sort((a, b) => lexical(a.id, b.id)),
  };
}

function checkPolicyValue(condition: unknown): asserts condition {
  if (!condition) throw Error("INVALID_POLICY_VALUE");
}

export function canonicalPolicyJcs(value: unknown): string {
  if (typeof value === "string") checkPolicyValue(!/[\ud800-\udfff]/u.test(value));
  if (typeof value === "number") checkPolicyValue(Number.isFinite(value) && !Object.is(value, -0));
  if (value === null || ["boolean", "string", "number"].includes(typeof value))
    return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalPolicyJcs).join(",")}]`;
  checkPolicyValue(
    typeof value === "object" &&
      (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null),
  );
  return `{${Object.keys(value)
    .sort(lexical)
    .map(
      (key) =>
        `${canonicalPolicyJcs(key)}:${canonicalPolicyJcs((value as Record<string, unknown>)[key])}`,
    )
    .join(",")}}`;
}

export const NET_POLICY_HASH_DOMAIN = "daydream-net-policy-v1\0";

export function canonicalNetPolicyPayload(net: NetPermissions): string {
  return NET_POLICY_HASH_DOMAIN + canonicalPolicyJcs(normalizeNetPermissions(net));
}

export async function computeNetPolicyHash(net: NetPermissions): Promise<string> {
  const bytes = new TextEncoder().encode(canonicalNetPolicyPayload(net));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export interface NetPolicyDiff {
  added: string[];
  modified: string[];
  removed: string[];
}

export function diffNetPolicies(
  prev: NetPermissions | null | undefined,
  next: NetPermissions | null | undefined,
): NetPolicyDiff {
  const before = new Map(
    (prev ? normalizeNetPermissions(prev).endpoints : []).map(
      (endpoint) => [endpoint.id, endpoint] as const,
    ),
  );
  const after = new Map(
    (next ? normalizeNetPermissions(next).endpoints : []).map(
      (endpoint) => [endpoint.id, endpoint] as const,
    ),
  );
  const added: string[] = [];
  const modified: string[] = [];
  const removed: string[] = [];
  for (const id of [...after.keys()].sort(lexical)) {
    const nextEndpoint = after.get(id)!;
    const prevEndpoint = before.get(id);
    if (!prevEndpoint) added.push(id);
    else if (canonicalPolicyJcs(prevEndpoint) !== canonicalPolicyJcs(nextEndpoint))
      modified.push(id);
  }
  for (const id of [...before.keys()].sort(lexical)) {
    if (!after.has(id)) removed.push(id);
  }
  return { added, modified, removed };
}
