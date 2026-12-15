export interface CatalogRootKeyPin {
  kid: string;
  /** 32 字节裸 Ed25519 公钥的标准 Base64 编码（固定 44 字符，末尾 '='） */
  publicKeyBase64: string;
  /** 对 32 字节裸公钥计算的 SHA-256 小写十六进制（固定 64 字符） */
  sha256Fingerprint: string;
}

export interface InstanceServiceOrigins {
  platformOrigin: string; // e.g. "https://app.example.test"
  gitOrigin: string; // e.g. "https://git.example.test"
  authOrigin: string; // e.g. "https://auth.example.test"
}

export interface CustomHeader {
  name: string;
  value: string;
}

export interface ServiceCustomHeaders {
  platform: CustomHeader[];
  auth: CustomHeader[];
  git: CustomHeader[];
}

export type AppChannel = "stable" | "preview";

export interface InstanceProfile {
  instanceId: string;
  displayName: string;
  services: InstanceServiceOrigins;
  /** 精确 OIDC Issuer URL（如 Rauthy 0.38.3 标准带尾斜杠值为 "https://auth.example.test/auth/v1/"），其 origin 必须全等于 services.authOrigin 且原样保留路径与尾斜杠 */
  oidcIssuerUrl: string;
  catalogRootPublicKeys: CatalogRootKeyPin[];
  /** 仅用于旧快照与迁移兼容的布尔摘要；新的配置来源为 customHeaders */
  hasCustomHeaders?: { platform: boolean; git: boolean; auth: boolean };
  /** 仅由受信任的原生宿主填充或消费，前端常规业务请求不得携带或回显其中的头值 */
  customHeaders?: ServiceCustomHeaders;
  migrationWarnings?: string[];
}

export interface InstanceProbeRequest {
  entryUrl: string;
  overrides?: {
    authOrigin?: string;
    gitOrigin?: string;
    oidcIssuerUrl?: string;
  };
  customHeaders?: {
    platform?: CustomHeader[];
    auth?: CustomHeader[];
    git?: CustomHeader[];
  };
  checkServices?: boolean;
}

export type ServiceProbeState =
  | "ok"
  | "network_unreachable"
  | "tls_error"
  | "gateway_rejected"
  | "timeout"
  | "invalid_payload"
  | "unprobed_external_origin";

export interface ServiceProbeStatus {
  status: ServiceProbeState;
  httpStatus?: number;
  latencyMs?: number;
  message?: string;
}

export interface InstanceProbeCatalogInfo {
  enabled: boolean;
  rootPublicKey?: CatalogRootKeyPin;
}

export interface ManagedForgeRepoSummary {
  immutableRepoId: string;
  slug: string;
  owner: string;
  repoName: string;
  cloneUrlHttps: string;
  defaultBranch: string;
}

export interface InstanceProbeResult {
  ok: boolean;
  instanceId?: string;
  discoveredServices?: InstanceServiceOrigins;
  /** 由服务端响应严格校验并规范化后的发现自定义请求头（只读展示用途） */
  discoveredCustomHeaders?: ServiceCustomHeaders;
  oidcIssuerUrl?: string;
  registrationPolicy?: string;
  catalog?: InstanceProbeCatalogInfo;
  checks: {
    platform: ServiceProbeStatus;
    auth?: ServiceProbeStatus;
    git?: ServiceProbeStatus;
  };
}

/** 自定义请求头校验限制（与 Rust 宿主 `transport.rs` 保持逐字节一致） */
export const CUSTOM_HEADER_LIMITS = {
  maxGroupHeaders: 64,
  maxNameBytes: 128,
  maxValueBytes: 2048,
  maxGroupTotalBytes: 16 * 1024,
  maxMergedHeaders: 128,
  maxMergedTotalBytes: 32 * 1024,
} as const;

/** 禁用头名（小写）——与 Rust `FORBIDDEN_HEADER_NAMES` 完全一致 */
export const FORBIDDEN_CUSTOM_HEADER_NAMES: readonly string[] = [
  "host",
  "cookie",
  "set-cookie",
  "authorization",
  "proxy-authorization",
  "content-type",
  "content-length",
  "content-encoding",
  "accept-encoding",
  "transfer-encoding",
  "connection",
  "proxy-connection",
  "upgrade",
  "keep-alive",
  "te",
  "trailer",
  "expect",
  "origin",
  "referer",
  "forwarded",
  "via",
  "x-real-ip",
  "x-http-method-override",
  "x-method-override",
  "x-original-url",
  "x-rewrite-url",
  "x-catalog-service",
];

/** 禁用头名前缀（小写）——与 Rust `FORBIDDEN_HEADER_PREFIXES` 完全一致 */
export const FORBIDDEN_CUSTOM_HEADER_PREFIXES: readonly string[] = [
  "sec-websocket-",
  "sec-fetch-",
  "x-daydream-",
  "x-internal-",
  "x-forwarded-",
  "x-webauth-",
  "x-forgejo-",
];

const HEADER_NAME_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const textEncoder = new TextEncoder();

function byteLength(value: string): number {
  return textEncoder.encode(value).length;
}

/** Visible ASCII plus horizontal tab. Shared verbatim with the Rust host and fixtures. */
function isHeaderCharacter(value: string): boolean {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code !== 0x09 && (code < 0x20 || code > 0x7e)) return false;
  }
  return true;
}

function invalidCustomHeaders(detail: string): never {
  throw new Error(`INVALID_CUSTOM_HEADERS: ${detail}`);
}

function normalizeHeaderItem(item: unknown): CustomHeader {
  if (typeof item !== "object" || item === null || Array.isArray(item)) {
    invalidCustomHeaders("item");
  }
  const entry = item as Record<string, unknown>;
  const keys = Object.keys(entry);
  if (keys.length !== 2 || !keys.includes("name") || !keys.includes("value")) {
    invalidCustomHeaders("item");
  }
  if (typeof entry.name !== "string" || typeof entry.value !== "string") {
    invalidCustomHeaders("item");
  }
  const rawName = entry.name;
  const rawValue = entry.value;
  if (!isHeaderCharacter(rawName) || !isHeaderCharacter(rawValue)) {
    invalidCustomHeaders("character");
  }
  const name = rawName.trim();
  const value = rawValue.trim();
  if (!name) invalidCustomHeaders("name");
  if (!value) invalidCustomHeaders("value");
  if (!isHeaderCharacter(value)) invalidCustomHeaders("character");
  if (!HEADER_NAME_TOKEN.test(name)) invalidCustomHeaders("name");
  const lower = name.toLowerCase();
  if (
    FORBIDDEN_CUSTOM_HEADER_NAMES.includes(lower) ||
    FORBIDDEN_CUSTOM_HEADER_PREFIXES.some((prefix) => lower.startsWith(prefix))
  ) {
    invalidCustomHeaders("forbidden");
  }
  if (byteLength(name) > CUSTOM_HEADER_LIMITS.maxNameBytes) invalidCustomHeaders("name");
  if (byteLength(value) > CUSTOM_HEADER_LIMITS.maxValueBytes) invalidCustomHeaders("value");
  return { name, value };
}

/**
 * Validates and normalizes a single custom header group. Throws
 * `INVALID_CUSTOM_HEADERS: <detail>` on any violation; never silently drops or
 * deduplicates entries. An undefined/null group is treated as empty only for
 * optional request groups; callers pass concrete arrays for stored config.
 */
export function validateCustomHeadersGroup(group: unknown): CustomHeader[] {
  if (group === undefined || group === null) return [];
  if (!Array.isArray(group)) invalidCustomHeaders("group");
  if (group.length > CUSTOM_HEADER_LIMITS.maxGroupHeaders) invalidCustomHeaders("count");
  const seen = new Set<string>();
  const result: CustomHeader[] = [];
  let total = 0;
  for (const item of group) {
    const header = normalizeHeaderItem(item);
    const lower = header.name.toLowerCase();
    if (seen.has(lower)) invalidCustomHeaders("duplicate");
    seen.add(lower);
    total += byteLength(header.name) + byteLength(header.value);
    if (total > CUSTOM_HEADER_LIMITS.maxGroupTotalBytes) invalidCustomHeaders("size");
    result.push(header);
  }
  return result;
}

function isCanonicalOrigin(origin: string): boolean {
  try {
    const url = new URL(origin);
    return (
      (url.protocol === "https:" || url.protocol === "http:") &&
      !url.username &&
      !url.password &&
      origin === url.origin
    );
  } catch {
    return false;
  }
}

/**
 * Produces the effective header list for one service target.
 *
 * - Manual headers always win over same-name discovered headers (case
 *   insensitive) without counting as a group duplicate.
 * - Discovered headers are only considered when `allowDiscovered` is true and
 *   `targetOrigin` is a canonical HTTP(S) origin.
 * - The merged list is bounded by 128 entries / 32 KiB (name + value bytes);
 *   exceeding the limit fails the whole request instead of truncating.
 */
export function validateMergedCustomHeaders(
  manual: readonly CustomHeader[] | undefined | null,
  discovered: readonly CustomHeader[] | undefined | null,
  targetOrigin: string,
  allowDiscovered: boolean,
): CustomHeader[] {
  const normalizedManual = validateCustomHeadersGroup(manual ?? []);
  if (!allowDiscovered) return normalizedManual;
  const normalizedDiscovered = validateCustomHeadersGroup(discovered ?? []);
  if (!isCanonicalOrigin(targetOrigin)) invalidCustomHeaders("origin");
  const merged = new Map<string, CustomHeader>();
  for (const header of normalizedDiscovered) merged.set(header.name.toLowerCase(), header);
  for (const header of normalizedManual) merged.set(header.name.toLowerCase(), header);
  if (merged.size > CUSTOM_HEADER_LIMITS.maxMergedHeaders) invalidCustomHeaders("count");
  let total = 0;
  const result = [...merged.values()];
  for (const header of result) {
    total += byteLength(header.name) + byteLength(header.value);
    if (total > CUSTOM_HEADER_LIMITS.maxMergedTotalBytes) invalidCustomHeaders("size");
  }
  return result;
}

export type RepoOperationStage =
  | "provisioning"
  | "creating_remote"
  | "issuing_credential"
  | "cloning"
  | "revoking_credential"
  | "done"
  | "cancelled"
  | "failed";

export interface RepoOperationProgressEvent {
  generation: number;
  taskId: string;
  stage: RepoOperationStage;
  message?: string;
  code?: string;
  immutableRepoId?: string;
  worktreePath?: string;
}

/** URL performs IDNA and IP normalization before we compare hostnames. */
export function validateDistinctHttpsServices(
  services: InstanceServiceOrigins,
  oidcIssuerUrl: string,
  allowTestHosts = false,
): void {
  const invalid = () => {
    throw new Error("INVALID_INSTANCE_TOPOLOGY");
  };
  function parse(input: string) {
    try {
      const url = new URL(input);
      if (url.protocol !== "https:" || url.username || url.password || /[?#\\\s]/.test(input))
        return invalid();
      return url;
    } catch {
      return invalid();
    }
  }
  if (!services) invalid();
  const hosts = [services.platformOrigin, services.gitOrigin, services.authOrigin].map((raw) => {
    const url = parse(raw);
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    if (raw !== url.origin || url.pathname !== "/" || !host || host.endsWith(".")) return invalid();
    if (!allowTestHosts) {
      if (host.startsWith("[")) {
        if (!/^\[[23][0-9a-f]{3}:/.test(host) || host.startsWith("[2001:db8:")) return invalid();
      } else if (/^\d+(\.\d+){3}$/.test(host)) {
        const [a = 0, b = 0] = host.split(".").map(Number);
        if (
          [0, 10, 127].includes(a) ||
          a >= 224 ||
          (a === 100 && b >= 64 && b < 128) ||
          (a === 169 && b === 254) ||
          (a === 172 && b >= 16 && b < 32) ||
          (a === 192 && b === 168) ||
          (a === 198 && (b === 18 || b === 19))
        )
          return invalid();
      } else if (!host.includes(".") || /\.(localhost|local|internal|test)$/.test(host)) {
        return invalid();
      }
    }
    return host;
  });
  const issuer = parse(oidcIssuerUrl);
  if (
    new Set(hosts).size !== 3 ||
    issuer.origin !== services.authOrigin ||
    issuer.href !== oidcIssuerUrl ||
    !oidcIssuerUrl.endsWith("/")
  )
    invalid();
}

/** 同域单入口原生模式：三个服务共用一个规范 HTTPS 源，issuer 固定保留 /auth/v1/ 与尾斜杠 */
export function validateSingleOriginNativeServices(
  services: InstanceServiceOrigins,
  oidcIssuerUrl: string,
  allowTestHosts = false,
): void {
  const invalid = () => {
    throw new Error("INVALID_INSTANCE_TOPOLOGY");
  };
  function parse(input: string) {
    try {
      const url = new URL(input);
      if (url.protocol !== "https:" || url.username || url.password || /[?#\\\s]/.test(input))
        return invalid();
      return url;
    } catch {
      return invalid();
    }
  }
  if (!services) invalid();
  const origins = [services.platformOrigin, services.gitOrigin, services.authOrigin];
  if (new Set(origins).size !== 1) invalid();
  const parsed = origins.map((raw) => {
    const url = parse(raw);
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    if (raw !== url.origin || url.pathname !== "/" || !host || host.endsWith(".")) return invalid();
    if (!allowTestHosts) {
      if (host.startsWith("[")) {
        if (!/^\[[23][0-9a-f]{3}:/.test(host) || host.startsWith("[2001:db8:")) return invalid();
      } else if (/^\d+(\.\d+){3}$/.test(host)) {
        const [a = 0, b = 0] = host.split(".").map(Number);
        if (
          [0, 10, 127].includes(a) ||
          a >= 224 ||
          (a === 100 && b >= 64 && b < 128) ||
          (a === 169 && b === 254) ||
          (a === 172 && b >= 16 && b < 32) ||
          (a === 192 && b === 168) ||
          (a === 198 && (b === 18 || b === 19))
        )
          return invalid();
      } else if (!host.includes(".") || /\.(localhost|local|internal|test)$/.test(host)) {
        return invalid();
      }
    }
    return host;
  });
  const issuer = parse(oidcIssuerUrl);
  if (
    parsed.length !== 3 ||
    issuer.origin !== services.authOrigin ||
    issuer.href !== oidcIssuerUrl ||
    issuer.pathname !== "/auth/v1/" ||
    !oidcIssuerUrl.endsWith("/")
  )
    invalid();
}
