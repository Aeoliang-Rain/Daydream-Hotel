import { isIP } from "node:net";
import { hostname } from "node:os";
import { resolve } from "node:path";
import { domainToASCII } from "node:url";
import { type EffectiveLimits, LimitOverridesSchema, resolveLimits } from "@daydream/contracts";
import type {
  InstanceServiceOrigins,
  RegistrationPolicy,
  ServiceCustomHeaders,
} from "@daydream/contracts";
import {
  UsernameSchema,
  parseJsonWithoutDuplicateKeys,
  parseServiceCustomHeadersShape,
  validateCustomHeadersGroup,
} from "@daydream/contracts";
import { z } from "zod";

const CUSTOM_HEADER_GROUPS = ["platform", "auth", "git"] as const;

/**
 * Parses a strict custom header document. Errors only carry the variable name
 * and a coarse position, never caller-supplied header names or values.
 */
export function parseCustomHeadersDocument(
  raw: string,
  variableName = "CLIENT_CUSTOM_HEADERS_JSON",
): ServiceCustomHeaders | undefined {
  const fail = (position?: string): never => {
    throw new Error(`配置无效 ${variableName}${position ? `（${position}）` : ""}`);
  };
  let parsed: unknown;
  try {
    parsed = parseJsonWithoutDuplicateKeys(raw);
  } catch {
    return fail();
  }
  let shaped: ReturnType<typeof parseServiceCustomHeadersShape>;
  try {
    shaped = parseServiceCustomHeadersShape(parsed);
  } catch {
    return fail();
  }
  const normalized: ServiceCustomHeaders = { platform: [], auth: [], git: [] };
  for (const group of CUSTOM_HEADER_GROUPS) {
    try {
      normalized[group] = validateCustomHeadersGroup(shaped[group]);
    } catch (error) {
      const detail = error instanceof Error ? error.message.split(": ")[1] : undefined;
      return fail(detail ? `${group}:${detail}` : group);
    }
  }
  if (
    normalized.platform.length === 0 &&
    normalized.auth.length === 0 &&
    normalized.git.length === 0
  ) {
    return undefined;
  }
  return normalized;
}

function parseCustomHeadersOverride(value: unknown): ServiceCustomHeaders | undefined {
  try {
    const shaped = parseServiceCustomHeadersShape(value);
    const normalized: ServiceCustomHeaders = { platform: [], auth: [], git: [] };
    for (const group of CUSTOM_HEADER_GROUPS) {
      normalized[group] = validateCustomHeadersGroup(shaped[group]);
    }
    if (
      normalized.platform.length === 0 &&
      normalized.auth.length === 0 &&
      normalized.git.length === 0
    ) {
      return undefined;
    }
    return normalized;
  } catch {
    throw new Error("配置无效 CLIENT_CUSTOM_HEADERS_JSON（overrides）");
  }
}

function publicHost(raw: string) {
  const u = new URL(raw);
  const host = domainToASCII(u.hostname).toLowerCase();
  if (
    raw !== u.origin ||
    u.protocol !== "https:" ||
    isIP(host) ||
    !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]+$/.test(host) ||
    /(?:^|\.)(localhost|local|internal)$/.test(host)
  )
    throw Error();
  return { url: u, host };
}
export function validateDistinctHttpsServices(services: InstanceServiceOrigins, issuer: string) {
  try {
    const hosts = [services.platformOrigin, services.gitOrigin, services.authOrigin].map(
      (raw) => publicHost(raw).host,
    );
    const u = new URL(issuer);
    if (
      new Set(hosts).size !== 3 ||
      u.origin !== services.authOrigin ||
      u.username ||
      u.password ||
      u.href !== issuer ||
      u.search ||
      u.hash ||
      !issuer.endsWith("/") ||
      /[?#]/.test(issuer)
    )
      throw Error();
  } catch {
    throw new Error("INVALID_INSTANCE_TOPOLOGY");
  }
}
export function validateSingleOriginNativeServices(
  services: InstanceServiceOrigins,
  issuer: string,
) {
  try {
    const origins = [services.platformOrigin, services.gitOrigin, services.authOrigin];
    for (const raw of origins) publicHost(raw);
    const u = new URL(issuer);
    if (
      new Set(origins).size !== 1 ||
      u.origin !== services.authOrigin ||
      u.username ||
      u.password ||
      u.href !== issuer ||
      u.search ||
      u.hash ||
      u.pathname !== "/auth/v1/" ||
      !issuer.endsWith("/") ||
      /[?#]/.test(issuer)
    )
      throw Error();
  } catch {
    throw new Error("INVALID_INSTANCE_TOPOLOGY");
  }
}
export function normalizeInternalOrigin(raw: string | null | undefined, key: string) {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    const normalized = raw.endsWith("/") ? raw.slice(0, -1) : raw;
    if (
      !["http:", "https:"].includes(u.protocol) ||
      u.origin !== normalized ||
      u.username ||
      u.password ||
      u.search ||
      u.hash
    )
      throw Error();
    return u.origin;
  } catch {
    throw new Error(`配置无效 ${key}`);
  }
}
export interface AppConfig extends InstanceServiceOrigins {
  instanceId: string;
  instanceTimezone: string;
  nodeId: string;
  oidcIssuerUrl: string;
  webClientSecret: string;
  introspectionClientId: string;
  introspectionSecret: string;
  rauthyAdminKey: string;
  inviteSignupKey?: string;
  verifierUrl: string;
  verifierToken: string;
  registrationPolicy: RegistrationPolicy;
  bootstrapAdminSubject: string;
  subjectBindings: string;
  chat?: import("./modules/chat/state.js").Services;
  appOrigin: string;
  appName: string;
  apiPort: number;
  apiHost: string;
  deploymentRuntime: "bare" | "docker";
  internalProxySecret: string | null;
  enableApiDocs: boolean;
  databaseUrl: string;
  authSecret: string;
  bootstrapAdminUsername: string;
  bootstrapAdminDisplayName?: string;
  pluginDir: string;
  builtinPluginDir: string;
  pluginSigningPublicKey?: string;
  uploadDir: string;
  maxUploadSizeMb: number;
  guestLimits?: Partial<EffectiveLimits>;
  dataPolicy?: z.infer<typeof DataPolicy>;
  isProduction: boolean;
  singleOriginNative: boolean;
  authInternalOrigin: string | null;
  gitInternalOrigin: string | null;
  /** 手动自定义请求头配置（不含服务端发现的头） */
  customHeaders?: ServiceCustomHeaders;
}

const DataPolicy = z
  .object({
    maxRows: z.number().int().min(1).max(1000).default(1000),
    maxBytes: z.number().int().min(1024).max(1048576).default(1048576),
    maxPackageBytes: z.number().int().min(1024).max(225280).default(225280),
    maxPlans: z.number().int().min(1).max(5).default(5),
    reviewMinutes: z.number().int().min(1).max(15).default(15),
  })
  .strict();
export function parseDataPolicy(raw?: string) {
  try {
    return DataPolicy.parse(parseJsonWithoutDuplicateKeys(raw || "{}"));
  } catch {
    throw Error("配置无效 MANAGED_DATA_LIMITS_JSON");
  }
}
export function dataPolicy(config: AppConfig) {
  const policy = config.dataPolicy ?? parseDataPolicy();
  return {
    ...policy,
    maxRows: Math.min(policy.maxRows, deploymentLimits(config).maxCollectionRecords),
  };
}
function parseLimitPolicy(raw?: string) {
  try {
    const limits = LimitOverridesSchema.parse(parseJsonWithoutDuplicateKeys(raw || "{}"));
    if ((limits.maxVaultEntryBytes ?? 0) > (limits.maxVaultTotalBytes ?? Number.POSITIVE_INFINITY))
      throw Error();
    return limits;
  } catch {
    throw Error("配置无效 MINIAPP_LIMITS_JSON");
  }
}
export function deploymentLimits(c: AppConfig) {
  const cap = c.maxUploadSizeMb * 1048576;
  return resolveLimits({
    ...c.guestLimits,
    maxUploadBytes: Math.min(cap, c.guestLimits?.maxUploadBytes ?? cap),
  }).values;
}
export function loadConfig(overrides: Partial<AppConfig> = {}): AppConfig {
  const e = process.env;
  const isProduction = overrides.isProduction ?? e.NODE_ENV === "production";
  const platformOrigin =
    overrides.platformOrigin ?? overrides.appOrigin ?? e.PLATFORM_ORIGIN ?? e.APP_ORIGIN ?? "";
  return {
    isProduction,
    platformOrigin,
    appOrigin: platformOrigin,
    gitOrigin: e.GIT_ORIGIN ?? "",
    authOrigin: e.AUTH_ORIGIN ?? "",
    oidcIssuerUrl: e.OIDC_ISSUER_URL ?? "",
    instanceId: e.INSTANCE_ID ?? "",
    instanceTimezone: e.INSTANCE_TIMEZONE ?? "UTC",
    nodeId: e.API_NODE_ID ?? hostname(),
    registrationPolicy: (e.REGISTRATION_POLICY ?? "closed") as RegistrationPolicy,
    webClientSecret: e.OIDC_WEB_CLIENT_SECRET ?? "",
    introspectionClientId: e.OIDC_INTROSPECTION_CLIENT_ID ?? "daydream-web",
    introspectionSecret: e.OIDC_INTROSPECTION_SECRET ?? "",
    rauthyAdminKey: e.RAUTHY_ADMIN_KEY ?? "",
    inviteSignupKey: e.RAUTHY_INVITE_SIGNUP_KEY || undefined,
    verifierUrl: e.RAUTHY_REVOCATION_VERIFIER_URL ?? "http://rauthy-revocation-verifier:9091",
    verifierToken: e.RAUTHY_REVOCATION_VERIFIER_TOKEN ?? "",
    bootstrapAdminUsername: e.BOOTSTRAP_ADMIN_USERNAME ?? "admin",
    bootstrapAdminDisplayName: e.BOOTSTRAP_ADMIN_DISPLAY_NAME,
    bootstrapAdminSubject: e.BOOTSTRAP_ADMIN_OIDC_SUBJECT ?? "",
    subjectBindings: e.OIDC_SUBJECT_BINDINGS || "{}",
    appName: e.APP_NAME ?? "Daydream Hotel",
    apiPort: Number(e.API_PORT ?? 3000),
    apiHost: e.API_HOST ?? "127.0.0.1",
    deploymentRuntime: (e.DEPLOYMENT_RUNTIME ?? "bare") as AppConfig["deploymentRuntime"],
    internalProxySecret: e.INTERNAL_PROXY_SECRET || null,
    enableApiDocs:
      e.ENABLE_API_DOCS === "true" || (!isProduction && e.ENABLE_API_DOCS === undefined),
    databaseUrl: e.DATABASE_URL ?? "",
    authSecret: e.AUTH_SECRET ?? "",
    pluginDir: resolve(e.PLUGIN_DIR ?? "./data/plugins"),
    builtinPluginDir: resolve(e.BUILTIN_PLUGIN_DIR ?? "../../dist-plugins"),
    pluginSigningPublicKey: e.PLUGIN_SIGNING_PUBLIC_KEY,
    uploadDir: resolve(e.UPLOAD_DIR ?? "./data/uploads"),
    maxUploadSizeMb: Number(e.MAX_UPLOAD_SIZE_MB ?? 15),
    guestLimits: parseLimitPolicy(e.MINIAPP_LIMITS_JSON),
    dataPolicy: parseDataPolicy(e.MANAGED_DATA_LIMITS_JSON),
    singleOriginNative: e.SINGLE_ORIGIN_NATIVE === "true",
    authInternalOrigin: e.AUTH_INTERNAL_ORIGIN?.trim() || null,
    gitInternalOrigin: e.GIT_INTERNAL_ORIGIN?.trim() || null,
    customHeaders:
      e.CLIENT_CUSTOM_HEADERS_JSON !== undefined && e.CLIENT_CUSTOM_HEADERS_JSON.trim() !== ""
        ? parseCustomHeadersDocument(e.CLIENT_CUSTOM_HEADERS_JSON)
        : undefined,
    ...overrides,
  };
}
export function assertValidConfig(c: AppConfig, rawEnv: NodeJS.ProcessEnv = process.env) {
  const check = (ok: unknown, key: string) => {
    if (!ok) throw new Error(`配置无效 ${key}`);
  };
  const parse = (raw: string) => {
    try {
      return new URL(raw);
    } catch {
      throw new Error("配置地址格式无效");
    }
  };

  check(
    rawEnv.SINGLE_ORIGIN_NATIVE === undefined ||
      rawEnv.SINGLE_ORIGIN_NATIVE === "" ||
      rawEnv.SINGLE_ORIGIN_NATIVE === "true" ||
      rawEnv.SINGLE_ORIGIN_NATIVE === "false",
    "SINGLE_ORIGIN_NATIVE",
  );
  if (c.singleOriginNative) validateSingleOriginNativeServices(c, c.oidcIssuerUrl);
  else validateDistinctHttpsServices(c, c.oidcIssuerUrl);
  const authInternalOrigin = normalizeInternalOrigin(c.authInternalOrigin, "AUTH_INTERNAL_ORIGIN");
  const gitInternalOrigin = normalizeInternalOrigin(c.gitInternalOrigin, "GIT_INTERNAL_ORIGIN");
  check(
    !c.singleOriginNative || (authInternalOrigin !== null && gitInternalOrigin !== null),
    "INTERNAL_ORIGIN",
  );
  c.authInternalOrigin = authInternalOrigin;
  c.gitInternalOrigin = gitInternalOrigin;
  check(
    c.appOrigin === c.platformOrigin &&
      /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(c.instanceId),
    "INSTANCE_ID",
  );
  if (c.inviteSignupKey)
    check(
      /^[a-zA-Z0-9_-]{1,64}\$[^\s$]{64}$/.test(c.inviteSignupKey) &&
        ![c.rauthyAdminKey].some(
          (k) =>
            k &&
            (k.split("$")[0] === c.inviteSignupKey?.split("$")[0] ||
              k.split("$")[1] === c.inviteSignupKey?.split("$")[1]),
        ),
      "RAUTHY_INVITE_SIGNUP_KEY",
    );
  check(["open", "invite_only", "closed"].includes(c.registrationPolicy), "REGISTRATION_POLICY");
  check(c.instanceTimezone && !/^[+-]/.test(c.instanceTimezone), "INSTANCE_TIMEZONE");
  new Intl.DateTimeFormat("en", { timeZone: c.instanceTimezone });
  check(
    UsernameSchema.safeParse(c.bootstrapAdminUsername).success &&
      (c.bootstrapAdminDisplayName?.length ?? 0) <= 48,
    "BOOTSTRAP_ADMIN_USERNAME",
  );
  check(c.nodeId && c.oidcIssuerUrl === `${c.authOrigin}/auth/v1/`, "OIDC_ISSUER_URL");
  check(
    Number.isInteger(c.maxUploadSizeMb) &&
      c.maxUploadSizeMb >= 1 &&
      c.maxUploadSizeMb <= 25 &&
      /^[1-9]\d*$/.test(rawEnv.MAX_UPLOAD_SIZE_MB ?? "15"),
    "MAX_UPLOAD_SIZE_MB",
  );
  check(
    Number.isInteger(c.apiPort) &&
      c.apiPort >= 1 &&
      c.apiPort <= 65535 &&
      /^[1-9]\d*$/.test(rawEnv.API_PORT ?? "3000"),
    "API_PORT",
  );
  check(
    rawEnv.CLIENT_CUSTOM_HEADERS_JSON === undefined ||
      rawEnv.CLIENT_CUSTOM_HEADERS_JSON.trim() === "" ||
      (() => {
        try {
          parseCustomHeadersDocument(rawEnv.CLIENT_CUSTOM_HEADERS_JSON);
          return true;
        } catch {
          return false;
        }
      })(),
    "CLIENT_CUSTOM_HEADERS_JSON",
  );
  if (c.customHeaders !== undefined) {
    c.customHeaders = parseCustomHeadersOverride(c.customHeaders);
  }

  check(["bare", "docker"].includes(c.deploymentRuntime), "RUNTIME");
  if (!c.isProduction) return;
  check(
    ![c.platformOrigin, c.authOrigin, c.gitOrigin].some((o) =>
      /\.(test|invalid|example)$/.test(new URL(o).hostname),
    ) || rawEnv.ALLOW_TEST_HOSTS === "true",
    "ORIGIN",
  );
  check(
    rawEnv.SEED_ON_START !== "true" && c.verifierUrl === "http://rauthy-revocation-verifier:9091",
    "RUNTIME",
  );
  check(
    c.apiHost === "127.0.0.1" || (c.apiHost === "0.0.0.0" && c.deploymentRuntime === "docker"),
    "API_HOST",
  );
  const db = parse(c.databaseUrl);
  const pw = decodeURIComponent(db.password);
  check(
    ["postgres:", "postgresql:"].includes(db.protocol) &&
      db.hostname &&
      db.port &&
      Number(db.port) > 0 &&
      /^\/[^/]+$/.test(db.pathname) &&
      decodeURIComponent(db.username).trim() &&
      pw.trim() &&
      !/daydream_dev_local_only|CHANGE_THIS|EXAMPLE/i.test(pw) &&
      !db.search &&
      !db.hash,
    "DATABASE_URL",
  );
  for (const secret of [
    c.authSecret,
    c.internalProxySecret,
    c.webClientSecret,
    c.introspectionSecret,
    c.rauthyAdminKey,
    c.verifierToken,
  ])
    check(
      secret &&
        Buffer.byteLength(secret) >= 32 &&
        !/CHANGE_THIS|EXAMPLE|daydream-hotel-local-dev-secret|\s/i.test(secret),
      "SECRET",
    );
  check(c.authSecret !== c.internalProxySecret, "SECRET");

  check(
    new Set([
      c.authSecret,
      c.internalProxySecret,
      c.rauthyAdminKey,
      c.verifierToken,
      c.webClientSecret,
    ]).size === 5,
    "SECRET",
  );
}
