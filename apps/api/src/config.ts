import { resolve } from "node:path";
import { UsernameSchema } from "@daydream/contracts";
import { strongPassword } from "@daydream/contracts/password-policy";

export interface AppConfig {
  appOrigin: string;
  appRpId: string;
  appName: string;
  apiPort: number;
  apiHost: string;
  deploymentRuntime: "bare" | "docker";
  authChannelPolicy: "cookie_only" | "bearer_only" | "dual";
  internalProxySecret: string | null;
  passkeyOrigins: Set<string>;
  enableApiDocs: boolean;
  databaseUrl: string;
  authSecret: string;
  bootstrapAdminUsername: string;
  bootstrapAdminDisplayName?: string;
  bootstrapAdminPassword: string;
  pluginDir: string;
  builtinPluginDir: string;
  pluginSigningPublicKey?: string;
  uploadDir: string;
  maxUploadSizeMb: number;
  isProduction: boolean;
  trustedOrigins: Set<string>;
}

export function loadConfig(overrides: Partial<AppConfig> = {}): AppConfig {
  const isProduction = overrides.isProduction ?? process.env.NODE_ENV === "production";
  const appOrigin = overrides.appOrigin ?? process.env.APP_ORIGIN ?? "http://localhost:5173";

  let defaultRpId = "localhost";
  try {
    defaultRpId = new URL(appOrigin).hostname;
  } catch {
    defaultRpId = "localhost";
  }

  const appRpId = overrides.appRpId ?? process.env.APP_RP_ID ?? defaultRpId;
  const appName = overrides.appName ?? process.env.APP_NAME ?? "Daydream Hotel";
  const apiPort = overrides.apiPort ?? Number(process.env.API_PORT ?? 3000);
  const databaseUrl =
    overrides.databaseUrl ??
    process.env.DATABASE_URL ??
    "postgresql://daydream:daydream_dev_local_only@localhost:5432/daydream_hotel";
  const authSecret =
    overrides.authSecret ??
    process.env.AUTH_SECRET ??
    "daydream-hotel-local-dev-secret-32-bytes-minimum";
  const bootstrapAdminUsername =
    overrides.bootstrapAdminUsername ?? process.env.BOOTSTRAP_ADMIN_USERNAME ?? "";
  const bootstrapAdminDisplayName =
    (overrides.bootstrapAdminDisplayName ?? process.env.BOOTSTRAP_ADMIN_DISPLAY_NAME)?.trim() ||
    bootstrapAdminUsername.trim();
  const bootstrapAdminPassword =
    overrides.bootstrapAdminPassword ?? process.env.BOOTSTRAP_ADMIN_INIT_PASSWORD ?? "";
  const uploadDir = resolve(overrides.uploadDir ?? process.env.UPLOAD_DIR ?? "./data/uploads");
  const maxUploadSizeMb = overrides.maxUploadSizeMb ?? Number(process.env.MAX_UPLOAD_SIZE_MB ?? 15);

  const origins = new Set<string>([appOrigin]);
  if (!isProduction) {
    origins.add("http://localhost:5173");
    origins.add("http://localhost:3000");
    origins.add("http://127.0.0.1:5173");
    origins.add("http://127.0.0.1:3000");
  }
  if (overrides.trustedOrigins) {
    for (const o of overrides.trustedOrigins) {
      origins.add(o);
    }
  }

  const list = (value?: string) =>
    value === undefined ? [] : value.split(",").map((o) => o.trim());
  for (const origin of list(process.env.TRUSTED_ORIGINS)) origins.add(origin);
  return {
    apiHost: overrides.apiHost ?? process.env.API_HOST ?? "127.0.0.1",
    deploymentRuntime:
      overrides.deploymentRuntime ??
      (process.env.DEPLOYMENT_RUNTIME as AppConfig["deploymentRuntime"]) ??
      "bare",
    authChannelPolicy:
      overrides.authChannelPolicy ??
      (process.env.AUTH_CHANNEL_POLICY as AppConfig["authChannelPolicy"]) ??
      (isProduction ? "cookie_only" : "dual"),
    internalProxySecret:
      overrides.internalProxySecret ?? (process.env.INTERNAL_PROXY_SECRET || null),
    passkeyOrigins:
      overrides.passkeyOrigins ?? new Set([appOrigin, ...list(process.env.PASSKEY_ORIGINS)]),
    enableApiDocs:
      overrides.enableApiDocs ??
      (process.env.ENABLE_API_DOCS === undefined
        ? !isProduction
        : process.env.ENABLE_API_DOCS === "true"),
    appOrigin,
    appRpId,
    appName,
    apiPort,
    databaseUrl,
    authSecret,
    bootstrapAdminUsername,
    bootstrapAdminDisplayName,
    bootstrapAdminPassword,
    pluginDir: resolve(overrides.pluginDir ?? process.env.PLUGIN_DIR ?? "./data/plugins"),
    builtinPluginDir: resolve(
      overrides.builtinPluginDir ?? process.env.BUILTIN_PLUGIN_DIR ?? "../../dist-plugins",
    ),
    pluginSigningPublicKey:
      overrides.pluginSigningPublicKey ?? process.env.PLUGIN_SIGNING_PUBLIC_KEY,
    uploadDir,
    maxUploadSizeMb,
    isProduction,
    trustedOrigins: origins,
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
  const origin = (o: string) => {
    const u = parse(o);
    check(u.origin === o && !o.includes("*") && ["https:", "http:"].includes(u.protocol), "ORIGIN");
    return u;
  };
  const domain = (host: string) => host === c.appRpId || host.endsWith(`.${c.appRpId}`);
  const app = origin(c.appOrigin);
  for (const o of c.trustedOrigins) origin(o);
  for (const o of c.passkeyOrigins) {
    const u = origin(o);
    check(
      (u.protocol === "https:" && domain(u.hostname)) ||
        (!c.isProduction && c.appRpId === "localhost" && u.hostname === "localhost"),
      "PASSKEY_ORIGINS",
    );
  }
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
    ["bare", "docker"].includes(c.deploymentRuntime) &&
      ["dual", "bearer_only", "cookie_only"].includes(c.authChannelPolicy),
    "RUNTIME/POLICY",
  );
  if (c.isProduction || c.bootstrapAdminPassword) {
    check(
      UsernameSchema.safeParse(c.bootstrapAdminUsername.trim().toLowerCase()).success,
      "BOOTSTRAP_ADMIN_USERNAME",
    );
    check((c.bootstrapAdminDisplayName?.length ?? 0) <= 48, "BOOTSTRAP_ADMIN_DISPLAY_NAME");
  }
  if (!c.isProduction) return;
  check(
    c.authChannelPolicy === "cookie_only" && rawEnv.SEED_ON_START !== "true",
    "AUTH_CHANNEL_POLICY/SEED_ON_START",
  );
  check(
    c.apiHost === "127.0.0.1" || (c.deploymentRuntime === "docker" && c.apiHost === "0.0.0.0"),
    "API_HOST",
  );
  check(
    app.protocol === "https:" &&
      !/(^|\.)(localhost|example\.com)$|^127\./.test(app.hostname) &&
      domain(app.hostname) &&
      /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(c.appRpId),
    "APP_ORIGIN/APP_RP_ID",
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
  for (const secret of [c.authSecret, c.internalProxySecret])
    check(
      secret &&
        Buffer.byteLength(secret) >= 32 &&
        !/CHANGE_THIS|EXAMPLE|daydream-hotel-local-dev-secret|\s/i.test(secret),
      "SECRET",
    );
  check(c.authSecret !== c.internalProxySecret, "SECRET");
  if (c.bootstrapAdminPassword) {
    const name = c.bootstrapAdminUsername.trim().toLowerCase();
    check(
      UsernameSchema.safeParse(name).success &&
        !/CHANGE_ON_FIRST_LOGIN|CHANGE_THIS/i.test(c.bootstrapAdminPassword) &&
        strongPassword(
          c.bootstrapAdminPassword,
          name,
          c.bootstrapAdminDisplayName || name,
          c.appName,
        ),
      "BOOTSTRAP_ADMIN",
    );
  }
}
