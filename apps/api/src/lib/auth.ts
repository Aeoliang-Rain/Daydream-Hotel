import { passkey } from "@better-auth/passkey";
import { betterAuth } from "better-auth";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import { APIError } from "better-auth/api";
import { setRequestCookie } from "better-auth/cookies";
import { eq } from "drizzle-orm";
import type { Context } from "hono";
import type { AppConfig } from "../config.js";
import type { AppDatabase } from "../db/index.js";
import { accounts, passkeys, sessions, users, verifications } from "../db/schema/index.js";
import type { ApiEnv } from "../types.js";
import { hashPasswordArgon2id, verifyPasswordArgon2id } from "./crypto.js";
import { AppException } from "./http.js";

function names(config: AppConfig) {
  const secure = config.isProduction || config.appOrigin.startsWith("https://");
  return {
    secure,
    session: secure ? "__Host-dh_session" : "dh_session",
    challenge: secure ? "__Host-dh_passkey_challenge" : "better-auth.better-auth-passkey",
  };
}
export function clearCeremony(c: Context<ApiEnv>) {
  const { secure, challenge } = names(c.get("config"));
  c.header(
    "Set-Cookie",
    `${challenge}=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict${secure ? "; Secure" : ""}`,
    { append: true },
  );
}
export function createAuth(db: AppDatabase, config: AppConfig) {
  const cookie = names(config);
  return betterAuth({
    appName: config.appName,
    baseURL: config.appOrigin,
    secret: config.authSecret,
    logger: { disabled: true },
    trustedOrigins: [...config.trustedOrigins],
    database: drizzleAdapter(db, {
      provider: "pg",
      schema: {
        user: users,
        account: accounts,
        session: sessions,
        verification: verifications,
        passkey: passkeys,
      },
    }),
    advanced: {
      database: { generateId: "uuid" },
      useSecureCookies: false, // Explicit host prefixes below.
      defaultCookieAttributes: {
        secure: cookie.secure,
        httpOnly: true,
        sameSite: "strict",
        path: "/",
      },
      cookies: {
        session_token: { name: cookie.session },
        "better-auth-passkey": { name: cookie.challenge },
      },
    },
    emailAndPassword: {
      enabled: true,
      disableSignUp: true,
      password: {
        hash: hashPasswordArgon2id,
        verify: ({ password, hash }) => verifyPasswordArgon2id(password, hash),
      },
    },
    user: {
      fields: { name: "displayName" },
      additionalFields: { username: { type: "string", required: true, input: false } },
    },
    account: { fields: { password: "passwordHash" } },
    session: { expiresIn: 30 * 86400, updateAge: 23 * 86400 },
    databaseHooks: {
      session: {
        create: {
          before: async (session) => {
            const [member] = await db
              .select({ active: users.isActive })
              .from(users)
              .where(eq(users.id, session.userId));
            if (!member?.active) throw new APIError("UNAUTHORIZED", { message: "成员账号已停用" });
          },
        },
      },
    },
    plugins: [
      passkey({
        rpID: config.appRpId,
        rpName: config.appName,
        origin: [...config.passkeyOrigins],
        schema: { passkey: { fields: { credentialID: "credentialId" } } },
      }),
    ],
  });
}

export function resolveAuthChannel(c: Context<ApiEnv>) {
  if (c.get("config").authChannelPolicy === "cookie_only") return "cookie";
  return c.get("config").authChannelPolicy === "bearer_only" ||
    c.req.header("X-Daydream-Auth-Mode") === "bearer" ||
    /^Bearer /i.test(c.req.header("authorization") ?? "")
    ? "bearer"
    : "cookie";
}
export function challengeRoute(c: Context<ApiEnv>) {
  return (
    /^(GET|POST)$/.test(c.req.method) &&
    /^\/api\/v1\/auth\/passkey\/generate-(authenticate|register)-options$/.test(c.req.path)
  );
}
function signed(value: string) {
  if (!value || value.length > 4096) return;
  try {
    const decoded = decodeURIComponent(value);
    if (/^[a-zA-Z0-9_+/-]+\.[a-zA-Z0-9_+/-]+={0,2}$/.test(decoded)) return decoded;
  } catch {
    return;
  }
}
export function authHeaders(c: Context<ApiEnv>, { allowPasskeyChallenge = false } = {}) {
  const headers = new Headers(c.req.raw.headers);
  headers.delete("x-internal-proxy-secret");
  if (resolveAuthChannel(c) === "bearer") {
    headers.delete("cookie");
    const token = signed(/^Bearer (.+)$/i.exec(headers.get("authorization") ?? "")?.[1] ?? "");
    if (token) setRequestCookie(headers, names(c.get("config")).session, token);
    if (
      allowPasskeyChallenge &&
      c.req.method === "POST" &&
      /^\/api\/v1\/auth\/passkey\/verify-(authentication|registration)$/.test(c.req.path)
    ) {
      const value = signed(headers.get("X-Daydream-Passkey-Challenge") ?? "");
      if (!value) throw new AppException("VALIDATION_FAILED", "通行密钥挑战格式无效");
      setRequestCookie(headers, names(c.get("config")).challenge, value);
    }
  }
  return headers;
}

function candidate(cookies: string[], name: string) {
  const items = cookies.filter((v) => v.startsWith(`${name}=`));
  if (items.length !== 1) return;
  const [pair, ...attrs] = items[0]!.split(";");
  for (const attr of attrs) {
    const [k, v] = attr.trim().split("=");
    if (k?.toLowerCase() === "max-age" && !(Number(v) > 0)) return;
    if (k?.toLowerCase() === "expires" && !(Date.parse(v ?? "") > Date.now())) return;
  }
  const raw = pair?.slice(name.length + 1);
  return raw && signed(raw) ? raw : undefined;
}

export async function authResult<T>(
  c: Context<ApiEnv>,
  operation: Promise<{ response: T; headers: Headers }>,
  errorCode: "AUTH_REQUIRED" | "VALIDATION_FAILED" = "AUTH_REQUIRED",
  renewal = false,
) {
  try {
    const { response, headers } = await operation;
    const cookies = headers.getSetCookie();
    const { session, challenge: challengeName } = names(c.get("config"));
    if (resolveAuthChannel(c) === "cookie") {
      for (const cookie of cookies) {
        if (cookie.startsWith(`${session}=`) && renewal) {
          if (candidate(cookies, session)) c.set("pendingCookie", cookie);
          continue;
        }
        if (cookie.startsWith(`${session}=`) || cookie.startsWith(`${challengeName}=`))
          c.header("Set-Cookie", cookie, { append: true });
      }
    } else if (!c.get("suppressBearerExport")) {
      if (cookies.some((k) => k.startsWith(`${session}=`))) {
        const token = candidate(cookies, session);
        if (!token) c.set("pendingRenewedSessionToken", undefined);
        c.set(renewal ? "pendingRenewedSessionToken" : "pendingExplicitSessionToken", token);
      }
      if (challengeRoute(c) && !renewal)
        c.set("pendingPasskeyChallengeValue", candidate(cookies, challengeName));
    }
    return response;
  } catch (err) {
    if (err instanceof APIError && err.statusCode < 500) {
      throw new AppException(
        errorCode,
        errorCode === "AUTH_REQUIRED" ? "身份验证失败，请重新登录" : "通行密钥验证失败",
      );
    }
    throw err;
  }
}
