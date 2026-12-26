import { UsernameSchema } from "@daydream/contracts";
import { strongPassword } from "@daydream/contracts/password-policy";
import { sql } from "drizzle-orm";
import type { Context } from "hono";
import { z } from "zod";
import { first } from "../../db/index.js";
import { users } from "../../db/schema/index.js";
import { browserContext, digest, nativeMarker } from "../../lib/auth.js";
import { AppException, ok } from "../../lib/http.js";
import { extractClientIp } from "../../middlewares/rate-limit.js";
import type { ApiEnv } from "../../types.js";
import { authEndpoint } from "../oidc/tokens.js";

function isWellFormedUnicode(value: string): boolean {
  return !/(?:[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF])/.test(
    value,
  );
}

const registration = z
  .object({
    invite: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    username: UsernameSchema,
    email: z.string().trim().toLowerCase().email().max(120),
    password: z
      .string()
      .max(256)
      .refine(
        (p) => isWellFormedUnicode(p) && Array.from(p).length >= 15 && Array.from(p).length <= 128,
      ),
  })
  .strict();
const invalid = () => new AppException("INVITE_INVALID", "注册码无效、过期、已撤销或正在使用");
const duplicate = () => new AppException("DUPLICATE_ENTRY", "用户名或邮箱已使用，请更换或直接登录");
const unavailable = () =>
  new AppException(
    "CONFLICT_VERSION",
    "注册未确认，请先尝试登录或请管理员核查，切勿重复开户",
    undefined,
    503,
  );
const identity = z.object({
  id: z.string().regex(/^[a-zA-Z0-9_-]{1,128}$/),
  email: z.string().email(),
  roles: z.array(z.string()).max(0),
});

export async function registerInvite(c: Context<ApiEnv>) {
  c.header("Cache-Control", "no-store");
  const config = c.get("config");
  const credential = config.inviteSignupKey;
  const h = c.req.raw.headers;
  const native = nativeMarker(h) && !browserContext(h);
  if (
    !credential ||
    config.registrationPolicy !== "invite_only" ||
    (!native && (config.singleOriginNative || h.get("origin") !== config.platformOrigin)) ||
    h.has("authorization")
  ) {
    throw new AppException("FORBIDDEN_ROLE", "当前实例未开启邀请码自助注册");
  }
  c.get("limits").inviteRegisterLimiter.consume(extractClientIp(c));
  if (new URL(c.req.url).search || !/^application\/json(?:;|$)/i.test(h.get("content-type") ?? ""))
    throw invalid();
  const input = registration.safeParse(await c.req.json().catch(() => null));
  if (!input.success) throw new AppException("VALIDATION_FAILED", "请检查用户名、邮箱和密码格式");
  const { invite, username, email, password } = input.data;
  const token = digest(invite);
  const instance = config.instanceId;
  const db = c.get("db");
  const eligible = sql`instance_id=${instance} and token_digest=${token} and consumed_at is null and revoked_at is null and expires_at>clock_timestamp()`;
  if (
    !(await first(db, sql`select 1 from invites where ${eligible} and signup_started_at is null`))
  )
    throw invalid();
  if (
    !strongPassword(password, username, email.split("@")[0] ?? "") ||
    /^(.{1,12})\1+$/su.test(password)
  )
    throw new AppException("VALIDATION_FAILED", "请换用更强的密码");
  // Reserve before making any external write. A lost reply must never allow
  // another request to choose the password of a previously created account.
  const claim = await db.transaction(async (tx) => {
    await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(lower(${username}),42))`);
    if (
      await first(
        tx,
        sql`select 1 from users where lower(username)=lower(${username}) or lower(email)=${email}`,
      )
    )
      throw duplicate();
    if (
      await first(
        tx,
        sql`select 1 from invites where lower(signup_username)=lower(${username}) and consumed_at is null and revoked_at is null and expires_at>clock_timestamp()`,
      )
    )
      throw duplicate();
    return first<{ id: string }>(
      tx,
      sql`update invites set signup_started_at=clock_timestamp(),signup_username=${username} where ${eligible} and signup_started_at is null returning invite_id as id`,
    );
  });
  if (!claim) throw invalid();
  const call = async (method: "POST" | "PUT", suffix: string, data: unknown) => {
    try {
      return await fetch(authEndpoint(config, `${config.oidcIssuerUrl}users${suffix}`), {
        method,
        redirect: "error",
        signal: AbortSignal.timeout(10000),
        headers: { authorization: `API-Key ${credential}`, "content-type": "application/json" },
        body: JSON.stringify(data),
      });
    } catch {
      throw unavailable();
    }
  };
  const create = await call("POST", "", { email, roles: [], language: "zh" });
  if (create.status !== 200) {
    await create.body?.cancel();
    if ([400, 401, 403, 409, 429].includes(create.status)) {
      await db.execute(
        sql`update invites set signup_started_at=null,signup_username=null where invite_id=${claim.id} and signup_subject is null`,
      );
      if ([400, 409].includes(create.status)) throw duplicate();
    }
    throw unavailable();
  }
  const fresh = identity.safeParse(await create.json().catch(() => null));
  if (!fresh.success || fresh.data.email.toLowerCase() !== email) throw unavailable();
  const subject = fresh.data.id;
  await db.execute(sql`update invites set signup_subject=${subject} where invite_id=${claim.id}`);

  // Pre-verify invite and subject outside the DB transaction before issuing
  // the outbound IdP password-set PUT so PostgreSQL locks are never held across HTTP.
  if (!(await first(db, sql`select 1 from invites where invite_id=${claim.id} and ${eligible}`)))
    throw invalid();
  if (
    await first(
      db,
      sql`select 1 from users where instance_id=${instance} and oidc_issuer=${config.oidcIssuerUrl} and oidc_subject=${subject}`,
    )
  )
    throw unavailable();

  // Only use the opaque id returned by this successful create. Never look
  // up an existing user by email or accept a caller-supplied subject.
  const update = await call("PUT", `/${subject}`, {
    email,
    given_name: "Guest",
    family_name: "Hotel",
    roles: [],
    groups: [],
    enabled: true,
    email_verified: false,
    password,
    language: "zh",
  });
  if (update.status !== 200) {
    await update.body?.cancel();
    throw unavailable();
  }
  const result = identity
    .extend({ enabled: z.literal(true), email_verified: z.literal(false) })
    .safeParse(await update.json().catch(() => null));
  if (!result.success || result.data.id !== subject || result.data.email.toLowerCase() !== email)
    throw unavailable();

  await db.transaction(async (tx) => {
    if (
      !(await first(
        tx,
        sql`select 1 from invites where invite_id=${claim.id} and ${eligible} for update`,
      ))
    )
      throw invalid();
    await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${subject},0))`);
    if (
      await first(
        tx,
        sql`select 1 from users where instance_id=${instance} and oidc_issuer=${config.oidcIssuerUrl} and oidc_subject=${subject}`,
      )
    )
      throw unavailable();
    await tx.insert(users).values({
      username,
      displayName: username,
      email: `${username}@users.invalid`,
      emailVerified: false,
      role: "member",
      instanceId: instance,
      oidcIssuer: config.oidcIssuerUrl,
      oidcSubject: subject,
    });
    if (
      !(await first(
        tx,
        sql`update invites set consumed_at=clock_timestamp() where invite_id=${claim.id} and ${eligible} returning invite_id`,
      ))
    )
      throw invalid();
  });
  return ok(c, { registered: true }, 201);
}
