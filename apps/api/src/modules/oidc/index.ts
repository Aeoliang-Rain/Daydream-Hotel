import { createHash, randomUUID } from "node:crypto";
import type { CatalogRootKeyPin } from "@daydream/contracts";
import { and, eq, sql } from "drizzle-orm";
import type { Context } from "hono";
import { getCookie } from "hono/cookie";
import { z } from "zod";
import { first } from "../../db/index.js";
import { sessions, users } from "../../db/schema/index.js";
import {
  cookie,
  digest,
  mac,
  randomToken,
  renew,
  sessionCookie,
  transactionCookie,
} from "../../lib/auth.js";
import { AppException, ok } from "../../lib/http.js";
import { createOpenApiRouter } from "../../lib/openapi.js";
import { deleteSessionByDigest, deleteSessionById } from "../../lib/session-cleanup.js";
import type { ApiEnv } from "../../types.js";
import {
  authEndpoint,
  basic,
  checkTime,
  discover,
  introspect,
  native,
  rejected,
  request,
  verifyPair,
  web,
} from "./tokens.js";

type C = Context<ApiEnv>;
const callback = (c: C) => `${c.get("config").platformOrigin}/api/v1/auth/oidc/callback`;
type Meta = Awaited<ReturnType<typeof discover>>;
async function exchange(
  c: C,
  meta: Meta,
  idToken: string,
  accessToken: string,
  nonce?: string,
  invite?: string | null,
) {
  const config = c.get("config");
  const instanceId = config.instanceId;
  const isWeb = nonce !== undefined;
  const { id, access } = await verifyPair(
    meta,
    isWeb ? web : native,
    idToken,
    accessToken,
    nonce,
    config,
  );
  return c.get("db").transaction(async (tx) => {
    const oidcSubject = id.sub;
    const oidcIssuer = meta.issuer;
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(${oidcSubject},0))`);
    let [u] = await tx
      .select()
      .from(users)
      .where(
        and(
          eq(users.instanceId, instanceId),
          eq(users.oidcIssuer, oidcIssuer),
          eq(users.oidcSubject, oidcSubject),
        ),
      )
      .for("update");
    checkTime(u?.lastDeactivatedAt ?? null, id.iat, access.iat);
    if (u && u.status !== "active") throw rejected();
    if (!isWeb) {
      await introspect(config, meta, accessToken, id.sub, u?.lastDeactivatedAt ?? null);
      const proof = id.jti ? `jti:${id.jti}` : `sha256:${digest(idToken)}`;
      if (
        !(await first(
          tx,
          sql`INSERT INTO consumed_native_oidc_proofs VALUES (${instanceId},${proof},to_timestamp(${id.exp})) ON CONFLICT DO NOTHING RETURNING proof_digest`,
        ))
      )
        throw new AppException("NATIVE_PROOF_REPLAYED", "此证明已使用");
    }
    if (u && invite)
      throw new AppException("INVITE_TARGET_MISMATCH", "已有成员请直接登录，无需再次填写邀请码");
    if (!u) {
      const verifiedAddress =
        id.email_verified === true &&
        typeof id.email === "string" &&
        z.string().email().safeParse(id.email).success
          ? `mail-hmac:${mac(config.authSecret, `invite-email:${id.email.toLowerCase()}`)}`
          : null;
      if (config.registrationPolicy === "closed")
        throw new AppException("FORBIDDEN_ROLE", "注册已关闭");
      if (config.registrationPolicy === "invite_only" || invite) {
        if (
          !invite ||
          !(await first(
            tx,
            sql`UPDATE invites SET consumed_at=clock_timestamp()
 WHERE instance_id=${instanceId} AND token_digest=${invite} AND ((target_hint=${oidcSubject} AND target_hint NOT LIKE 'mail-hmac:%') OR target_hint=${verifiedAddress})
 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp() RETURNING invite_id`,
          ))
        )
          throw new AppException("INVITE_TARGET_MISMATCH", "邀请无效或身份不符");
      }
      if (!u) {
        const username = `u_${randomUUID().replaceAll("-", "").slice(0, 24)}`;
        const displayName =
          typeof id.name === "string" && id.name.trim()
            ? Array.from(id.name.trim()).slice(0, 48).join("")
            : username;
        [u] = await tx
          .insert(users)
          .values({
            username,
            displayName,
            email: `${username}@users.invalid`,
            emailVerified: false,
            instanceId,
            oidcSubject,
            oidcIssuer,
          })
          .returning();
      }
    }
    if (!u) throw rejected();
    const token = randomToken();
    const previous = getCookie(c, sessionCookie);
    if (isWeb && previous) await deleteSessionByDigest(tx, digest(previous));
    const [s] = await tx
      .insert(sessions)
      .values({
        userId: u.id,
        tokenDigest: digest(token),
        channel: isWeb ? "web_cookie" : "native_rust",
        sessionEpoch: u.authzRevocationEpoch,
        expiresAt: sql`clock_timestamp()+interval '168 hours'`,
        absoluteExpiresAt: sql`clock_timestamp()+interval '720 hours'`,
      })
      .returning();
    if (!s) throw rejected();
    return {
      sessionId: s.id,
      nativeSessionToken: token,
      expiresAt: s.expiresAt,
      absoluteExpiresAt: s.absoluteExpiresAt,
      user: {
        instanceId,
        userId: u.id,
        username: u.username,
        displayName: u.displayName,
        role: u.role,
        status: u.status,
        authzRevocationEpoch: String(u.authzRevocationEpoch),
      },
    };
  });
}
export function createOidcModule(options?: { catalogPin?: CatalogRootKeyPin }) {
  const r = createOpenApiRouter();
  r.get("/auth/instance", (c) => {
    const {
      instanceId,
      platformOrigin,
      gitOrigin,
      authOrigin,
      oidcIssuerUrl,
      registrationPolicy,
      customHeaders,
    } = c.get("config");
    return ok(c, {
      instanceId,
      services: { platformOrigin, gitOrigin, authOrigin },
      oidcIssuerUrl,
      registrationPolicy,
      ...(customHeaders !== undefined ? { customHeaders } : {}),
      catalog: options?.catalogPin
        ? { enabled: true as const, rootPublicKey: options.catalogPin }
        : { enabled: false as const },
    });
  });
  r.on(["GET", "POST"], "/auth/oidc/login", async (c) => {
    const config = c.get("config");
    const meta = await discover(config);
    const state = randomToken();
    const nonce = randomToken();
    const binding = randomToken();
    const post = c.req.method === "POST";
    let invite: string | undefined;
    if (c.req.query("invite") !== undefined)
      throw new AppException("INVITE_INVALID", "请在登录页输入邀请码");
    if (post) {
      if (
        c.req.header("origin") !== config.platformOrigin ||
        !c.req.header("content-type")?.startsWith("application/json")
      )
        throw rejected();
      const parsed = z
        .object({ invite: z.string().regex(/^[A-Za-z0-9_-]{43}$/) })
        .strict()
        .safeParse(await c.req.json().catch(() => null));
      if (!parsed.success) throw new AppException("INVITE_INVALID", "邀请码格式错误");
      invite = parsed.data.invite;
    }
    c.header("Cache-Control", "no-store");
    if (invite && config.registrationPolicy === "closed")
      throw new AppException("INVITE_INVALID", "注册已关闭");
    const verifier = mac(config.authSecret, `pkce:${binding}${state}`);
    const target = new URL(meta.authorization_endpoint);
    target.search = new URLSearchParams({
      response_type: "code",
      client_id: web,
      scope: "openid profile email",
      state,
      nonce,
      redirect_uri: callback(c),
      code_challenge_method: "S256",
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    }).toString();
    await c
      .get("db")
      .execute(
        sql`INSERT INTO oidc_transactions VALUES(${digest(state)},${digest(binding)},${config.instanceId},${meta.issuer},${nonce},${invite ? digest(invite) : null},clock_timestamp()+interval '300 seconds')`,
      );
    cookie(c, transactionCookie, binding, 300);
    return post ? ok(c, { url: target.toString() }) : c.redirect(target.toString());
  });
  r.get("/auth/oidc/callback", async (c) => {
    c.header("Referrer-Policy", "no-referrer");
    c.header("Cache-Control", "no-store");
    try {
      const config = c.get("config");
      const binding = getCookie(c, transactionCookie);
      const { state, code, iss } = c.req.query();
      cookie(c, transactionCookie, "", 0);
      if (!binding || !state) throw rejected();
      const tx = await first<{ nonce: string; invite_digest: string | null }>(
        c.get("db"),
        sql`DELETE FROM oidc_transactions WHERE state_digest=${digest(state)}
 AND binding_digest=${digest(binding)} AND instance_id=${config.instanceId} AND oidc_issuer=${config.oidcIssuerUrl} AND expires_at>clock_timestamp() RETURNING *`,
      );
      if (!tx || !code || (iss !== undefined && iss !== config.oidcIssuerUrl)) throw rejected();
      const meta = await discover(config);
      const pair = await request(authEndpoint(config, meta.token_endpoint), {
        method: "POST",
        headers: { authorization: basic(web, config.webClientSecret) },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          client_id: web,
          redirect_uri: callback(c),
          code_verifier: mac(config.authSecret, `pkce:${binding}${state}`),
        }),
      });
      if (typeof pair.id_token !== "string" || typeof pair.access_token !== "string")
        throw rejected();
      const session = await exchange(
        c,
        meta,
        pair.id_token,
        pair.access_token,
        tx.nonce,
        tx.invite_digest,
      );
      renew(c, session.nativeSessionToken, session.expiresAt);
      return c.redirect("/", 303);
    } catch (error) {
      if (!c.req.header("accept")?.includes("text/html")) throw error;
      return c.redirect(
        error instanceof AppException && error.code === "INVITE_TARGET_MISMATCH"
          ? "/?login=invite"
          : "/?login=retry",
        303,
      );
    }
  });
  r.post("/auth/native/session", async (c) => {
    const config = c.get("config");
    const token = z.string().min(1).max(32768);
    const parsed = z
      .object({
        instanceId: z.literal(config.instanceId),
        idToken: token,
        accessToken: token,
        invite: z
          .string()
          .regex(/^[A-Za-z0-9_-]{43}$/)
          .optional(),
      })
      .strict()
      .safeParse(await c.req.json().catch(() => null));
    if (!parsed.success || c.req.header("authorization") !== undefined) throw rejected();
    return ok(
      c,
      await exchange(
        c,
        await discover(config),
        parsed.data.idToken,
        parsed.data.accessToken,
        undefined,
        parsed.data.invite ? digest(parsed.data.invite) : null,
      ),
    );
  });
  r.post("/auth/logout", async (c) => {
    const s = c.get("session")!;
    await c.get("db").transaction((tx) => deleteSessionById(tx, s.id));
    if (s.channel === "web_cookie") cookie(c, sessionCookie, "", 0);
    return ok(c, { loggedOut: true });
  });
  return r;
}
