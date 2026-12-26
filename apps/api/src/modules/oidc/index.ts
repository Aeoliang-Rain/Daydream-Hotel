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
import { closeSessionStreams } from "../miniapps/events.js";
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

async function exchange(c: C, meta: Meta, idToken: string, accessToken: string, nonce?: string) {
  const config = c.get("config");
  const db = c.get("db");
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
  const oidcSubject = id.sub;
  const oidcIssuer = meta.issuer;

  // Pre-check user state and run outbound OIDC introspection BEFORE opening a
  // PostgreSQL transaction so row locks are never held across IdP HTTP latency.
  if (!isWeb) {
    const [existingUser] = await db
      .select({
        status: users.status,
        lastDeactivatedAt: users.lastDeactivatedAt,
      })
      .from(users)
      .where(
        and(
          eq(users.instanceId, instanceId),
          eq(users.oidcIssuer, oidcIssuer),
          eq(users.oidcSubject, oidcSubject),
        ),
      )
      .limit(1);
    checkTime(existingUser?.lastDeactivatedAt ?? null, id.iat, access.iat);
    if (existingUser && existingUser.status !== "active") throw rejected();
    if (!existingUser) {
      if (config.registrationPolicy === "closed")
        throw new AppException("FORBIDDEN_ROLE", "注册已关闭");
      if (config.registrationPolicy !== "open")
        throw new AppException("INVITE_TARGET_MISMATCH", "请先完成受邀注册");
    }
    await introspect(config, meta, accessToken, id.sub, existingUser?.lastDeactivatedAt ?? null);
  }

  let closedPreviousSessionId: string | null = null;
  const result = await db.transaction(async (tx) => {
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
      const proof = id.jti ? `jti:${id.jti}` : `sha256:${digest(idToken)}`;
      if (
        !(await first(
          tx,
          sql`INSERT INTO consumed_native_oidc_proofs VALUES (${instanceId},${proof},to_timestamp(${id.exp})) ON CONFLICT DO NOTHING RETURNING proof_digest`,
        ))
      )
        throw new AppException("NATIVE_PROOF_REPLAYED", "此证明已使用");
    }
    if (!u) {
      if (config.registrationPolicy === "closed")
        throw new AppException("FORBIDDEN_ROLE", "注册已关闭");
      if (config.registrationPolicy !== "open")
        throw new AppException("INVITE_TARGET_MISMATCH", "请先完成受邀注册");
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
    if (!u) throw rejected();
    const token = randomToken();
    const previous = getCookie(c, sessionCookie);
    if (isWeb && previous) {
      closedPreviousSessionId = await deleteSessionByDigest(tx, digest(previous));
    }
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
  if (closedPreviousSessionId) closeSessionStreams(closedPreviousSessionId);
  return result;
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
  r.get("/auth/oidc/login", async (c) => {
    const config = c.get("config");
    const meta = await discover(config);
    const state = randomToken();
    const nonce = randomToken();
    const binding = randomToken();
    if (c.req.query("invite") !== undefined)
      throw new AppException("INVITE_INVALID", "请通过受邀注册使用邀请码");
    c.header("Cache-Control", "no-store");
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
        sql`INSERT INTO oidc_transactions(state_digest,binding_digest,instance_id,oidc_issuer,nonce,expires_at) VALUES(${digest(state)},${digest(binding)},${config.instanceId},${meta.issuer},${nonce},clock_timestamp()+interval '300 seconds')`,
      );
    cookie(c, transactionCookie, binding, 300);
    return c.redirect(target.toString());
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
      const tx = await first<{ nonce: string }>(
        c.get("db"),
        sql`DELETE FROM oidc_transactions WHERE state_digest=${digest(state)}
 AND binding_digest=${digest(binding)} AND instance_id=${config.instanceId} AND oidc_issuer=${config.oidcIssuerUrl} AND expires_at>clock_timestamp() RETURNING *`,
      );
      if (tx && !code && c.req.query("error") === "access_denied") return c.redirect("/", 303);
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
      const session = await exchange(c, meta, pair.id_token, pair.access_token, tx.nonce);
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
      })
      .strict()
      .safeParse(await c.req.json().catch(() => null));
    if (!parsed.success || c.req.header("authorization") !== undefined) throw rejected();
    return ok(
      c,
      await exchange(c, await discover(config), parsed.data.idToken, parsed.data.accessToken),
    );
  });
  r.post("/auth/logout", async (c) => {
    const s = c.get("session")!;
    await c.get("db").transaction((tx) => deleteSessionById(tx, s.id));
    closeSessionStreams(s.id);
    if (s.channel === "web_cookie") cookie(c, sessionCookie, "", 0);
    return ok(c, { loggedOut: true });
  });
  return r;
}
