import { DisplayNameSchema } from "@daydream/contracts";
import { and, eq, sql } from "drizzle-orm";
import { z } from "zod";
import { first, rows } from "../../db/index.js";
import { files, users } from "../../db/schema/index.js";
import { digest, mac, randomToken } from "../../lib/auth.js";
import { AppException, fail, ok } from "../../lib/http.js";
import { createOpenApiRouter } from "../../lib/openapi.js";
import { requireAdminUser, requireAuthUser } from "../../middlewares/auth-guard.js";
import type { SessionUser } from "../../types.js";
import type { Revocations } from "../oidc/revocation.js";
import { authEndpoint } from "../oidc/tokens.js";
function profile(u: SessionUser) {
  const { id, username, displayName, role, avatarFileId, createdAt } = u;
  return {
    id,
    username,
    displayName,
    role,
    avatarFileId,
    createdAt,
    avatarUrl: avatarFileId ? `/api/v1/files/${avatarFileId}` : null,
    passkeys: [],
    status: u.status,
    authzRevocationEpoch: String(u.authzRevocationEpoch),
  };
}
const inviteFields = sql`invite_id "inviteId",instance_id "instanceId",case when target_hint like 'mail-hmac:%' then '邮箱 · '||right(target_hint,6) else left(target_hint,2)||'••••' end "targetHint",purpose,expires_at "expiresAt",consumed_at "consumedAt",revoked_at "revokedAt"`;
const invalid = () => new AppException("VALIDATION_FAILED", "请求数据无效");
export function createAuthModule(revocations: Revocations) {
  const r = createOpenApiRouter();
  r.get("/auth/me", (c) => ok(c, profile(requireAuthUser(c))));
  r.get("/members", async (c) => {
    const list = await c
      .get("db")
      .select()
      .from(users)
      .where(and(eq(users.instanceId, c.get("config").instanceId), eq(users.status, "active")))
      .orderBy(users.createdAt);
    return ok(
      c,
      list.map((u) => {
        const { id, username, displayName, avatarUrl, role } = profile(u);
        return { id, username, displayName, avatarUrl, role };
      }),
    );
  });
  r.patch("/members/me", async (c) => {
    const parsed = z
      .object({
        displayName: DisplayNameSchema.optional(),
        avatarFileId: z.string().uuid().nullable().optional(),
      })
      .strict()
      .safeParse(await c.req.json().catch(() => null));
    if (!parsed.success || !Object.keys(parsed.data).length) throw invalid();
    const u = requireAuthUser(c);
    const data = parsed.data;
    return c.get("db").transaction(async (tx) => {
      if (data.avatarFileId) {
        const [file] = await tx
          .select()
          .from(files)
          .where(eq(files.id, data.avatarFileId))
          .for("share");
        if (
          !file ||
          file.appSlug !== "shell" ||
          file.uploaderId !== u.id ||
          !file.mimeType.startsWith("image/")
        )
          throw new AppException("FORBIDDEN_ROLE", "头像来源无效");
      }
      const [updated] = await tx
        .update(users)
        .set({ ...data, updatedAt: new Date() })
        .where(eq(users.id, u.id))
        .returning();
      return ok(c, profile(updated!));
    });
  });
  r.get("/invites/policy", (c) => {
    requireAdminUser(c);
    const { registrationPolicy, inviteCreateKey } = c.get("config");
    return ok(c, {
      policy: registrationPolicy,
      canActivate: !!inviteCreateKey && registrationPolicy === "invite_only",
    });
  });
  r.post("/invites", async (c) => {
    const u = requireAdminUser(c);
    const config = c.get("config");
    if (config.registrationPolicy === "closed")
      throw new AppException("FORBIDDEN_ROLE", "注册已关闭");
    const parsed = z
      .object({
        targetHint: z.string().trim().min(1).max(255),
        purpose: z.string().trim().min(1).max(200),
        activate: z.boolean().default(false),
        expiresInHours: z.number().int().min(1).max(168).default(72),
      })
      .strict()
      .safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) throw new AppException("INVITE_TARGET_MISMATCH", "必须指定受邀主体与用途");
    const { purpose, expiresInHours } = parsed.data;
    const raw = parsed.data.targetHint;
    const email = raw.startsWith("email:") ? raw.slice(6) : undefined;
    if (email !== undefined && !z.string().email().safeParse(email).success)
      throw new AppException("INVITE_TARGET_MISMATCH", "邮箱格式无效");
    if (raw.startsWith("mail-hmac:")) throw invalid();
    const targetHint = email
      ? `mail-hmac:${mac(config.authSecret, `invite-email:${email.toLowerCase()}`)}`
      : raw;
    if (
      parsed.data.activate &&
      (!email || !config.inviteCreateKey || config.registrationPolicy !== "invite_only")
    )
      throw invalid();
    c.get("limits").storageWriteLimiter.consume(`invites:${u.id}`);
    const code = randomToken();
    const invite = await c.get("db").transaction(async (tx) => {
      await tx.execute(
        sql`select pg_advisory_xact_lock(hashtextextended(${`invitation:${config.instanceId}:${targetHint}`},0))`,
      );
      await tx.execute(
        sql`update invites set revoked_at=clock_timestamp() where instance_id=${config.instanceId} and target_hint=${targetHint} and consumed_at is null and revoked_at is null`,
      );
      return first(
        tx,
        sql`INSERT INTO invites(instance_id,created_by,token_digest,target_hint,purpose,expires_at)
 VALUES(${config.instanceId},${u.id},${digest(code)},${targetHint},${purpose},clock_timestamp()+${expiresInHours}*interval '1 hour') RETURNING ${inviteFields}`,
      );
    });
    let activation: "skipped" | "requested" | "unconfirmed" = "skipped";
    if (parsed.data.activate && email && config.inviteCreateKey) {
      // Never retry account creation automatically, including after an ambiguous timeout.
      activation = "unconfirmed";
      try {
        const response = await fetch(authEndpoint(config, `${config.oidcIssuerUrl}users`), {
          method: "POST",
          redirect: "error",
          signal: AbortSignal.timeout(5000),
          headers: {
            authorization: `API-Key ${config.inviteCreateKey}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ email: email.toLowerCase(), roles: [], language: "zh" }),
        });
        if (response.status === 200) activation = "requested";
        await response.body?.cancel();
      } catch {
        /* Keep the code usable with an existing identity. */
      }
    }
    c.header("Cache-Control", "no-store");
    return ok(c, { ...invite, code, activation }, 201);
  });
  r.get("/invites", async (c) => {
    requireAdminUser(c);
    return ok(
      c,
      await rows(
        c.get("db"),
        sql`SELECT ${inviteFields} FROM invites WHERE instance_id=${c.get("config").instanceId} ORDER BY expires_at DESC LIMIT 100`,
      ),
    );
  });
  r.delete("/invites/:id", async (c) => {
    requireAdminUser(c);
    if (!z.string().uuid().safeParse(c.req.param("id")).success) throw invalid();
    if (
      !(await first(
        c.get("db"),
        sql`UPDATE invites SET revoked_at=clock_timestamp() WHERE instance_id=${c.get("config").instanceId} AND invite_id=${c.req.param("id")} AND consumed_at IS NULL RETURNING invite_id`,
      ))
    )
      throw new AppException("INVITE_INVALID", "邀请无效");
    return ok(c, { revoked: true });
  });
  r.post("/admin/users/:userId/deactivate", async (c) => {
    const u = requireAdminUser(c);
    const id = c.req.param("userId");
    if (u.id === id || !z.string().uuid().safeParse(id).success) throw invalid();
    const result = await revocations.deactivate(id);
    return result.completed
      ? ok(c, result)
      : fail(c, "REVOCATION_INCOMPLETE", "仍需撤权确认", result);
  });
  r.post("/admin/users/:userId/reactivate", async (c) => {
    requireAdminUser(c);
    const id = c.req.param("userId");
    if (!z.string().uuid().safeParse(id).success) throw invalid();
    await revocations.reactivate(id);
    return ok(c, { status: "active" });
  });
  return r;
}
