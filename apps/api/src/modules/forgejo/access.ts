import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  type AppMaintainerResolver,
  type ForgeRevocationAdapter,
  type ForgeRevocationReceipt,
  type IssueShortGitCredentialResponse,
  PluginAppSlugSchema,
} from "@daydream/contracts";
import { sql } from "drizzle-orm";
import { z } from "zod";
import type { AppDatabase } from "../../db/index.js";
import { AppException, ok } from "../../lib/http.js";
import { createOpenApiRouter } from "../../lib/openapi.js";
import { requireAuthUser } from "../../middlewares/auth-guard.js";
import type { ForgeClient } from "./client.js";
import {
  type Db,
  type Principal,
  type Tx,
  decStr,
  ensure,
  noBrowser,
  one,
  packageOrg,
  requireCurrent,
  rows,
} from "./common.js";

const slug = PluginAppSlugSchema;
const createSchema = z
  .object({
    slug,
    description: z.string().max(300).optional(),
    visibility: z.enum(["private", "public"]).optional(),
    template: z.enum(["starter", "empty"]).default("starter"),
  })
  .strict();
export const credentialSchema = z
  .object({
    mode: z.enum(["read", "write"]),
    ttlSeconds: z.number().int().positive().max(1800).default(300),
    allowedRefPrefix: z.enum(["refs/heads/feat/", "refs/heads/main", "refs/tags/v"]).optional(),
  })
  .strict()
  .refine((r) => (r.mode === "write" ? !!r.allowedRefPrefix : r.allowedRefPrefix === undefined));
export const secretDigest = (s: string) => createHash("sha256").update(s).digest();
export async function principal(
  db: Db,
  instanceId: string,
  userId: string,
  sessionId = "",
  lock = false,
) {
  const result = await rows<Principal>(
    db,
    sql`select u.instance_id as "instanceId",u.id as "userId",u.oidc_subject as subject,u.authz_revocation_epoch::text as epoch,
 p.forge_id::text as "actorId",p.login,${sessionId}::text as "sessionId"
 from users u join forge_principals p on p.user_id=u.id and p.instance_id=u.instance_id
 where u.id=${userId} and u.instance_id=${instanceId} and u.status='active'
 and (${sessionId}='' or exists(select 1 from sessions s where s.user_id=u.id and s.id::text=${sessionId} and s.channel='native_rust' and s.session_epoch=u.authz_revocation_epoch and s.expires_at>clock_timestamp() and s.absolute_expires_at>clock_timestamp()))
 ${lock ? sql`for share of u,p` : sql.empty()}`,
  );
  requireCurrent(result.length === 1);
  return result[0]!;
}
export class ForgeMaintainerResolver implements AppMaintainerResolver {
  constructor(
    readonly db: AppDatabase,
    readonly client: ForgeClient,
  ) {}
  async verifyLiveMaintainerAccess(
    input: Parameters<AppMaintainerResolver["verifyLiveMaintainerAccess"]>[0],
  ) {
    const denied = { isMaintainer: false, immutableRepoId: null };
    const { instanceId, userId, localAppUuid, expectedUserEpoch, oidcSubject } = input;
    if (instanceId !== this.client.config.instanceId) return denied;
    const who = await principal(this.db, instanceId, userId, "", false);
    if (who.epoch !== expectedUserEpoch || who.subject !== oidcSubject) return denied;
    const [row] = await rows<{ id: string }>(
      this.db,
      sql`select immutable_repo_id::text id from forge_repositories where instance_id=${instanceId} and local_app_uuid=${localAppUuid}`,
    );
    if (!row || !(await this.client.can(who, await this.client.repository(row.id), true)))
      return denied;
    return { isMaintainer: true, immutableRepoId: row.id };
  }
}
type Revocation = Parameters<ForgeRevocationAdapter["revokeAndVerifyZero"]>[0];
const count = z.number().int().nonnegative().safe();
const counts = z.object({ web: count, pat: count, oauth: count }).strict();
export type ForgeInventory = (
  action: "revoke" | "inventory",
  input: Revocation,
  actorId: string,
) => Promise<unknown>;
export class ForgeRevocations implements ForgeRevocationAdapter {
  constructor(
    readonly db: AppDatabase,
    readonly inventory: ForgeInventory,
  ) {}
  async revokeAndVerifyZero(input: Revocation): Promise<ForgeRevocationReceipt> {
    const { instanceId, userId, opId, targetUserEpoch, oidcSubject } = input;
    const who = await one<{ actor: string }>(
      this.db,
      sql`select p.forge_id::text actor from users u join forge_principals p on p.instance_id=u.instance_id and p.user_id=u.id where u.status='disabled' and u.id=${userId} and u.instance_id=${instanceId} and u.oidc_subject=${oidcSubject} and u.authz_revocation_epoch=${targetUserEpoch}`,
    );
    const scope = sql`instance_id=${instanceId} and user_id=${userId}`;
    const pending = sql`state in ('STAGED_AWAITING_RUN_SUCCESS','CONSUMED_SIGNING')`;
    const live = sql`revoked_at is null and expires_at>clock_timestamp()`;
    const local = await this.db.transaction(async (tx) => {
      const revoked = await rows(
        tx,
        sql`update short_git_credentials set revoked_at=clock_timestamp() where ${scope} and ${live} returning credential_id`,
      );
      const cancelled = await rows(
        tx,
        sql`update provenance_drafts set state='REVOKED' where ${scope} and ${pending} returning id`,
      );
      return {
        revokedShortGitCredentials: revoked.length,
        cancelledPendingBuilds: cancelled.length,
      };
    });
    const call = async (action: "revoke" | "inventory") => {
      const result = z
        .object({
          opId: z.literal(opId),
          userId: z.literal(userId),
          instanceId: z.literal(instanceId),
          actorId: z.literal(who.actor),
          targetUserEpoch: z.literal(targetUserEpoch),
          counts,
        })
        .strict();
      return result.parse(await this.inventory(action, input, who.actor)).counts;
    };
    const removed = await call("revoke");
    const left = await call("inventory");
    ensure(left.web === 0 && left.pat === 0 && left.oauth === 0);
    return this.db.transaction(async (tx) => {
      await one(
        tx,
        sql`select id from users where id=${userId} and instance_id=${instanceId} and status='disabled' and authz_revocation_epoch=${targetUserEpoch} for update`,
      );
      const remaining = await rows(
        tx,
        sql`select 1 from short_git_credentials where ${scope} and ${live} union all select 1 from provenance_drafts where ${scope} and ${pending}`,
      );
      ensure(!remaining.length);
      const receipt: ForgeRevocationReceipt = {
        instanceId,
        userId,
        opId,
        targetUserEpoch,
        ...local,
        revokedWebSessions: removed.web,
        revokedAccessTokens: removed.pat,
        revokedOAuthGrants: removed.oauth,
        verifiedRemainingActiveCount: 0,
      };
      const stored = await one<{ receipt: ForgeRevocationReceipt }>(
        tx,
        sql`insert into forge_revocations values (${opId},${instanceId},${userId},${targetUserEpoch},${JSON.stringify(receipt)}) on conflict(op_id) do update set op_id=excluded.op_id where forge_revocations.instance_id=excluded.instance_id and forge_revocations.user_id=excluded.user_id and forge_revocations.target_user_epoch=excluded.target_user_epoch returning receipt`,
      );
      return stored.receipt;
    });
  }
}
export type AllocateIdentity = (
  tx: Tx,
  instanceId: string,
  immutableRepoId: string,
  slug: string,
) => Promise<string>;
export const allocateForgeIdentity: AllocateIdentity = async (tx, instanceId, repoId, slug) => {
  const { id } = await one<{ id: string }>(
    tx,
    sql`insert into app_identities(instance_id,app_slug,trusted_source_id,immutable_upstream_app_id,immutable_repo_id)
 values(${instanceId},${slug},'self',${repoId},${repoId}) returning local_app_uuid as id`,
  );
  return id;
};
export function forgeRoutes(db: AppDatabase, client: ForgeClient, allocate: AllocateIdentity) {
  const router = createOpenApiRouter();
  const { instanceId, gitOrigin } = client.config;
  async function ensurePrincipalMapping(
    tx: Tx,
    user: {
      id: string;
      username: string;
      displayName: string;
      oidcSubject: string | null;
    },
    sessionId: string,
  ): Promise<void> {
    await tx.execute(
      sql`SELECT pg_advisory_xact_lock(hashtextextended('forge_principal:' || ${instanceId}::text || ':' || ${user.id}::text, 0))`,
    );
    const live = await rows<{ id: string }>(
      tx,
      sql`select u.id from users u where u.id=${user.id} and u.instance_id=${instanceId} and u.status='active'
 and exists(select 1 from sessions s where s.user_id=u.id and s.id::text=${sessionId} and s.channel='native_rust' and s.session_epoch=u.authz_revocation_epoch and s.expires_at>clock_timestamp() and s.absolute_expires_at>clock_timestamp())
 for share of u`,
    );
    requireCurrent(live.length === 1);
    const existing = await rows<{ login: string }>(
      tx,
      sql`select login from forge_principals where instance_id=${instanceId} and user_id=${user.id}`,
    );
    if (existing.length) return;
    const bound = await rows<{ id: string }>(
      tx,
      sql`select forge_id::text as id from forge_principals where instance_id=${instanceId}`,
    );
    const identity = await client.ensurePrincipalUser({
      instanceId,
      userId: user.id,
      username: user.username,
      displayName: user.displayName,
      oidcSubject: user.oidcSubject ?? "",
      boundForgeIds: new Set(bound.map((row) => row.id)),
      oidcSourceId: client.config.oidcSourceId,
    });
    await tx.execute(
      sql`insert into forge_principals(instance_id, user_id, login, forge_id) values(${instanceId}, ${user.id}, ${identity.login}, ${identity.id}) on conflict do nothing`,
    );
  }
  // Leave room in the connection pool for independent durable receipts.
  let creating = 0;
  router.post("/forgejo/repos", async (c) => {
    noBrowser(c.req.raw);
    ensure(c.req.header("x-daydream-client") === "native-rust/2");
    const user = requireAuthUser(c);
    const session = c.get("session");
    ensure(session);
    ensure(session.channel === "native_rust");
    const parsed = createSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) throw new AppException("VALIDATION_FAILED", "小程序标识或模板无效");
    const input = parsed.data;
    if (creating >= 4) throw new AppException("RATE_LIMITED", "建仓繁忙，请稍后重试");
    creating++;
    try {
      await db.transaction(async (tx) => {
        await ensurePrincipalMapping(tx, user, String(session.id));
      });
      const result = await db.transaction(async (tx) => {
        const p = await principal(tx, instanceId, user.id, session.id, true);
        const existing = await rows(
          tx,
          sql`select 1 from forge_repositories where instance_id=${instanceId} and slug=${input.slug}
 union all select 1 from app_identities where instance_id=${instanceId} and app_slug=${input.slug}
 union all select 1 from app_partition_keys where slug=${input.slug}`,
        );
        if (existing.length) throw new AppException("REPO_ALREADY_EXISTS", "标识已使用");
        const fingerprint = createHash("sha256").update(JSON.stringify(input)).digest("hex");
        const r = await client.create(p, input, {
          authorDisplayName: user.displayName,
          receipt: {
            async lookup() {
              await tx.execute(
                sql`select pg_advisory_xact_lock(hashtextextended(${`forge-create:${instanceId}:${input.slug}`},0))`,
              );
              const [prior] = await rows<{ id: string; initialized: boolean; matches: boolean }>(
                tx,
                sql`select repo_id::text id, initialized,(user_id=${user.id} and actor_id=${p.actorId} and request_hash=${fingerprint}) as matches from forge_creation_receipts where instance_id=${instanceId} and slug=${input.slug}`,
              );
              if (prior && !prior.matches)
                throw new AppException("REPO_ALREADY_EXISTS", "仓库标识已保留");
              return prior;
            },
            async store(id) {
              await db.execute(
                sql`insert into forge_creation_receipts(instance_id,slug,user_id,actor_id,request_hash,repo_id)values(${instanceId},${input.slug},${user.id},${p.actorId},${fingerprint},${id})`,
              );
            },
            async initialized(id) {
              await db.execute(
                sql`update forge_creation_receipts set initialized=true where instance_id=${instanceId} and slug=${input.slug} and repo_id=${id}`,
              );
            },
          },
        });
        try {
          const uuid = await allocate(tx, instanceId, r.immutableRepoId, input.slug);
          await tx.execute(
            sql`insert into forge_repositories(instance_id,immutable_repo_id,local_app_uuid,slug) values(${instanceId},${r.immutableRepoId},${uuid},${input.slug})`,
          );
        } catch {
          throw new AppException("REPO_SETUP_PENDING", "远端已创建，平台身份尚未绑定");
        }
        return r;
      });
      return ok(c, result, 201);
    } finally {
      creating--;
    }
  });
  router.get("/forgejo/repos", async (c) => {
    const user = requireAuthUser(c);
    const session = c.get("session");
    ensure(session);
    const expiresAt: unknown = session.expiresAt;
    const expiry =
      expiresAt instanceof Date
        ? expiresAt.getTime()
        : typeof expiresAt === "string" || typeof expiresAt === "number"
          ? new Date(expiresAt).getTime()
          : Number.NaN;
    ensure(Number.isFinite(expiry) && expiry > Date.now());
    const bound = await rows<{
      instanceId: string;
      userId: string;
      epoch: string;
      subject: string;
      actorId: string | null;
      login: string | null;
      sessionId: string;
    }>(
      db,
      sql`select u.instance_id as "instanceId",u.id as "userId",u.oidc_subject as subject,u.authz_revocation_epoch::text as epoch,
 p.forge_id::text as "actorId",p.login,''::text as "sessionId"
 from users u left join forge_principals p on p.user_id=u.id and p.instance_id=u.instance_id
 where u.id=${user.id} and u.instance_id=${instanceId} and u.status='active'
 and exists(select 1 from sessions s where s.user_id=u.id and s.id::text=${session.id} and s.session_epoch=u.authz_revocation_epoch and s.expires_at>clock_timestamp() and s.absolute_expires_at>clock_timestamp())`,
    );
    requireCurrent(bound.length === 1);
    const mapped = bound[0]!;
    if (!mapped.actorId || !mapped.login) return ok(c, []);
    const p: Principal = {
      ...mapped,
      actorId: mapped.actorId,
      login: mapped.login,
    };
    const records = await rows<{ immutableRepoId: string; slug: string }>(
      db,
      sql`select immutable_repo_id::text as "immutableRepoId", slug from forge_repositories where instance_id=${instanceId} order by immutable_repo_id`,
    );
    if (records.length === 0) return ok(c, []);
    // Resolve the Forgejo principal user ONCE rather than once per repository.
    const resolvedUser = typeof client.user === "function" ? await client.user(p.login) : undefined;
    if (resolvedUser && resolvedUser.id !== p.actorId) return ok(c, []);

    type ListedRepo = {
      immutableRepoId: string;
      slug: string;
      owner: string;
      repoName: string;
      cloneUrlHttps: string;
      defaultBranch: string;
    };
    const results: Array<ListedRepo | null> = new Array(records.length).fill(null);
    const concurrency = Math.min(6, records.length);
    let nextIndex = 0;
    let fatalError: unknown = null;

    await Promise.all(
      Array.from({ length: concurrency }, async () => {
        for (;;) {
          if (fatalError) return;
          const idx = nextIndex++;
          if (idx >= records.length) return;
          const record = records[idx]!;
          try {
            const repo = await client.repository(record.immutableRepoId);
            if (repo.owner.toLowerCase() === packageOrg) continue;
            const allowed = resolvedUser
              ? await client.can(p, repo, false, resolvedUser)
              : await client.can(p, repo, false);
            if (!allowed) continue;
            results[idx] = {
              immutableRepoId: record.immutableRepoId,
              slug: record.slug,
              owner: repo.owner,
              repoName: repo.name,
              cloneUrlHttps: `${gitOrigin}/${repo.owner}/${repo.name}.git`,
              defaultBranch: repo.defaultBranch ?? "main",
            };
          } catch (error) {
            if ((error as { code?: string } | null)?.code === "FORGE_UNAVAILABLE") {
              fatalError ??= error;
              return;
            }
          }
        }
      }),
    );
    if (fatalError) throw fatalError;
    return ok(
      c,
      results.filter((entry): entry is ListedRepo => entry !== null),
    );
  });
  router.post("/forgejo/repos/:immutableRepoId/git-credentials", async (c) => {
    noBrowser(c.req.raw);
    ensure(c.req.header("x-daydream-client") === "native-rust/2");
    const user = requireAuthUser(c);
    const session = c.get("session");
    ensure(session);
    const input = credentialSchema.parse(await c.req.json());
    const immutableRepoId = decStr(c.req.param("immutableRepoId"));
    // Perform outbound Forgejo repository/permission verification outside the
    // PostgreSQL transaction so row locks are never held across upstream HTTP.
    const precheck = await principal(db, instanceId, user.id, session.id, false);
    await one(
      db,
      sql`select immutable_repo_id from forge_repositories where instance_id=${instanceId} and immutable_repo_id=${immutableRepoId}`,
    );
    const repo = await client.repository(immutableRepoId);
    ensure(
      repo.owner.toLowerCase() !== packageOrg &&
        (await client.can(precheck, repo, input.mode === "write")),
    );
    const data = await db.transaction(async (tx) => {
      const p = await principal(tx, instanceId, user.id, session.id, true);
      requireCurrent(p.epoch === precheck.epoch && p.actorId === precheck.actorId);
      const ephemeralSecret = randomBytes(32).toString("base64url");
      const credentialId = randomUUID();
      const { expires } = await one<{ expires: Date | string }>(
        tx,
        sql`insert into short_git_credentials(credential_id,secret_digest,instance_id,user_id,immutable_repo_id,session_id,mode,allowed_ref_prefix,bound_user_epoch,issued_at,expires_at) select ${credentialId},${secretDigest(ephemeralSecret)},${instanceId},${p.userId},${immutableRepoId},${session.id},${input.mode},${input.allowedRefPrefix ?? null},${p.epoch},t,t+make_interval(secs=>${input.ttlSeconds}) from clock_timestamp() t returning expires_at expires`,
      );
      return {
        credentialId,
        instanceId,
        immutableRepoId,
        gitSmartHttpOrigin: gitOrigin,
        httpBasicUsername: credentialId,
        ephemeralSecret,
        mode: input.mode,
        allowedRefPrefix: input.allowedRefPrefix ?? null,
        boundUserEpoch: p.epoch,
        expiresAt: new Date(expires).toISOString(),
      } satisfies IssueShortGitCredentialResponse;
    });
    return ok(c, data, 201);
  });
  router.delete("/forgejo/git-credentials/:credentialId", async (c) => {
    noBrowser(c.req.raw);
    ensure(c.req.header("x-daydream-client") === "native-rust/2");
    const u = requireAuthUser(c);
    const s = c.get("session");
    ensure(s);
    await principal(db, instanceId, u.id, s.id);
    await db.execute(
      sql`update short_git_credentials set revoked_at=coalesce(revoked_at,clock_timestamp()) where instance_id=${instanceId} and user_id=${u.id} and credential_id=${z.string().uuid().parse(c.req.param("credentialId"))}`,
    );
    return c.body(null, 204);
  });
  router.post("/forgejo/window-ticket", async (c) => {
    noBrowser(c.req.raw);
    ensure(c.req.header("x-daydream-client") === "native-rust/2");
    const user = requireAuthUser(c);
    const session = c.get("session");
    ensure(session);
    ensure(session.channel === "native_rust");
    const ticket = randomBytes(32).toString("base64url");
    const hash = createHash("sha256").update(ticket).digest("hex");
    const expiresAt = await db.transaction(async (tx) => {
      await ensurePrincipalMapping(tx, user, String(session.id));
      const p = await principal(tx, instanceId, user.id, String(session.id), true);
      await tx.execute(
        sql`select pg_advisory_xact_lock(hashtextextended('forge_window_ticket:' || ${String(session.id)}::text, 0))`,
      );
      await tx.execute(sql`delete from forge_window_tickets where expires_at <= clock_timestamp()`);
      await tx.execute(
        sql`delete from forge_window_tickets where instance_id=${instanceId} and session_id=${String(session.id)}`,
      );
      return one<{ expiresAt: string }>(
        tx,
        sql`insert into forge_window_tickets(ticket_hash,instance_id,user_id,session_id,authz_epoch,login,expires_at)
 values(${hash},${instanceId},${user.id},${String(session.id)},${p.epoch},${p.login},clock_timestamp()+interval '60 seconds')
 returning expires_at::text as "expiresAt"`,
      );
    });
    return ok(c, { ticket, expiresAt: new Date(expiresAt.expiresAt).toISOString() });
  });
  return router;
}
