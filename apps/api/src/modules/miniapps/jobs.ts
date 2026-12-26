import { createHash, randomUUID } from "node:crypto";
import {
  DataImportSchema,
  type ManagedData,
  ManagedDataSchema,
  canonicalJcs,
} from "@daydream/contracts";
import { sql } from "drizzle-orm";
import { z } from "zod";
import { type AppConfig, dataPolicy } from "../../config.js";
import { AppException, ok } from "../../lib/http.js";
import { createOpenApiRouter } from "../../lib/openapi.js";
import { requireAuthUser } from "../../middlewares/auth-guard.js";
import { principal } from "../forgejo/access.js";
import type { ForgeClient } from "../forgejo/client.js";
import { type Tx, ensure, noBrowser, one, rows } from "../forgejo/common.js";
import { type Job, locked, parseInput, ready, vault } from "./generations.js";
import { reconcile, transform, valid } from "./transform.js";

const digest = z.string().regex(/^[0-9a-f]{64}$/);
export const planHash = (value: unknown) =>
  createHash("sha256").update(canonicalJcs(value)).digest("hex");
const plan = z
  .object({ requestId: z.string().uuid(), targetDigest: digest, input: DataImportSchema })
  .strict();
const action = z
  .object({
    action: z.enum(["review", "accept", "cancel"]),
    planDigest: digest,
    reason: z.string().trim().min(1).max(140),
  })
  .strict();

export async function canRelease(
  tx: Tx,
  client: ForgeClient,
  user: string,
  repoId: string,
  sessionId = "",
) {
  const who = await principal(tx, client.config.instanceId, user, sessionId, true);
  const repo = await client.repository(repoId);
  ensure(await client.can(who, repo, true));
  return repo.ownerId === who.actorId && (await client.canPublishData(repo, who.login));
}
async function audit(tx: Tx, id: string, user: string, verb: string, reason: string) {
  await tx.execute(
    sql`insert into app_data_audit(job_id,actor,action,reason) values(${id},${user},${verb},${reason})`,
  );
}
export async function bindings(tx: Tx, app: string, instance: string, ns: string) {
  return new Map(
    (
      await rows<{ source_owner: string; user_id: string }>(
        tx,
        sql`select b.source_owner,b.user_id from app_data_person_links b join users u on u.id=b.user_id and u.instance_id=b.instance_id
 where b.app_id=${app} and b.instance_id=${instance} and b.namespace=${ns} and b.expires_at>clock_timestamp() and b.proof_ref<>'' and u.status='active' order by b.source_owner for share of u,b`,
      )
    ).map((r) => [r.source_owner, r.user_id]),
  );
}

export function verifyCandidate(config: AppConfig, app: string, job: Job) {
  const { contentHash, packageBytes } = job.report as { contentHash: string; packageBytes: number };
  valid(job.candidate, "PLAN_STALE");
  const candidate = vault(config.authSecret, config.instanceId, app).open(job.candidate);
  valid(contentHash === planHash(candidate), "PLAN_STALE");
  const limits = dataPolicy(config);
  valid(
    packageBytes <= limits.maxPackageBytes &&
      Buffer.byteLength(JSON.stringify(candidate)) <= limits.maxBytes,
    "QUOTA_EXCEEDED",
  );
  const shape = job.contract.versions.at(-1);
  valid(shape, "HISTORY_GAP");
  reconcile(shape, candidate, limits.maxRows);
}
export function dataJobs(client: ForgeClient) {
  const r = createOpenApiRouter();
  const path = "/maintainer/repos/:repo/data";
  r.on(["GET", "POST"], [path, `${path}/jobs`, `${path}/jobs/:id/actions`], async (c) => {
    noBrowser(c.req.raw);
    const config = c.get("config");
    const instance = config.instanceId;
    const user = requireAuthUser(c);
    const session = c.get("session");
    const repo = c.req.param("repo");
    ensure(
      session?.channel === "native_rust" &&
        repo &&
        /^[1-9][0-9]{0,18}$/.test(repo) &&
        instance === client.config.instanceId,
    );
    ensure(!c.req.header("x-daydream-caller-scope") && !c.req.header("x-daydream-sandbox-gen"));
    const post = c.req.method === "POST";
    const id = c.req.param("id");
    const raw = post ? parseInput(await c.req.text()) : undefined;
    const route = c.req.path.split("/").at(-1);
    ensure(post ? route === "jobs" || route === "actions" : route === "data");
    if (post) c.get("limits").storageWriteLimiter.consume(user.id);
    const db = c.get("db");
    // Perform outbound Forgejo HTTP checks outside the DB transaction so
    // app_data_heads locks are never held across upstream latency.
    const who = await principal(db, instance, user.id, session.id, false);
    const repoInfo = await client.repository(repo);
    ensure(await client.can(who, repoInfo, true));
    const canApply =
      repoInfo.ownerId === who.actorId && (await client.canPublishData(repoInfo, who.login));
    const result = await db.transaction(async (tx) => {
      const liveWho = await principal(tx, instance, user.id, session.id, true);
      ensure(liveWho.epoch === who.epoch && liveWho.actorId === who.actorId);
      const { app, slug } = await one<{ app: string; slug: string }>(
        tx,
        sql`select f.local_app_uuid app,f.slug from forge_repositories f join app_identities a using(instance_id,local_app_uuid)
     join app_partition_keys k on k.local_app_uuid=f.local_app_uuid and k.slug=f.slug where f.instance_id=${instance} and f.immutable_repo_id=${repo}
     and a.trusted_source_id='self' and a.immutable_repo_id=${repo} and a.app_slug=f.slug`,
      );
      const h = await locked(tx, instance, app);
      const store = vault(config.authSecret, instance, app);
      const limits = dataPolicy(config);
      const releases = await rows<{ digest: string; version: string; contract: ManagedData }>(
        tx,
        sql`select package_manifest_digest digest,manifest->>'version' as version,manifest->'data' contract
      from provenance_drafts where instance_id=${instance} and immutable_repo_id=${repo} and state='CONSUMED_SIGNING' and frozen_tier2_envelope_utf8 is not null and manifest ? 'data' order by bound_task_id limit 8`,
      );
      if (h.package_digest && h.contract)
        releases.push({ digest: h.package_digest, version: "active", contract: h.contract });
      const summary = sql`id,state,report-'ownerProof'-'contentHash' as report,plan_digest as "planDigest",target_digest as "targetDigest",created_at as "createdAt",expires_at as "expiresAt"`;
      if (!post) {
        const jobs = await rows(
          tx,
          sql`select ${summary} from app_data_jobs where app_id=${app} and (actor=${user.id} or ${canApply}) order by created_at desc limit 25`,
        );
        return {
          instance,
          app,
          slug,
          canApply,
          epoch: h.epoch,
          revision: h.revision,
          review: h.review,
          limits,
          schemaVersion: h.contract?.schemaVersion ?? 0,
          releases: releases.map((v) => ({
            digest: v.digest,
            version: v.version,
            schemaVersion: v.contract.schemaVersion,
            sourceNamespace: v.contract.sourceNamespace,
          })),
          jobs,
        };
      }
      if (route === "jobs") {
        const p = plan.safeParse(raw);
        if (!p.success) throw new AppException("VALIDATION_FAILED", "迁入包无效");
        const { requestId, targetDigest, input } = p.data;
        const requestHash = planHash(p.data);
        const [old] = await rows<{ request_hash: string; id: string }>(
          tx,
          sql`select request_hash,id from app_data_jobs where app_id=${app} and actor=${user.id} and request_id=${requestId}`,
        );
        if (old) {
          valid(old.request_hash === requestHash, "IDEMPOTENCY_CONFLICT");
          return one(tx, sql`select ${summary} from app_data_jobs where id=${old.id}`);
        }
        valid(!h.review, "READ_ONLY_REVIEW");
        valid(
          (
            await rows(
              tx,
              sql`select 1 from app_data_jobs where app_id=${app} and state='planned' limit 5`,
            )
          ).length < limits.maxPlans,
          "TOO_MANY_PLANS",
        );
        const target = releases.find((v) => v.digest === targetDigest);
        valid(target, "PACKAGE_NOT_FROZEN");
        const contract = ManagedDataSchema.parse(target.contract);
        const owners = await bindings(tx, app, instance, contract.sourceNamespace);
        const privateRows = input.rows.some((row) => row.sourceOwner);
        ensure(!privateRows || canApply);
        const { rows: values, report } = transform(
          h.contract,
          contract,
          store.open(h.content),
          input,
          owners,
          limits.maxRows,
        );
        const packageBytes = Buffer.byteLength(canonicalJcs(input));
        const storedBytes = Buffer.byteLength(JSON.stringify(values));
        valid(
          packageBytes <= limits.maxPackageBytes && storedBytes <= limits.maxBytes,
          "QUOTA_EXCEEDED",
        );
        const job = randomUUID();
        const candidate = store.seal(values);
        const contentHash = planHash(values);
        const enriched = {
          ...report,
          packageBytes,
          storedBytes,
          contentHash,
          revision: h.revision,
          ownerProof: privateRows ? planHash([...owners]) : null,
        };
        valid(planHash(store.open(candidate)) === contentHash, "RECONCILIATION_FAILED");
        const planDigest = planHash({
          app,
          instance,
          actor: user.id,
          targetDigest,
          requestHash,
          enriched,
          contract,
        });
        const response = await one(
          tx,
          sql`insert into app_data_jobs(id,instance_id,app_id,actor,request_id,request_hash,base_revision,target_digest,contract,plan_digest,report,candidate,state)
     values(${job},${instance},${app},${user.id},${requestId},${requestHash},${h.revision},${targetDigest},${JSON.stringify(contract)},${planDigest},${JSON.stringify(enriched)},${candidate},'planned') returning ${summary}`,
        );
        await audit(tx, job, user.id, "plan", input.mode);
        return response;
      }
      ensure(id && z.string().uuid().safeParse(id).success);
      const parsed = action.safeParse(raw);
      if (!parsed.success) throw new AppException("VALIDATION_FAILED", "操作无效");
      const body = parsed.data;
      const job = await one<Job>(
        tx,
        sql`select *,expires_at>clock_timestamp() live from app_data_jobs where app_id=${app} and id=${id} for update`,
      );
      ensure(job.actor === user.id || canApply);
      valid(job.plan_digest === body.planDigest, "PLAN_STALE");
      const read = () => one(tx, sql`select ${summary} from app_data_jobs where id=${id}`);
      if (
        (body.action === "accept" && ["approved", "applied"].includes(job.state)) ||
        (body.action === "review" && job.state === "review") ||
        (body.action === "cancel" && job.state === "cancelled")
      )
        return read();
      valid(job.live && job.candidate, "PLAN_EXPIRED");
      if (body.action === "cancel") {
        valid(["planned", "review", "approved"].includes(job.state), "DATA_ALREADY_OPEN");
        await tx.execute(
          sql`update app_data_jobs set state='cancelled',candidate=null where id=${id}`,
        );
        if (h.review === id)
          await tx.execute(
            sql`update app_data_heads set review=null,epoch=epoch+1 where app_id=${app}`,
          );
      } else {
        ensure(canApply && job.actor === user.id);
        const report = job.report as { contentHash: string; ownerProof: string | null };
        valid(
          h.revision === job.base_revision && releases.some((v) => v.digest === job.target_digest),
          "PLAN_STALE",
        );
        verifyCandidate(config, app, job);
        if (report.ownerProof)
          valid(
            report.ownerProof ===
              planHash([...(await bindings(tx, app, instance, job.contract.sourceNamespace))]),
            "OWNER_UNBOUND",
          );
        if (body.action === "review") {
          valid(!h.review && job.state === "planned", "PLAN_STALE");
          await tx.execute(
            sql`update app_data_heads set review=${id},epoch=epoch+1 where app_id=${app}`,
          );
          await tx.execute(
            sql`update app_data_jobs set state='review',expires_at=least(expires_at,clock_timestamp()+${limits.reviewMinutes}::int*interval '1 minute') where id=${id}`,
          );
        } else {
          valid(job.state === "review" && h.review === id, "READ_ONLY_REVIEW");
          if (job.target_digest === h.package_digest) await ready(tx, app, job);
          else await tx.execute(sql`update app_data_jobs set state='approved' where id=${id}`);
        }
      }
      await audit(tx, id, user.id, body.action, body.reason);
      return read();
    });
    c.header("Cache-Control", "no-store");
    return ok(c, result);
  });
  return r;
}
