import { createCipheriv, createDecipheriv, createHmac, randomBytes, randomUUID } from "node:crypto";
import {
  type BusinessRow,
  DataListArgs,
  DataPutArgs,
  type ManagedData,
  canonicalJcs,
  parseWireJson,
} from "@daydream/contracts";
import { sql } from "drizzle-orm";
import { z } from "zod";
import { dataPolicy } from "../../config.js";
import { AppException, ok } from "../../lib/http.js";
import { createOpenApiRouter } from "../../lib/openapi.js";
import { formal } from "../../lib/scope.js";
import { requireAuthUser } from "../../middlewares/auth-guard.js";
import { type Tx, ensure, one, rows } from "../forgejo/common.js";
import { reconcile, valid } from "./transform.js";

export type Head = {
  contract: ManagedData | null;
  epoch: number;
  revision: string;
  review: string | null;
  generation: string | null;
  content: string | null;
  package_digest: string | null;
};
export type Job = {
  id: string;
  actor: string;
  contract: ManagedData;
  target_digest: string;
  state: string;
  report: object;
  plan_digest: string;
  candidate: string | null;
  base_revision: string;
  live: boolean;
};
export async function locked(tx: Tx, instance: string, id: string) {
  await tx.execute(
    sql`insert into app_data_heads(instance_id,app_id) values(${instance},${id}) on conflict do nothing`,
  );
  const h = await one<Head>(
    tx,
    sql`select * from app_data_heads where instance_id=${instance} and app_id=${id} for update`,
  );
  const expired = await rows<{ id: string }>(
    tx,
    sql`update app_data_jobs set candidate=null,state='expired' where app_id=${id} and state in ('planned','review','approved') and expires_at<=clock_timestamp() returning id`,
  );
  if (expired.some((r) => r.id === h.review)) {
    await tx.execute(sql`update app_data_heads set review=null,epoch=epoch+1 where app_id=${id}`);
    h.review = null;
    h.epoch++;
  }
  return h;
}
export function vault(secret: string, instance: string, id: string) {
  const key = createHmac("sha256", secret)
    .update(`daydream:business:v1:${instance}:${id}`)
    .digest();
  return {
    seal(data: BusinessRow[]) {
      const iv = randomBytes(12);
      const c = createCipheriv("aes-256-gcm", key, iv);
      return Buffer.concat([
        iv,
        c.update(JSON.stringify(data)),
        c.final(),
        c.getAuthTag(),
      ]).toString("base64");
    },
    open(raw: string | null): BusinessRow[] {
      if (!raw) return [];
      const b = Buffer.from(raw, "base64");
      const d = createDecipheriv("aes-256-gcm", key, b.subarray(0, 12));
      d.setAuthTag(b.subarray(-16));
      return JSON.parse(Buffer.concat([d.update(b.subarray(12, -16)), d.final()]).toString("utf8"));
    },
  };
}
export async function ready(tx: Tx, app: string, job: Job) {
  const updated = await rows(
    tx,
    sql`update app_data_heads set generation=${job.id},content=${job.candidate},contract=${JSON.stringify(job.contract)},package_digest=${job.target_digest},
 epoch=epoch+1,revision=revision+1,review=null,updated_at=clock_timestamp() where app_id=${app} and revision=${job.base_revision} and review=${job.id} returning app_id`,
  );
  valid(updated.length === 1 && job.candidate, "PLAN_STALE");
  valid(
    (
      await rows(
        tx,
        sql`update app_data_jobs set candidate=null,state='applied' where id=${job.id} and state in ('review','approved') and expires_at>clock_timestamp() returning id`,
      )
    ).length,
    "PLAN_EXPIRED",
  );
  await tx.execute(
    sql`insert into app_data_audit(job_id,actor,action,reason)values(${job.id},${job.actor},'applied','atomic activation')`,
  );
}

// Called in the catalog transaction. A pending release stays private until
// the exact frozen package and its candidate have been accepted together.
export async function gateRelease(
  tx: Tx,
  instance: string,
  id: string,
  digest: string,
  contract: ManagedData | undefined,
  approve?: (user: string, job: Job) => Promise<void>,
) {
  const [existing] = await rows(tx, sql`select 1 from app_data_heads where app_id=${id}`);
  if (!existing && !contract) return true;
  const h = await locked(tx, instance, id);
  if (!h.contract && !contract) return true;
  valid(contract, "CONTRACT_REMOVED");
  if (!h.review && h.contract && canonicalJcs(h.contract) === canonicalJcs(contract)) {
    await tx.execute(
      sql`update app_data_heads set package_digest=${digest},epoch=epoch+1,revision=revision+1 where app_id=${id}`,
    );
    return true;
  }
  if (!h.review || !approve) return false;
  const [job] = await rows<Job>(
    tx,
    sql`select * from app_data_jobs where id=${h.review} and app_id=${id} and state='approved' and target_digest=${digest} and expires_at>clock_timestamp() for update`,
  );
  if (!job) return false;
  valid(canonicalJcs(job.contract) === canonicalJcs(contract), "HISTORY_CHANGED");
  await approve(job.actor, job);
  await ready(tx, id, job);
  return true;
}
export function parseInput(raw: string) {
  try {
    return parseWireJson(raw);
  } catch {
    throw new AppException("VALIDATION_FAILED", "文件格式无效，请检查重复键、整数范围与嵌套深度");
  }
}
export function managedRuntime() {
  const r = createOpenApiRouter();
  r.post("/storage/:slug/managed", async (c) => {
    const user = requireAuthUser(c);
    const config = c.get("config");
    const slug = c.req.param("slug");
    formal(c, slug);
    const envelope = z
      .object({
        op: z.enum(["data.list", "data.put"]),
        appId: z.string().uuid(),
        packageDigest: z.string().regex(/^[a-f0-9]{64}$/),
        args: z.unknown(),
      })
      .strict()
      .parse(parseInput(await c.req.text()));
    const { appId: id, packageDigest: digest } = envelope;
    const instance = config.instanceId;
    const store = vault(config.authSecret, instance, id);
    const limits = dataPolicy(config);
    const db = c.get("db");
    const view = ({ id, key, revision, value }: BusinessRow) => ({ id, key, revision, value });
    if (envelope.op === "data.list") {
      const { entity, epoch, after, limit: size = 20 } = DataListArgs.parse(envelope.args);
      const validPkg = await rows(
        db,
        sql`select 1 from app_identities a join app_partition_keys p using(local_app_uuid)
   join catalog_packages t using(instance_id,local_app_uuid) where instance_id=${instance} and local_app_uuid=${id} and a.app_slug=${slug} and p.slug=${slug} and t.active and t.item->>'packageManifestDigest'=${digest}`,
      );
      ensure(validPkg.length);
      let [h] = await rows<Head>(
        db,
        sql`select * from app_data_heads where instance_id=${instance} and app_id=${id}`,
      );
      // Only take the exclusive row lock when an active review has actually
      // expired and needs atomic cleanup; normal reads remain completely lock-free.
      if (h?.review) {
        const staleReview = await rows<{ id: string }>(
          db,
          sql`select id from app_data_jobs where id=${h.review} and app_id=${id} and state in ('planned','review','approved') and expires_at<=clock_timestamp()`,
        );
        if (staleReview.length > 0) {
          h = await db.transaction((tx) => locked(tx, instance, id));
        }
      }
      valid(h?.contract && h.package_digest === digest, "DATA_EPOCH_STALE");
      const current = h.contract.versions.at(-1);
      valid(current, "HISTORY_GAP");
      valid((!after || epoch !== undefined) && (!epoch || h.epoch === epoch), "DATA_EPOCH_STALE");
      valid(
        current.entities.some((e) => e.name === entity),
        "ENTITY_UNKNOWN",
      );
      const data = store.open(h.content);
      const visible = data
        .filter(
          (row) =>
            row.entity === entity &&
            !row.retired &&
            (!row.owner || row.owner === user.id) &&
            (!after || row.key > after),
        )
        .sort((a, b) => (a.key < b.key ? -1 : 1));
      return ok(c, {
        epoch: h.epoch,
        schemaVersion: current.version,
        items: visible.slice(0, size).map(view),
        more: visible.length > size,
      });
    }
    const result = await db.transaction(async (tx) => {
      ensure(
        (
          await rows(
            tx,
            sql`select 1 from app_identities a join app_partition_keys p using(local_app_uuid)
   join catalog_packages t using(instance_id,local_app_uuid) where instance_id=${instance} and local_app_uuid=${id} and a.app_slug=${slug} and p.slug=${slug} and t.active and t.item->>'packageManifestDigest'=${digest}`,
          )
        ).length,
      );
      const h = await locked(tx, instance, id);
      valid(h.contract && h.package_digest === digest, "DATA_EPOCH_STALE");
      const current = h.contract.versions.at(-1);
      valid(current, "HISTORY_GAP");
      const data = store.open(h.content);
      const { entity, key, value, epoch, expectedRevision } = DataPutArgs.parse(envelope.args);
      ensure(current.entities.some((e) => e.name === entity && e.access === "private"));
      valid(!h.review && epoch === h.epoch, "DATA_EPOCH_STALE");
      c.get("limits").storageWriteLimiter.consume(user.id);
      const old = data.find(
        (row) => row.entity === entity && row.key === key && row.owner === user.id,
      );
      valid((old?.revision ?? 0) === expectedRevision, "RECORD_CONFLICT");
      const entry: BusinessRow = old ?? {
        id: randomUUID(),
        entity,
        key,
        owner: user.id,
        value,
        revision: 0,
        sourceVersion: 0,
        retired: false,
      };
      if (!old) data.push(entry);
      entry.revision++;
      entry.value = value;
      reconcile(current, data, limits.maxRows);
      valid(Buffer.byteLength(JSON.stringify(data)) <= limits.maxBytes, "QUOTA_EXCEEDED");
      await tx.execute(
        sql`update app_data_heads set revision=revision+1,content=${store.seal(data)},updated_at=clock_timestamp() where app_id=${id}`,
      );
      return view(entry);
    });
    return ok(c, result);
  });
  return r;
}
