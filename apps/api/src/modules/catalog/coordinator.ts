import { readFile } from "node:fs/promises";
import {
  type CatalogRootKeyPin,
  type CatalogTier1Item,
  type CatalogTier1Payload,
  CatalogTier1Schema,
  type PackageTier2Payload,
  PackageTier2Schema,
  type ProvenanceAttestationPayload,
  canonicalJcs,
  parseEnvelope,
  verifySignature,
} from "@daydream/contracts";
import { sql } from "drizzle-orm";
import type { AppDatabase } from "../../db/index.js";
import { principal } from "../forgejo/access.js";
import type { ForgeClient } from "../forgejo/client.js";
import {
  AuthorizationInvalidated,
  type Db,
  type Tx,
  bounded,
  ensure,
  noBrowser,
  one,
  requireCurrent,
  rows,
} from "../forgejo/common.js";
import { gateRelease } from "../miniapps/generations.js";
import { bindings, canRelease, planHash } from "../miniapps/jobs.js";
import { type PackageStorage, unpackAsync } from "./pack.js";
import { actionsIdentity, bindProducer, hash, outcome } from "./producer.js";
export type ImportProof = {
  event: "catalog_import";
  instance_id: string;
  source_id: string;
  upstream_id: string;
  envelope_sha256: string;
  import_id: string;
  version: string;
  local_app_uuid: string;
  artifact_sha256_map: Record<string, string>;
  total_bytes: number;
};
export class SigningService {
  constructor(
    readonly base: string,
    readonly token: string,
    readonly pin: CatalogRootKeyPin,
  ) {
    ensure(token.length >= 32);
  }
  async sign(
    kind: "tier1" | "tier2",
    proof: ProvenanceAttestationPayload | ImportProof,
    payload: CatalogTier1Payload | PackageTier2Payload,
  ) {
    const first = kind === "tier1";
    const limit = first ? 262144 : 65536;
    const control = canonicalJcs(proof);
    const content = canonicalJcs((first ? CatalogTier1Schema : PackageTier2Schema).parse(payload));
    ensure(
      Buffer.byteLength(control) <= 65536 &&
        Buffer.byteLength(content) <= limit &&
        payload.kid === this.pin.kid,
    );
    const body = Buffer.from(`${control}\n${content}`);
    ensure(body.length <= 524288);
    const raw = await bounded(
      await fetch(`${this.base}/sign/${kind}`, {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(5000),
        headers: { Authorization: `Bearer ${this.token}` },
        body,
      }),
      limit,
    );
    const wire = parseEnvelope(raw, limit);
    await verifySignature(kind, wire, this.pin);
    ensure(canonicalJcs(wire.payload) === content);
    return raw;
  }
}
type Draft = Omit<ProvenanceAttestationPayload, "run_id" | "run_attempt"> & {
  id: string;
  user_id: string;
  actor_epoch: string;
  bound_run_id: string;
  bound_attempt: string;
  bound_task_id: string;
  bound_job_id: string;
  bound_index_in_repo: string;
  state: string;
  item: CatalogTier1Item;
  manifest: PackageTier2Payload;
  blob_id: string;
  frozen_tier2_envelope_utf8: Buffer | null;
  package_manifest_digest: string | null;
  package_manifest_size: number | null;
};
function attestation(d: Draft): ProvenanceAttestationPayload {
  const {
    instance_id,
    immutable_repo_id,
    immutable_actor_id,
    event,
    full_ref,
    resolved_commit_sha,
    trusted_workflow_digest,
    base_image_digest,
    artifact_sha256_map,
    total_bytes,
  } = d;
  return {
    instance_id,
    immutable_repo_id,
    immutable_actor_id,
    event,
    full_ref,
    resolved_commit_sha,
    trusted_workflow_digest,
    base_image_digest,
    run_id: d.bound_run_id,
    run_attempt: Number(d.bound_attempt),
    artifact_sha256_map,
    total_bytes,
  };
}
export type PublishObject = (
  orgId: string,
  repo: string,
  version: string,
  digest: string,
  bytes: Buffer,
) => Promise<void>;
export class Coordinator {
  constructor(
    readonly db: AppDatabase,
    readonly client: ForgeClient,
    readonly store: PackageStorage,
    readonly signer: SigningService,
    readonly publishObject: PublishObject,
    private readonly validateData?: (
      app: string,
      job: import("../miniapps/generations.js").Job,
    ) => void,
  ) {}
  async stage(req: Request) {
    const config = this.client.config;
    const jwt = await actionsIdentity(
      config.gitOrigin,
      req.headers.get("authorization")?.match(/^Bearer (.+)$/)?.[1] ?? "",
      config.internalOrigin,
    );
    const actor = await this.client.user(jwt.actor);
    const binding = await one<{
      user_id: string;
      immutable_repo_id: string;
      local_app_uuid: string;
      slug: string;
    }>(
      this.db,
      sql`select p.user_id,r.immutable_repo_id::text,r.local_app_uuid,r.slug from forge_principals p join forge_repositories r using(instance_id) where p.instance_id=${config.instanceId} and p.forge_id=${actor.id} and r.slug=${jwt.repository.split("/")[1]}`,
    );
    const repo = await this.client.repository(binding.immutable_repo_id);
    ensure(`${repo.owner}/${repo.name}` === jwt.repository);
    const before = await principal(this.db, config.instanceId, binding.user_id);
    ensure(before.actorId === actor.id && (await this.client.can(before, repo, true)));
    return this.store.ingest(
      req,
      config.instanceId,
      before.userId,
      async (tx, id, _digest, path, size) => {
        ensure(size <= 4194304);
        const { item, manifest, map, total } = await unpackAsync(await readFile(path));
        ensure(
          manifest.kid === this.signer.pin.kid &&
            manifest.instanceId === config.instanceId &&
            manifest.sourceId === "self" &&
            manifest.sourceCommitSha === jwt.sha &&
            item.immutableUpstreamAppId === repo.id &&
            item.slug === binding.slug &&
            manifest.localAppUuid === binding.local_app_uuid &&
            jwt.ref === `refs/tags/v${manifest.version}`,
        );
        await this.client.source(repo, jwt.ref, jwt.sha);
        const tasks = await this.client.tasks(repo);
        const run = await this.client.run(repo, jwt.run_id);
        ensure(
          run.index_in_repo === jwt.run_number &&
            run.commit_sha === jwt.sha &&
            run.trigger_user.id === actor.id,
        );
        const current = await principal(tx, config.instanceId, before.userId, "", true);
        ensure(
          current.epoch === before.epoch &&
            current.actorId === actor.id &&
            (await this.client.can(current, repo, true)),
        );
        const b = bindProducer(
          { ...jwt, repository_id: repo.id },
          run,
          await this.client.jobs(),
          tasks,
        );
        ensure(BigInt(jwt.exp) > BigInt(Math.floor(Date.now() / 1000)));
        await tx.execute(sql`insert into provenance_drafts
 (id,instance_id,immutable_repo_id,immutable_actor_id,user_id,actor_epoch,event,full_ref,resolved_commit_sha,trusted_workflow_digest,base_image_digest,
 bound_run_id,bound_index_in_repo,bound_job_id,bound_task_id,bound_attempt,artifact_sha256_map,total_bytes,item,manifest,blob_id,state)
 values(${id},${config.instanceId},${repo.id},${actor.id},${current.userId},${current.epoch},'protected_tag',${jwt.ref},${jwt.sha},${config.workflowDigest},${config.builderDigest},
 ${b.bound_run_id},${b.bound_index_in_repo},${b.bound_job_id},${b.bound_task_id},${b.bound_attempt},${JSON.stringify(map)},${total},${JSON.stringify(item)},${JSON.stringify(manifest)},${id},'STAGED_AWAITING_RUN_SUCCESS')`);
        return { id, state: "STAGED_AWAITING_RUN_SUCCESS" };
      },
    );
  }
  async buildContext(req: Request) {
    noBrowser(req);
    const config = this.client.config;
    const jwt = await actionsIdentity(
      config.gitOrigin,
      req.headers.get("authorization")?.match(/^Bearer (.+)$/)?.[1] ?? "",
      config.internalOrigin,
    );
    const actor = await this.client.user(jwt.actor);
    const binding = await one<{
      user_id: string;
      immutable_repo_id: string;
      local_app_uuid: string;
      slug: string;
    }>(
      this.db,
      sql`select p.user_id,r.immutable_repo_id::text,r.local_app_uuid,r.slug from forge_principals p join forge_repositories r using(instance_id) where p.instance_id=${config.instanceId} and p.forge_id=${actor.id} and r.slug=${jwt.repository.split("/")[1]}`,
    );
    const repo = await this.client.repository(binding.immutable_repo_id);
    ensure(`${repo.owner}/${repo.name}` === jwt.repository);
    const before = await principal(this.db, config.instanceId, binding.user_id);
    ensure(before.actorId === actor.id && (await this.client.can(before, repo, true)));
    await this.client.source(repo, jwt.ref, jwt.sha);
    const tasks = await this.client.tasks(repo);
    const run = await this.client.run(repo, jwt.run_id);
    ensure(
      run.index_in_repo === jwt.run_number &&
        run.commit_sha === jwt.sha &&
        run.trigger_user.id === actor.id,
    );
    bindProducer({ ...jwt, repository_id: repo.id }, run, await this.client.jobs(), tasks);
    ensure(BigInt(jwt.exp) > BigInt(Math.floor(Date.now() / 1000)));
    return {
      instanceId: config.instanceId,
      kid: this.signer.pin.kid,
      sourceId: "self" as const,
      localAppUuid: binding.local_app_uuid,
      immutableRepoId: repo.id,
      slug: binding.slug,
      version: jwt.ref.slice(11),
      sourceCommitSha: jwt.sha,
      builderDigest: config.builderDigest,
    };
  }
  async stillAuthorized(db: Db, d: Draft, lock = false) {
    const who = await principal(db, d.instance_id, d.user_id, "", lock);
    requireCurrent(who.epoch === d.actor_epoch && who.actorId === d.immutable_actor_id);
    const repo = await this.client.repository(d.immutable_repo_id);
    requireCurrent(await this.client.can(who, repo, true));
    requireCurrent(
      d.trusted_workflow_digest === this.client.config.workflowDigest &&
        d.base_image_digest === this.client.config.builderDigest,
    );
    await this.client.source(repo, d.full_ref, d.resolved_commit_sha);
  }
  // Keep the draft lock while rolling back all provisional catalog writes.
  // Only positive evidence of invalidation ends a draft. Transport failures
  // roll back the transaction and retain any previously frozen envelope.
  private async advance(id: string, state: string, step: (tx: Tx, d: Draft) => Promise<void>) {
    await this.db.transaction(async (outer) => {
      const [draft] = await rows<Draft>(
        outer,
        sql`select * from provenance_drafts where id=${id} and instance_id=${this.client.config.instanceId} and state=${state} for update`,
      );
      if (!draft) return;
      try {
        await outer.transaction((tx) => step(tx, draft));
      } catch (error) {
        if (!(error instanceof AuthorizationInvalidated)) throw error;
        await outer.execute(
          sql`update provenance_drafts set state='REJECTED_AUTHZ_INVALIDATED' where id=${id} and state=${state}`,
        );
      }
    });
  }
  async consume(input: Draft) {
    await this.advance(input.id, "STAGED_AWAITING_RUN_SUCCESS", async (tx, d) => {
      await this.stillAuthorized(tx, d);
      const repo = await this.client.repository(d.immutable_repo_id);
      const task = (await this.client.tasks(repo)).find((t) => t.id === d.bound_task_id);
      const run = await this.client.run(repo, d.bound_run_id);
      const status = outcome(task, run);
      if (status === "WAIT") return;
      if (status === "CONSUMED_SIGNING") {
        ensure(
          run.commit_sha === d.resolved_commit_sha &&
            run.trigger_user.id === d.immutable_actor_id &&
            run.index_in_repo === d.bound_index_in_repo,
        );
        const pack = await this.store.read(d.instance_id, d.user_id, d.blob_id);
        ensure(
          pack.total === d.total_bytes &&
            canonicalJcs(pack.map) === canonicalJcs(d.artifact_sha256_map) &&
            canonicalJcs(pack.manifest) === canonicalJcs(d.manifest),
        );
        await this.stillAuthorized(tx, d, true);
      }
      await tx.execute(
        sql`update provenance_drafts set state=${status} where instance_id=${d.instance_id} and bound_run_id=${d.bound_run_id} and bound_attempt=${d.bound_attempt} and state='STAGED_AWAITING_RUN_SUCCESS'`,
      );
    });
  }
  async freeze(id: string) {
    await this.advance(id, "CONSUMED_SIGNING", async (tx, d) => {
      if (d.frozen_tier2_envelope_utf8) return;
      await this.stillAuthorized(tx, d);
      ensure(d.manifest.sourceCommitSha === d.resolved_commit_sha);
      const raw = await this.signer.sign("tier2", attestation(d), d.manifest);
      await this.stillAuthorized(tx, d, true);
      await tx.execute(
        sql`update provenance_drafts set frozen_tier2_envelope_utf8=${raw},package_manifest_digest=${hash(raw)},package_manifest_size=${raw.length} where id=${id} and state='CONSUMED_SIGNING' and frozen_tier2_envelope_utf8 is null`,
      );
    });
  }
  async publish(id: string) {
    await this.advance(id, "CONSUMED_SIGNING", async (tx, d) => {
      const raw = d.frozen_tier2_envelope_utf8;
      ensure(
        raw && d.package_manifest_digest === hash(raw) && d.package_manifest_size === raw.length,
      );
      const wire = parseEnvelope(raw, 65536);
      await verifySignature("tier2", wire, this.signer.pin);
      ensure(canonicalJcs(wire.payload) === canonicalJcs(d.manifest));
      const item = {
        ...d.item,
        packageManifestDigest: d.package_manifest_digest,
        packageManifestSize: d.package_manifest_size,
      };
      const { instance_id: instanceId } = d;
      const state = await one<{ seq: string; revoked: string[]; org: string }>(
        tx,
        sql`select highest_catalog_sequence::text seq,revoked_kids revoked,immutable_package_org_id::text org from catalog_instance_state join instances using(instance_id) where instance_id=${instanceId} for update of catalog_instance_state`,
      );
      const catalogSequence = Number(BigInt(state.seq) + 1n);
      ensure(Number.isSafeInteger(catalogSequence) && !state.revoked.includes(d.manifest.kid));
      const current = await rows<{ item: CatalogTier1Item }>(
        tx,
        sql`select item from catalog_packages where instance_id=${instanceId} and active and local_app_uuid<>${item.localAppUuid} order by local_app_uuid`,
      );
      const same = await rows(
        tx,
        sql`select 1 from catalog_packages where instance_id=${instanceId} and local_app_uuid=${item.localAppUuid} and version=${item.version}`,
      );
      if (same.length) {
        await tx.execute(sql`update provenance_drafts set state='REJECTED' where id=${id}`);
        return;
      }
      if (
        !(await gateRelease(
          tx,
          instanceId,
          item.localAppUuid,
          d.package_manifest_digest,
          d.manifest.data,
          async (actor, job) => {
            ensure(this.validateData);
            this.validateData(item.localAppUuid, job);
            const proof = (job.report as { ownerProof: string | null }).ownerProof;
            if (proof)
              ensure(
                proof ===
                  planHash([
                    ...(await bindings(
                      tx,
                      item.localAppUuid,
                      instanceId,
                      job.contract.sourceNamespace,
                    )),
                  ]),
              );
            ensure(await canRelease(tx, this.client, actor, d.immutable_repo_id));
          },
        ))
      )
        return;
      const now = Date.now();
      const payload: CatalogTier1Payload = {
        instanceId,
        catalogSequence,
        kid: this.signer.pin.kid,
        issuedAt: new Date(now).toISOString(),
        expiresAt: new Date(now + 7 * 86400000).toISOString(),
        revokedKids: state.revoked,
        items: [...current.map((r) => r.item), item],
      };
      await this.stillAuthorized(tx, d);
      const catalog = await this.signer.sign("tier1", attestation(d), payload);
      await this.stillAuthorized(tx, d);
      // Content-addressed private staging is idempotent. Only the atomic change
      // of the catalog pointer below makes the object visible to subscribers.
      await this.publishObject(state.org, item.slug, item.version, item.packageManifestDigest, raw);
      await tx.execute(
        sql`update catalog_packages set active=false where instance_id=${instanceId} and local_app_uuid=${item.localAppUuid}`,
      );
      await tx.execute(
        sql`insert into catalog_packages(instance_id,local_app_uuid,version,draft_id,item,tier2_envelope_utf8,catalog_sequence) values(${instanceId},${item.localAppUuid},${item.version},${id},${JSON.stringify(item)},${raw},${catalogSequence})`,
      );
      await tx.execute(
        sql`update catalog_instance_state set highest_catalog_sequence=${catalogSequence},tier1_envelope_utf8=${catalog} where instance_id=${instanceId}`,
      );
      await tx.execute(
        sql`update provenance_drafts set state='PUBLISHED' where id=${id} and state='CONSUMED_SIGNING'`,
      );
      await this.stillAuthorized(tx, d, true);
    });
  }
  async tick() {
    const list = await rows<Draft>(
      this.db,
      sql`select * from provenance_drafts where instance_id=${this.client.config.instanceId} and state in ('STAGED_AWAITING_RUN_SUCCESS','CONSUMED_SIGNING') order by bound_task_id`,
    );
    for (const d of list) {
      try {
        if (d.state === "STAGED_AWAITING_RUN_SUCCESS") await this.consume(d);
        await this.freeze(d.id);
        await this.publish(d.id);
      } catch {
        console.error("Catalog publication pending", d.id);
      }
    }
  }
}
