import { gzipSync } from "node:zlib";
import {
  type CatalogTier1Item,
  type CatalogTrust,
  type CatalogWatermark,
  type PackageTier2Payload,
  PackageTier2Schema,
  PluginAppSlugSchema,
  canonicalJcs,
  computeCommandsPolicyHash,
  computeNetPolicyHash,
  computePermissionsPolicyHash,
  parseEnvelope,
  verifyCatalog,
  verifyPackage,
} from "@daydream/contracts";
import { sql } from "drizzle-orm";
import { type Db, type Tx, ensure, one, rows } from "../forgejo/common.js";
import { gateRelease } from "../miniapps/generations.js";
import type { Coordinator, ImportProof } from "./coordinator.js";
import { type Destination, Downloader } from "./download.js";
import { unpack } from "./pack.js";
import { hash } from "./producer.js";

export type Source = Destination & { id: string; trust: CatalogTrust; repository?: string };
type Evidence = {
  id: string;
  source_id: string;
  upstream_id: string;
  upstream_origin: string;
  upstream_instance_id: string;
  upstream_source_id: string;
  upstream_uuid: string;
  tier1: Buffer;
  tier2: Buffer;
  user_id: string;
  blob_id: string;
  state: string;
};
function selectUpstream(items: CatalogTier1Item[], id: string, source?: string) {
  const matches = items.filter(
    (item) =>
      item.immutableUpstreamAppId === id && (source === undefined || item.sourceId === source),
  );
  ensure(matches.length === 1);
  return matches[0]!;
}

// A subscription can itself aggregate multiple catalogs. Keep the direct source
// namespace and give each delegated source a distinct, bounded local token.
function namespace(id: string, source: string) {
  return source === "self" ? id : `src:${hash(canonicalJcs([id, source]))}`;
}
async function existing(db: Db, instance: string, policy: Source, from: CatalogTier1Item) {
  const [old] = await rows<
    Pick<
      Evidence,
      "upstream_origin" | "upstream_instance_id" | "upstream_source_id" | "upstream_uuid"
    > & { item: CatalogTier1Item; tier2_envelope_utf8: Buffer | null }
  >(
    db,
    sql`select p.item,p.tier2_envelope_utf8,s.upstream_origin,s.upstream_instance_id,s.upstream_source_id,s.upstream_uuid
      from catalog_packages p join app_identities a using(instance_id,local_app_uuid)
      join source_imports s on s.instance_id=p.instance_id and s.id=p.import_id
      where p.instance_id=${instance} and a.trusted_source_id=${namespace(policy.id, from.sourceId)}
        and a.immutable_upstream_app_id=${from.immutableUpstreamAppId} and p.active`,
  );
  if (!old) return undefined;
  ensure(
    old.upstream_origin === policy.origin &&
      old.upstream_instance_id === policy.trust.instanceId &&
      old.upstream_source_id === from.sourceId &&
      old.upstream_uuid === from.localAppUuid,
  );
  const envelope = old.tier2_envelope_utf8;
  ensure(envelope);
  const manifest = PackageTier2Schema.parse(
    parseEnvelope<PackageTier2Payload>(envelope, 65536).payload,
  );
  return { ...old, manifest };
}
async function previous(db: Db, instance: string, source: string) {
  const [last] = await rows<CatalogWatermark>(
    db,
    sql`select highest_catalog_sequence::float8 as "highestCatalogSequence",tier1_raw_envelope_sha256 as "tier1RawEnvelopeSha256",payload_sha256 as "payloadSha256", revoked_kids as "revokedKids",anchor,verification_keys as "verificationKeys" from trusted_source_watermarks where instance_id=${instance} and source_id=${source}`,
  );
  return last;
}
async function admin(tx: Tx, instance: string, id: string) {
  await one(
    tx,
    sql`select id from users where instance_id=${instance} and id=${id} and status='active' and role='admin' for share`,
  );
}
export class Subscriptions {
  constructor(
    readonly co: Coordinator,
    readonly sources: Source[],
  ) {}
  get instance() {
    return this.co.client.config.instanceId;
  }
  source(id: string) {
    const selected = this.sources.filter((s) => s.id === id);
    ensure(selected.length === 1 && id !== "self" && /^[a-z0-9][a-z0-9_.-]{0,63}$/.test(id));
    return selected[0]!;
  }
  async sync(id: string, upstreamId: string, user: string, upstreamSourceId?: string) {
    const source = this.source(id);
    const fetcher = new Downloader(source);
    const path = "/api/v1/catalog";
    const raw = await fetcher.read(path, 262144);
    const { catalog, packageTrust } = await verifyCatalog(
      raw,
      source.trust,
      await previous(this.co.db, this.instance, id),
    );
    const item = selectUpstream(catalog.items, upstreamId, upstreamSourceId);
    await existing(this.co.db, this.instance, source, item);
    const base = `${path}/packages/${item.localAppUuid}/${item.packageManifestDigest}`;
    const signed = await fetcher.read(base, item.packageManifestSize);
    const manifest = await verifyPackage(signed, packageTrust, catalog, item);
    const assets = [];
    for (const asset of manifest.assets) {
      const b = await fetcher.read(`${base}/assets/${asset.sha256}`, asset.size);
      ensure(asset.size === b.length && hash(b) === asset.sha256);
      assets.push(b);
    }
    const data = gzipSync(
      Buffer.concat([Buffer.from(`${JSON.stringify({ item, manifest })}\n`), ...assets]),
    );
    unpack(data);
    const request = new Request("https://quarantine.invalid", {
      method: "POST",
      body: new Uint8Array(data),
    });
    const result = await this.co.store.ingest(request, this.instance, user, async (tx, uuid) => {
      const old = await existing(tx, this.instance, source, item);
      await tx.execute(
        sql`insert into source_imports(id,instance_id,source_id,upstream_id,upstream_origin,upstream_instance_id,upstream_source_id,upstream_uuid,tier1,tier2,user_id,blob_id,state)
          values(${uuid},${this.instance},${id},${upstreamId},${source.origin},${catalog.instanceId},${item.sourceId},${item.localAppUuid},${raw},${signed},${user},${uuid},'PENDING')`,
      );
      const canUpdate =
        old && (await sameScope(old, { item, manifest })) && old.item.slug === item.slug;
      return { id: uuid, canUpdate };
    });
    if (result.canUpdate) return this.publish(result.id);
    return { id: result.id, state: "PENDING", item };
  }
  async reject(id: string, user: string) {
    return this.co.db.transaction(async (tx) => {
      await admin(tx, this.instance, user);
      return one(
        tx,
        sql`update source_imports set state='REJECTED',approved_by=${user} where id=${id} and instance_id=${this.instance} and state='PENDING' returning id,state`,
      );
    });
  }
  async publish(id: string, reviewer?: string, alias?: string) {
    const { co, instance } = this;
    return co.db.transaction(async (tx) => {
      const evidence = await one<Evidence>(
        tx,
        sql`select * from source_imports where instance_id=${instance} and id=${id} and state='PENDING' for update`,
      );
      const { source_id: subscription, upstream_id: upstream } = evidence;
      const policy = this.source(subscription);
      ensure(
        policy.origin === evidence.upstream_origin &&
          policy.trust.instanceId === evidence.upstream_instance_id,
      );
      const local = await one<{ seq: string; revoked: string[]; org: string }>(
        tx,
        sql`select highest_catalog_sequence::text seq,revoked_kids revoked,immutable_package_org_id::text org from catalog_instance_state join instances using(instance_id) where instance_id=${instance} for update of catalog_instance_state`,
      );
      const last = await previous(tx, instance, subscription);
      const { catalog, watermark, packageTrust } = await verifyCatalog(
        evidence.tier1,
        policy.trust,
        last,
      );
      const from = selectUpstream(catalog.items, upstream, evidence.upstream_source_id);
      ensure(from.localAppUuid === evidence.upstream_uuid);
      const sourceId = namespace(subscription, from.sourceId);
      const signed = await verifyPackage(evidence.tier2, packageTrust, catalog, from);
      const pack = await co.store.read(instance, evidence.user_id, evidence.blob_id);
      ensure(
        canonicalJcs(pack.manifest) === canonicalJcs(signed) &&
          canonicalJcs(pack.item) === canonicalJcs(from),
      );
      const old = await existing(tx, instance, policy, from);
      if (reviewer) await admin(tx, instance, reviewer);
      else
        ensure(
          old &&
            (await sameScope(old, { item: from, manifest: signed })) &&
            old.item.slug === from.slug &&
            !alias,
        );
      const slug = PluginAppSlugSchema.parse(alias ?? old?.item.slug ?? from.slug);
      let uuid = old?.item.localAppUuid;
      if (!uuid) {
        const identity = await one<{ uuid: string }>(
          tx,
          sql`insert into app_identities(instance_id,app_slug,trusted_source_id,immutable_upstream_app_id) values(${instance},${slug},${sourceId},${upstream}) returning local_app_uuid uuid`,
        );
        uuid = identity.uuid;
        await tx.execute(sql`insert into app_partition_keys values(${slug},${uuid})`);
      } else ensure(old?.item.slug === slug);
      const conflict = await rows(
        tx,
        sql`select 1 from catalog_packages where instance_id=${instance} and local_app_uuid=${uuid} and version=${from.version}`,
      );
      ensure(conflict.length === 0);
      const kid = co.signer.pin.kid;
      ensure(!local.revoked.includes(kid));
      const manifest = { ...signed, instanceId: instance, localAppUuid: uuid, sourceId, kid };
      const proof: ImportProof = {
        event: "catalog_import",
        instance_id: instance,
        source_id: sourceId,
        upstream_id: upstream,
        envelope_sha256: hash(evidence.tier1),
        import_id: id,
        local_app_uuid: uuid,
        version: from.version,
        artifact_sha256_map: pack.map,
        total_bytes: pack.total,
      };
      const tier2 = await co.signer.sign("tier2", proof, manifest);
      const item = {
        ...from,
        localAppUuid: uuid,
        slug,
        sourceId,
        packageManifestDigest: hash(tier2),
        packageManifestSize: tier2.length,
      };
      const current = await rows<{ item: CatalogTier1Item }>(
        tx,
        sql`select item from catalog_packages where instance_id=${instance} and active and local_app_uuid<>${uuid} order by local_app_uuid`,
      );
      const seq = Number(BigInt(local.seq) + 1n);
      const now = Date.now();
      const tier1 = await co.signer.sign("tier1", proof, {
        instanceId: instance,
        kid,
        catalogSequence: seq,
        issuedAt: new Date(now).toISOString(),
        expiresAt: new Date(now + 604800000).toISOString(),
        revokedKids: local.revoked,
        items: [...current.map((r) => r.item), item],
      });
      // Upstream packages may never submit data or authorize local imports.
      ensure(await gateRelease(tx, instance, uuid, item.packageManifestDigest, signed.data));
      await co.publishObject(local.org, slug, item.version, item.packageManifestDigest, tier2);
      await verifyCatalog(evidence.tier1, policy.trust, last);
      await tx.execute(
        sql`update catalog_packages set active=false where instance_id=${instance} and local_app_uuid=${uuid}`,
      );
      await tx.execute(
        sql`insert into catalog_packages(instance_id,local_app_uuid,version,import_id,item,tier2_envelope_utf8,catalog_sequence) values(${instance},${uuid},${item.version},${id},${JSON.stringify(item)},${tier2},${seq})`,
      );
      await tx.execute(
        sql`update catalog_instance_state set highest_catalog_sequence=${seq},tier1_envelope_utf8=${tier1} where instance_id=${instance}`,
      );
      await tx.execute(
        sql`update source_imports set state='PUBLISHED',approved_by=${reviewer ?? null} where id=${id}`,
      );
      await tx.execute(sql`insert into trusted_source_watermarks(instance_id,source_id,highest_catalog_sequence,tier1_raw_envelope_sha256,payload_sha256,revoked_kids,anchor,verification_keys)
      values(${instance},${subscription},${watermark.highestCatalogSequence},${watermark.tier1RawEnvelopeSha256},${watermark.payloadSha256},${JSON.stringify(watermark.revokedKids)},${JSON.stringify(watermark.anchor)},${JSON.stringify(watermark.verificationKeys)})
      on conflict(instance_id,source_id) do update set highest_catalog_sequence=excluded.highest_catalog_sequence,tier1_raw_envelope_sha256=excluded.tier1_raw_envelope_sha256,payload_sha256=excluded.payload_sha256,revoked_kids=excluded.revoked_kids,anchor=excluded.anchor,verification_keys=excluded.verification_keys`);
      return { id, state: "PUBLISHED", item };
    });
  }
}
function wasmDigests(manifest: PackageTier2Payload): Record<string, string> {
  return Object.fromEntries(
    manifest.assets
      .filter((asset) => asset.kind === "wasm")
      .map((asset) => [asset.path, asset.sha256]),
  );
}
async function sameScope(
  before: { item: CatalogTier1Item; manifest: PackageTier2Payload },
  next: { item: CatalogTier1Item; manifest: PackageTier2Payload },
) {
  if (
    before.item.wasiVersion !== next.item.wasiVersion ||
    !next.item.capabilities.required.every((c) => before.item.capabilities.required.includes(c)) ||
    !next.item.capabilities.optional.every((c) =>
      [...before.item.capabilities.required, ...before.item.capabilities.optional].includes(c),
    )
  )
    return false;
  if (before.manifest.sdkRange !== next.manifest.sdkRange) return false;
  const beforePermissions = await computePermissionsPolicyHash(
    before.manifest.permissions,
    wasmDigests(before.manifest),
  );
  const nextPermissions = await computePermissionsPolicyHash(
    next.manifest.permissions,
    wasmDigests(next.manifest),
  );
  if (beforePermissions !== nextPermissions) return false;
  const beforeNet = before.manifest.permissions.net;
  const nextNet = next.manifest.permissions.net;
  if (Boolean(beforeNet) !== Boolean(nextNet)) return false;
  if (
    beforeNet &&
    nextNet &&
    (await computeNetPolicyHash(beforeNet)) !== (await computeNetPolicyHash(nextNet))
  )
    return false;
  const beforeCommands = before.manifest.permissions.commands;
  const nextCommands = next.manifest.permissions.commands;
  if (Boolean(beforeCommands) !== Boolean(nextCommands)) return false;
  if (beforeCommands && nextCommands) {
    const beforeHash = await computeCommandsPolicyHash(
      beforeCommands,
      wasmDigests(before.manifest),
    );
    const nextHash = await computeCommandsPolicyHash(nextCommands, wasmDigests(next.manifest));
    if (beforeHash !== nextHash) return false;
  }
  return true;
}
