//! Offline leases, explicit cache entries and authored data have independent lifetimes.
import { type Program, verifyProgram } from "../../../../platform/sdk/src/program";
import {
  type Dict,
  type Profile,
  codeOf,
  dict,
  encode,
  ensure,
  hash,
  integer,
  isDict,
  now,
  str,
  unbase64url,
  utf8,
  uuid,
} from "./shared";
import type { Vault } from "./vault";

const invalid = "OFFLINE_INTEGRITY";
const expired = "OFFLINE_EXPIRED";
const missing = "NOT_INSTALLED";
const manifest = "downloads";
type LeaseClock = {
  verifiedAt: number;
  revision: number;
};
type Lease = Dict &
  LeaseClock & {
    validUntil: number | null;
    issue: string;
    proof: Dict;
    agreement: Dict;
  };
export type Bundle = Dict & { digest: string; result: Program; offline: Lease; epoch: number };
type Entry = { digest: string; epoch: number; resource: string; reply: Dict };
function hasLocalObjects(m: Program) {
  return m.resources.some(
    (r) => r.location === "local" && r.access === "owner" && r.id !== m.requirements.localState,
  );
}

export function capabilities(m: Program) {
  const values = ["open"];
  if (Object.values(m.layers).some((x) => x.role === "local")) values.push("localCompute");
  if (m.actions.some((x) => x.permission === "media.control")) values.push("mediaPlayback");
  if (m.requirements.localState || hasLocalObjects(m)) values.push("localState");
  if (
    m.resources.some(
      (r) =>
        r.access === "owner" &&
        (r.schema || (r.location === "cloud" && r.encrypted && r.kind === "database")),
    )
  )
    values.push("read", "write");
  else if (m.requirements.required.includes("content.read")) values.push("read");
  return values;
}

function hasClock(lease: unknown): lease is Dict & LeaseClock {
  return (
    isDict(lease) &&
    typeof lease.verifiedAt === "number" &&
    Number.isSafeInteger(lease.verifiedAt) &&
    lease.verifiedAt > 0 &&
    typeof lease.revision === "number" &&
    Number.isSafeInteger(lease.revision) &&
    lease.revision >= 0
  );
}

// The server timestamps validations in seconds. An older policy can arrive
// last even when its timestamp equals that of the stricter policy.
function older(next: LeaseClock, stored: LeaseClock) {
  return next.verifiedAt < stored.verifiedAt || next.revision < stored.revision;
}

export function fresh(bundle: Bundle, at = now()) {
  const lease = bundle.offline;
  ensure(hasClock(lease), invalid);
  const { verifiedAt } = lease;
  ensure(verifiedAt <= at + 30, expired);
  if (lease.validUntil === null)
    ensure(bundle.result.requirements.offline === "unlimited", expired);
  else
    ensure(
      Number.isSafeInteger(lease.validUntil) &&
        lease.validUntil > at &&
        lease.validUntil > verifiedAt,
      expired,
    );
  if (bundle.deadline != null) ensure(integer(bundle.deadline, 0) > at, "UPDATE_REQUIRED");
  ensure(bundle.state === "CURRENT" || bundle.state === "UPDATE_AVAILABLE", expired);
}

export async function verifyDownload(p: Profile, dream: string, bundle: Bundle) {
  try {
    uuid(dream);
    const { result: m, offline: lease, digest } = bundle;
    ensure(
      m.requirements.platforms.includes("web") &&
        ["verified", "unlimited"].includes(m.requirements.offline ?? ""),
    );
    integer(bundle.epoch);
    ensure(/^[a-f0-9]{64}$/.test(digest));
    await verifyProgram(m, digest);
    const { proof } = lease;
    const revision = str(proof.revision);
    const source = str(proof.source);
    ensure(!/[\r\n]/.test(revision + source));
    const message = ["ddh-program-v1", p.instance, dream, revision, source, digest].join("\n");
    const key = await crypto.subtle.importKey("raw", unbase64url(proof.key, 32), "Ed25519", false, [
      "verify",
    ]);
    ensure(
      await crypto.subtle.verify(
        "Ed25519",
        key,
        unbase64url(proof.signature, 64),
        utf8.encode(message),
      ),
    );
  } catch {
    throw Error(invalid);
  }
  const { agreement, issue } = bundle.offline;
  const legal = "DREAM_TERMS_REQUIRED";
  const snapshot = dict(agreement?.snapshot, legal);
  ensure(
    agreement.account === p.id &&
      dict(agreement.state, legal).accepted === true &&
      snapshot.instance === p.instance &&
      snapshot.scope === `${dream}@${bundle.digest}` &&
      typeof issue === "string" &&
      /^[a-f0-9]{64}$/.test(issue) &&
      snapshot.digest === issue,
    legal,
  );
}

function identity(dream: string, b: Bundle) {
  return {
    dream,
    digest: b.digest,
    version: b.result.version,
    sdk: 5,
    manifestVersion: 1,
    protocolVersion: 5,
    hostSdkVersion: b.hostSdkVersion,
    validationOnly: true,
  };
}
function snapshotAlive(reply: Dict, at = now()) {
  const c = reply.cache;
  if (!isDict(c)) return false;
  const { updatedAt: start, validUntil: end } = c;
  return (
    c.source === "hotel" &&
    typeof start === "number" &&
    typeof end === "number" &&
    Number.isSafeInteger(start) &&
    Number.isSafeInteger(end) &&
    start <= at + 30 &&
    end > at &&
    end > start &&
    end - start <= 3600
  );
}

export class Downloads {
  constructor(
    private readonly vault: Vault,
    private readonly account: Profile,
  ) {}
  async keys() {
    const values = (await this.vault.get<string[]>(manifest)) ?? [];
    ensure(Array.isArray(values) && values.length <= 32, invalid);
    return values.map(uuid);
  }
  private async inspect(dream: string) {
    uuid(dream);
    const data = await this.vault.get<Bundle>(`package:${dream}`);
    ensure(data, missing);
    await verifyDownload(this.account, dream, data);
    return data;
  }
  async read(dream: string) {
    const saved = await this.inspect(dream);
    fresh(saved);
    return saved;
  }
  async status(dream: string) {
    const hasSnapshot = !!(await this.vault.get(`snapshot:${uuid(dream)}`));
    try {
      const b = await this.read(dream);
      return {
        installed: true,
        digest: b.digest,
        verifiedAt: b.offline.verifiedAt,
        validUntil: b.offline.validUntil,
        hasSnapshot,
      };
    } catch (e) {
      return { installed: false, reason: codeOf(e, invalid), hasSnapshot };
    }
  }
  async download(data: Dict, response: Dict, guard: () => void) {
    const dream = uuid(data.dream);
    ensure(
      response.state === "CURRENT" &&
        dict(response.result).version === data.version &&
        data.download === true,
      invalid,
    );
    const bundle = {
      ...response,
      digest: str(data.digest),
      hostSdkVersion: str(data.hostSdkVersion),
    } as unknown as Bundle;
    await verifyDownload(this.account, dream, bundle);
    fresh(bundle);
    await this.vault.exclusive(manifest, async () => {
      const saved = await this.vault.get<Bundle>(`package:${dream}`);
      if (saved && hasClock(saved.offline)) ensure(!older(bundle.offline, saved.offline), expired);
      const keys = await this.keys();
      if (!keys.includes(dream)) {
        ensure(keys.length < 32, "OFFLINE_LIMIT");
        await this.vault.put(manifest, [...keys, dream], guard);
      }
      await this.clearSnapshot(dream);
      await this.vault.put(`package:${dream}`, bundle, guard);
    });
    return this.status(dream);
  }
  async discard(dream: string) {
    await this.vault.exclusive(manifest, async () => {
      await this.vault.remove(`package:${uuid(dream)}`);
      await this.clearSnapshot(dream);
      const keys = await this.keys();
      if (keys.includes(dream))
        await this.vault.put(
          manifest,
          keys.filter((id) => id !== dream),
        );
    });
    return { installed: false };
  }
  async probes() {
    const result: Dict[] = [];
    for (const dream of await this.keys()) {
      await this.clearSnapshot(dream);
      try {
        const bundle = await this.inspect(dream);
        result.push(identity(dream, bundle));
      } catch (e) {
        if (![missing, invalid, "DREAM_TERMS_REQUIRED"].includes(codeOf(e))) throw e;
        await this.discard(dream);
      }
    }
    return result;
  }
  async checked(data: Dict, reply: Dict) {
    if (!data.dream || !data.digest) return;
    const dream = uuid(data.dream);
    let discard = false;
    await this.vault.exclusive(manifest, async () => {
      const bundle = await this.vault.get<Bundle>(`package:${dream}`);
      if (!bundle || bundle.digest !== data.digest) return;
      const lease = reply.offline;
      if (
        bundle.epoch !== reply.epoch ||
        !hasClock(lease) ||
        !hasClock(bundle.offline) ||
        bundle.offline.issue !== lease.issue ||
        !(lease.validUntil === null
          ? bundle.result.requirements.offline === "unlimited"
          : typeof lease.validUntil === "number" &&
            Number.isSafeInteger(lease.validUntil) &&
            lease.validUntil > lease.verifiedAt) ||
        (reply.state !== "CURRENT" && reply.state !== "UPDATE_AVAILABLE")
      ) {
        discard = true;
        await this.vault.remove(`package:${dream}`);
        await this.clearSnapshot(dream);
        await this.vault.put(
          manifest,
          (await this.keys()).filter((id) => id !== dream),
        );
        return;
      }
      if (older(lease, bundle.offline)) return;
      for (const key of ["verifiedAt", "validUntil", "revision"]) bundle.offline[key] = lease[key];
      for (const key of ["state", "deadline", "target", "computeLimits", "vaultPolicy"])
        bundle[key] = reply[key];
      await this.vault.put(`package:${dream}`, bundle);
    });
    return !discard;
  }
  async catalog(query: Dict) {
    const ids = await this.keys();
    const filter = query.ids;
    if (filter !== undefined)
      ensure(Array.isArray(filter) && filter.length <= 48 && filter.every(uuid), "INVALID_INPUT");
    const limit = integer(query.limit ?? 24, 1, 48);
    const offset = integer(query.offset ?? 0);
    const results = [];
    for (const id of ids) {
      if (Array.isArray(filter) && !filter.includes(id)) continue;
      try {
        const b = await this.read(id);
        const {
          result: m,
          offline: { proof },
        } = b;
        const caps = capabilities(m);
        results.push({
          id,
          title: proof.title,
          slug: proof.slug,
          summary: proof.summary,
          category: proof.category,
          uses: 0,
          online: 0,
          rating: null,
          recommended: false,
          published: null,
          digest: b.digest,
          protocols: [5],
          version: m.version,
          manifest: {
            sdk: 5,
            sdkVersion: m.sdkVersion,
            protocolVersion: 5,
            manifestVersion: 1,
            format: m.format,
            requirements: m.requirements,
            localModule: caps.includes("localCompute"),
            localObjects: hasLocalObjects(m),
            playsAudio: caps.includes("mediaPlayback"),
            managedRecords: caps.includes("write"),
          },
        });
      } catch (e) {
        if (
          ![missing, invalid, expired, "UPDATE_REQUIRED", "DREAM_TERMS_REQUIRED"].includes(
            codeOf(e),
          )
        )
          throw e;
      }
    }
    return results.slice(offset, offset + limit);
  }
  async local(command: string, data: Dict): Promise<unknown> {
    if (command === "catalog") return this.catalog(data);
    if (command === "reviews") return [];
    if (command === "close") return { closed: true };
    if (command === "me") {
      const persisted = await this.catalog({ limit: 48 });
      ensure(persisted.length, "OFFLINE_UNAVAILABLE");
      return { ...this.account, disconnected: true, favorites: persisted.map((x) => x.id) };
    }
    ensure(["open", "check", "permissions", "legalRead"].includes(command), "OFFLINE");
    const b = await this.read(uuid(data.dream));
    if (command === "permissions") return capabilities(b.result);
    if (command === "legalRead") {
      ensure(!Object.hasOwn(data, "version") && data.digest === b.digest, "DREAM_TERMS_REQUIRED");
      const { snapshot, state } = b.offline.agreement;
      return { snapshot, state, history: [], readOnly: true, verifiedAt: b.offline.verifiedAt };
    }
    ensure(
      data.sdk === 5 &&
        data.protocolVersion === 5 &&
        data.manifestVersion === 1 &&
        data.digest === b.digest &&
        data.version === b.result.version &&
        data.download !== true,
      invalid,
    );
    if (data.epoch != null) ensure(b.epoch === data.epoch, "DATA_GENERATION_CHANGED");
    if (command === "check") {
      ensure(
        !Object.keys(data).some(
          (key) => key.endsWith("Probe") || key === "limits" || key === "dreamCall",
        ),
        "OFFLINE",
      );
      return { ...b, result: null, offline: { ...b.offline, proof: null, agreement: null } };
    }
    return { ...b, offline: { ...b.offline, proof: null, agreement: null } };
  }
  async clearSnapshot(dream: string) {
    await this.vault.remove(`snapshot:${uuid(dream)}`);
  }
  async cache(data: Dict, reply?: Dict) {
    const dream = uuid(data.dream);
    const b = await this.read(dream);
    const op = dict(data.operation);
    ensure(
      data.sdk === 5 &&
        data.protocolVersion === 5 &&
        data.manifestVersion === 1 &&
        data.digest === b.digest &&
        data.epoch === b.epoch &&
        data.version === b.result.version &&
        b.result.resources.some(
          (r) =>
            r.id === data.resource &&
            r.kind === "database" &&
            r.location === "cloud" &&
            r.classification === "ordinary" &&
            !r.encrypted &&
            r.access === "owner" &&
            r.schema?.kv === true,
        ),
      "CACHE_DENIED",
    );
    const resource = str(data.resource);
    const clear = op.kind === "cacheClear" && Object.keys(op).length === 1;
    const key = clear ? "" : str(op.key);
    ensure(
      clear ||
        (op.kind === "cacheGet" &&
          Object.keys(op).length === 2 &&
          utf8.encode(key).length <= 96 &&
          !key.startsWith("@") &&
          !/\p{Cc}/u.test(key)),
      "CACHE_DENIED",
    );
    const storage = `snapshot:${dream}`;
    const id = await hash(encode([resource, key]));
    return this.vault.exclusive(storage, async () => {
      const prior = (await this.vault.get<Record<string, Entry>>(storage)) ?? {};
      const rows = Object.fromEntries(
        Object.entries(prior).filter(
          ([, row]) =>
            row.digest === b.digest &&
            row.epoch === b.epoch &&
            snapshotAlive(row.reply) &&
            (!clear || row.resource !== resource),
        ),
      );
      if (!clear) {
        if (!reply) {
          const local = rows[id]?.reply;
          ensure(local, "CACHE_MISS");
          return { ...local, cache: { ...dict(local.cache), source: "device" } };
        }
        ensure(snapshotAlive(reply) && Object.hasOwn(reply, "value"), invalid);
        if (typeof reply.revision === "string")
          rows[id] = { reply, resource, digest: b.digest, epoch: b.epoch };
        else delete rows[id];
      }
      const count = Object.keys(rows).length;
      if (count > 256 || encode(rows).length > 256 * 1024) {
        await this.clearSnapshot(dream);
        throw Error("CACHE_LIMIT");
      }
      if (count) await this.vault.put(storage, rows);
      else await this.clearSnapshot(dream);
      return reply ?? { cleared: true };
    });
  }
}
