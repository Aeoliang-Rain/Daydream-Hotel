// Worker-only. The hotel authorizes a read. The browser-local backend keeps
// that grant in memory, and only ciphertext can reach the account vault.
import {
  SyncPages,
  type SyncPullResult,
  type SyncPulledObject,
} from "../../../../platform/sdk/src/privacy";
import type { Vault } from "./vault";

type Dict = Record<string, unknown>;
type Binding = { dream: string; digest: string; epoch: number };
type Snapshot = Binding & { objects: SyncPulledObject[] };
type Grant = Binding & {
  resource: string;
  object: string;
  localDigest: string;
  issuingModule: string;
  version: number;
  mode: "once" | "running" | "remember";
  run: string;
  request: string;
  expires: number;
  until: number;
  bytes: Uint8Array;
};
type Pull = Binding & {
  id: string;
  pages: SyncPages;
  expires: number;
};
type OpenPacket = (
  instance: string,
  user: string,
  key: Uint8Array,
  packet: string,
  expected: string,
) => Uint8Array;

const changed = "PRIVACY_CONTEXT_CHANGED";
const required = "SYNC_KEY_REQUIRED";
const incomplete = "SYNC_PULL_INCOMPLETE";
const empty = "SYNC_CACHE_EMPTY";
const limit = "SYNC_CACHE_LIMIT";
const active = (key: Grant) => key.expires > Date.now() && key.until > performance.now();
const text = (s: unknown): string => {
  if (typeof s !== "string" || !s || s.length > 256) throw Error(changed);
  return s;
};
const integer = (n: unknown): number => {
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n <= 0) throw Error(changed);
  return n;
};
const binding = (data: Dict): Binding => ({
  dream: text(data.dream),
  digest: text(data.digest),
  epoch: integer(data.epoch),
});
const matches = (a: Binding, b: Binding) =>
  a.dream === b.dream && a.digest === b.digest && a.epoch === b.epoch;
const cacheId = (dream: string) => `private-sync-${dream}`;
const slot = (dream: string, resource: string) => JSON.stringify([dream, resource]);

async function deviceReader(): Promise<OpenPacket> {
  const path = new URL("../device/device.js", location.href);
  const device = await import(/* @vite-ignore */ path.href);
  await device.default();
  return device.openSyncCachePacket;
}

export class SyncCache {
  private readonly grants = new Map<string, Grant>();
  private readonly pending = new Map<string, Pull>();
  private reader?: Promise<OpenPacket>;
  private revision = 0;
  private readonly requests = new WeakMap<Dict, number>();
  private writes = Promise.resolve();

  constructor(
    private readonly vault: Pick<Vault, "get" | "put" | "remove">,
    private readonly instance: string,
    private readonly user: string,
    private readonly loadReader: () => Promise<OpenPacket> = deviceReader,
  ) {}

  private forget(key: string) {
    this.grants.get(key)?.bytes.fill(0);
    this.grants.delete(key);
  }

  clear() {
    this.revision++;
    for (const key of this.grants.keys()) this.forget(key);
    this.pending.clear();
  }

  private invalidate(dream: string, resource?: string) {
    // Invalidate late replies as well as grants already in memory. The
    // vault holds only ciphertext. Local drafts have a separate lifetime.
    this.revision++;
    if (resource) {
      const key = slot(dream, resource);
      this.forget(key);
      this.pending.delete(key);
      return;
    }
    for (const [key, grant] of this.grants) if (grant.dream === dream) this.forget(key);
    for (const [key, pull] of this.pending) if (pull.dream === dream) this.pending.delete(key);
  }

  rejected(data: Dict, code: string) {
    if (typeof data.dream !== "string") return;
    if (["TABLE_MODE_DISABLED", "RECORD_DENIED", "RECORD_SCHEMA_CHANGED"].includes(code)) {
      this.invalidate(data.dream, typeof data.resource === "string" ? data.resource : undefined);
    } else if (
      [
        changed,
        "PRIVACY_LOGIN_REQUIRED",
        "PRIVACY_REQUIRED",
        "DENIED",
        "CONSENT_REQUIRED",
        "CAPABILITY_DISABLED",
        "POLICY_DENIED",
      ].includes(code)
    )
      this.invalidate(data.dream);
  }

  private expireRun(run: unknown) {
    for (const [key, grant] of this.grants)
      if (grant.run === run && grant.mode !== "remember") this.forget(key);
    this.revision++;
  }

  async before(cmd: string, data: Dict): Promise<unknown | undefined> {
    if (cmd === "endPrivacyRun") this.expireRun(data.run);
    if (cmd === "privacyRead" || cmd === "syncPull") this.requests.set(data, this.revision);
    if (cmd !== "syncCachedRead") return;
    if ("syncKey" in data) throw Error("SYNC_KEY_NOT_ALLOWED");
    const identity = binding(data);
    const resource = text(data.resource);
    const key = slot(identity.dream, resource);
    const rev = this.revision;
    await this.writes;
    const snapshot = await this.vault.get<Snapshot>(cacheId(identity.dream));
    if (rev !== this.revision) throw Error(changed);
    if (!snapshot || !matches(snapshot, identity)) throw Error(empty);
    const obj = snapshot.objects.find((o) => o.resource === resource);
    if (!obj?.localDigests?.includes(text(data.localDigest))) throw Error(empty);
    const grant = this.grants.get(key);
    if (!grant) throw Error(required);
    if (
      !active(grant) ||
      !matches(grant, identity) ||
      grant.object !== obj.objectId ||
      !obj.localDigests.includes(grant.localDigest) ||
      grant.version !== obj.keyVersion
    ) {
      this.forget(key);
      throw Error(required);
    }
    if (
      grant.issuingModule !== data.issuingModule ||
      grant.localDigest !== data.localDigest ||
      (grant.mode !== "remember" && grant.run !== data.run) ||
      (grant.mode === "once" && grant.request !== data.cacheRequest)
    )
      throw Error(required);
    // Reserve the one-use grant before any await. Errors also consume it.
    if (grant.mode === "once") this.grants.delete(key);
    try {
      this.reader ??= this.loadReader().catch(() => {
        this.reader = undefined;
        throw Error("SYNC_KEY_UNAVAILABLE");
      });
      const open = await this.reader;
      if (this.revision !== rev || !active(grant)) throw Error(changed);
      const items = obj.items.map((packet) => {
        const { itemId, revision } = packet.scope;
        const expected = {
          instanceId: this.instance,
          userId: this.user,
          dreamId: identity.dream,
          objectId: grant.object,
          keyVersion: grant.version,
          itemId,
          revision,
        };
        let bytes: Uint8Array | undefined;
        try {
          bytes = open(
            this.instance,
            this.user,
            grant.bytes,
            JSON.stringify(packet),
            JSON.stringify(expected),
          );
          const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
          return { itemId, revision, value };
        } catch {
          throw Error("SYNC_CIPHERTEXT_CORRUPT");
        } finally {
          bytes?.fill(0);
        }
      });
      if (this.revision !== rev || !active(grant)) throw Error(changed);
      return { objectId: grant.object, resource, keyVersion: grant.version, items };
    } finally {
      if (grant.mode === "once") grant.bytes.fill(0);
    }
  }

  private authorize(data: Dict, sk: Dict, result: Dict) {
    const identity = binding(data);
    const mode = sk.mode;
    if (
      sk.issuingModule !== text(data.issuingModule) ||
      sk.digest !== identity.digest ||
      sk.epoch !== identity.epoch ||
      (mode !== "once" && mode !== "running" && mode !== "remember") ||
      (mode === "once" &&
        ((data.operation as Dict)?.kind !== "authorizeCacheRead" ||
          (result.value as Dict)?.authorized !== true))
    )
      throw Error(changed);
    const expires = integer(sk.expires) * 1000;
    const remaining = expires - Date.now();
    if (remaining <= 0 || remaining > 3605000) throw Error(changed);
    const resource = text(data.resource);
    const key = slot(identity.dream, resource);
    const next = {
      ...identity,
      resource,
      object: text(sk.objectId),
      issuingModule: text(sk.issuingModule),
      localDigest: text(sk.localDigest),
      version: integer(sk.version),
      run: text(data.run),
      request: text(data.request),
      until: performance.now() + remaining,
      expires,
    };
    for (const [id, grant] of this.grants) if (!active(grant)) this.forget(id);
    const prior = this.grants.get(key);
    if (prior && prior.object === next.object && prior.version > next.version) throw Error(changed);
    if (!prior && this.grants.size >= 1024) throw Error(limit);
    const bytes = Uint8Array.from(atob(text(sk.keyB64)), (s) => s.charCodeAt(0));
    if (bytes.length !== 32) {
      bytes.fill(0);
      throw Error(required);
    }
    this.forget(key);
    this.grants.set(key, { ...next, mode, bytes });
  }

  private async store(data: Dict, reply: Dict) {
    const identity = binding(data);
    const resource = data.resource === undefined ? undefined : text(data.resource);
    const id = text(data.pullId);
    const key = slot(identity.dream, resource ?? "");
    const now = performance.now();
    for (const [name, batch] of this.pending) if (batch.expires <= now) this.pending.delete(name);
    let pull = this.pending.get(key);
    if (data.cursor !== undefined) {
      if (!pull || pull.id !== id || !matches(pull, identity) || pull.pages.cursor !== data.cursor)
        throw Error(changed);
    } else {
      pull = { ...identity, id, pages: new SyncPages(identity, resource), expires: now + 180000 };
    }
    this.pending.delete(key);
    const result = pull.pages.accept(reply as SyncPullResult);
    if (!result) {
      if (this.pending.size >= 4) throw Error(limit);
      this.pending.set(key, pull);
      return;
    }
    for (const object of result.objects)
      for (const packet of object.items)
        if (packet.scope.instanceId !== this.instance || packet.scope.userId !== this.user)
          throw Error(changed);

    const rev = this.revision;
    const name = cacheId(identity.dream);
    const write = this.writes.then(async () => {
      const previous = await this.vault.get<Snapshot>(name);
      if (rev !== this.revision) throw Error(changed);
      if (previous && previous.epoch > identity.epoch) throw Error(changed);
      const objects = previous && matches(previous, identity) ? previous.objects : [];
      for (const obj of result.objects) {
        const old = objects.find((o) => o.resource === obj.resource);
        if (!old) continue;
        const revisions = new Map(obj.items.map(({ scope }) => [scope.itemId, scope.revision]));
        if (
          old.objectId !== obj.objectId ||
          old.keyVersion > obj.keyVersion ||
          old.items.some(
            ({ scope }) => (revisions.get(scope.itemId) ?? scope.revision) < scope.revision,
          )
        )
          throw Error(changed);
      }
      const all = resource
        ? [...objects.filter((obj) => obj.resource !== resource), ...result.objects]
        : result.objects;
      const snapshot = { ...identity, objects: all };
      if (
        all.length > 64 ||
        new TextEncoder().encode(JSON.stringify(snapshot)).length > 16 * 1024 * 1024
      )
        throw Error(limit);
      await this.vault
        .put(name, snapshot, () => {
          if (rev !== this.revision) throw Error(changed);
        })
        .catch((error: unknown) => {
          if (error instanceof Error && error.message === changed) throw error;
          throw Error(incomplete);
        });
      if (rev !== this.revision) throw Error(changed);
      for (const [key, grant] of this.grants) {
        if (grant.dream !== identity.dream) continue;
        const updated = all.find((o) => o.resource === grant.resource);
        if (
          !matches(identity, grant) ||
          !updated ||
          updated.objectId !== grant.object ||
          updated.keyVersion !== grant.version ||
          !updated.localDigests.includes(grant.localDigest)
        )
          this.forget(key);
      }
    });
    this.writes = write.catch(() => {});
    await write;
  }

  async after(cmd: string, data: Dict, result: Dict): Promise<void> {
    if (cmd === "privacyRead" || cmd === "syncPull") {
      const raw = result.syncKey;
      if (!Reflect.deleteProperty(result, "syncKey")) throw Error(changed);
      const revision = this.requests.get(data);
      this.requests.delete(data);
      if (revision !== this.revision) throw Error(changed);
      if (cmd === "syncPull") {
        // A full pull can report a disabled resource before the final
        // page. A later interruption must not leave the old key usable.
        if (Array.isArray(result.paused))
          for (const item of result.paused) this.invalidate(text(data.dream), text(item?.resource));
        return this.store(data, result);
      }
      if (result.discardSyncKey === true) {
        this.invalidate(text(data.dream), text(data.resource));
        return;
      }
      if (result.state === "approved" && raw && typeof raw === "object")
        this.authorize(data, raw as Dict, result);
      return;
    }
    if (cmd === "endPrivacyRun") return this.expireRun(data.run);
    if (
      cmd === "forgetPrivacy" ||
      result.discardSyncKey === true ||
      (result.actionTaken as Dict)?.discardSyncKey === true
    ) {
      const object = result.objectId ?? (result.actionTaken as Dict)?.objectId ?? data.object;
      this.revision++;
      for (const [key, grant] of this.grants)
        if (!object || grant.object === object) this.forget(key);
      this.pending.clear();
      return;
    }
    if (cmd === "revoke" || cmd === "legalWithdraw") {
      if (cmd === "revoke" && !["open", "read", "fileRead"].includes(String(data.cap))) return;
      if (!data.dream) return this.clear();
      const dream = text(data.dream);
      this.invalidate(dream);
      await this.writes;
      await this.vault.remove(cacheId(dream));
      return;
    }
    if (cmd === "open" || cmd === "check" || cmd === "startPrivacyRun" || cmd === "close") {
      const obsolete = (v: Binding) =>
        v.dream === data.dream &&
        ((typeof data.digest === "string" && v.digest !== data.digest) ||
          (typeof result.epoch === "number" && v.epoch !== result.epoch));
      for (const [key, grant] of this.grants)
        if (
          obsolete(grant) ||
          ((cmd === "startPrivacyRun" || cmd === "close") &&
            grant.mode !== "remember" &&
            grant.dream === data.dream &&
            grant.run !== result.run)
        )
          this.forget(key);
      for (const [key, pull] of this.pending)
        if (obsolete(pull) || (cmd === "close" && pull.dream === data.dream))
          this.pending.delete(key);
    }
  }
}
