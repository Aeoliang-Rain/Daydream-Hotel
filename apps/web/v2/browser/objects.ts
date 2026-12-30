import type { Program, Resource } from "../../../../platform/sdk/src/program";
import type { Prompt } from "./confirmation";
import {
  type Dict,
  type Profile,
  active,
  base64url,
  dict,
  encode,
  ensure,
  hash,
  integer,
  isDict,
  now,
  str,
  unbase64url,
  uuid,
} from "./shared";
import { automatic } from "./tickets";
import type { Vault } from "./vault";

const preferences = "local-privacy";
const conflict = "LOCAL_WRITE_CONFLICT";
const invalid = "ENCRYPTED_OBJECT_UNREADABLE";
const chunk = 512 * 1024;
const max = 16 * 1024 * 1024;

type Permission = {
  label: string;
  object: string;
  resource: string;
  dream: string;
  kind: string;
  updated: number;
  declaration: Resource["privacy"];
  binding: string;
};
type Scope = {
  program: Program;
  dream: string;
  digest: string;
  epoch: number;
  source: string;
  channel: string;
};
export class ReadPermissions {
  private allowed = new Set<string>();
  private readonly bus: BroadcastChannel;
  private revision = 0;
  constructor(
    private readonly vault: Vault,
    private readonly profile: Profile,
    private readonly prompt: Prompt,
  ) {
    this.bus = new BroadcastChannel(`ddh-private-revoked:${profile.context}`);
    this.bus.onmessage = () => this.clear();
  }
  clear() {
    this.revision++;
    this.allowed.clear();
  }
  close() {
    this.clear();
    this.bus.close();
  }
  end(channel: string) {
    for (const id of this.allowed) if (id.startsWith(`${channel}.`)) this.allowed.delete(id);
  }
  async withdraw(dream?: string) {
    await this.vault.update<Permission[]>(preferences, (rows) =>
      rows?.filter((x) => dream && x.dream !== dream),
    );
    this.bus.postMessage("refresh");
    this.clear();
  }
  private account() {
    return `${this.profile.name} · ${this.profile.id.slice(0, 8)} · ${this.profile.instance.slice(0, 8)}`;
  }
  async manage(command: string, data: Dict, signal: AbortSignal) {
    const rows = (await this.vault.get<Permission[]>(preferences)) ?? [];
    if (command === "localPrivacyPreferences") return rows.map(({ binding: _, ...rest }) => rest);
    ensure(command === "manageLocalPermissions", "HIGHER_PRIVILEGE_REQUIRED");
    const selected = rows.filter((x) => data.object === undefined || data.object === x.object);
    if (!selected.length) return { changed: false, clearedLocal: [] };
    const choice = await this.prompt(
      {
        kind: "clear",
        account: this.account(),
        labels: selected.map((x) => `${x.label} · ${x.dream}`),
      },
      signal,
    );
    ensure(choice === "clear");
    active(signal);
    const matches = (x: Permission) =>
      selected.some((item) => item.object === x.object && item.binding === x.binding);
    await this.vault.update<Permission[]>(
      preferences,
      (prior) => prior?.filter((x) => !matches(x)),
      () => active(signal),
    );
    this.clear();
    this.bus.postMessage("refresh");
    return { changed: true, clearedLocal: selected.map((x) => x.object) };
  }
  async read(s: Scope, item: Resource, module: string, signal: AbortSignal, check: () => void) {
    const generation = this.revision;
    let prepaid = false;
    const guard = () => {
      check();
      active(signal);
      ensure(generation === this.revision, "LOCAL_PRIVACY_CANCELLED");
      if (prepaid) ensure(automatic(this.profile, "localPrivacyRead"), "LOCAL_PERMISSION_DENIED");
    };
    if (item.classification !== "private") return guard;
    const details = item.privacy;
    const layer = s.program.layers[module];
    const frontend = s.program.layers[s.source];
    ensure(
      layer?.role === "local" &&
        frontend?.role === "frontend" &&
        frontend.requires[module] === layer.interface,
    );
    ensure(
      details &&
        details.contents.length >= 1 &&
        details.contents.length <= 16 &&
        details.purpose.trim().length >= 3 &&
        details.revision > 0 &&
        details.contents.every((x) => x.trim().length >= 2),
      "PRIVACY_DESCRIPTION_REQUIRED",
    );
    const object = await hash(encode([s.dream, item.id, item.kind]));
    // Permanent consent belongs to the issuing local module and object.
    // The attached frontend channel limits a run-only choice below.
    const binding = await hash(
      encode([s.dream, s.digest, s.epoch, item.id, item.kind, details, module, layer.sha256]),
    );
    const id = `${s.channel}.${binding}`;
    guard();
    if (this.allowed.has(id)) return guard;
    const previous = ((await this.vault.get<Permission[]>(preferences)) ?? []).find(
      (x) => x.object === object,
    );
    guard();
    if (previous?.binding === binding) return guard;
    // A current login exception skips this prompt only. Never upgrade or
    // rewrite a previous object-specific preference on its strength.
    if (automatic(this.profile, "localPrivacyRead")) {
      prepaid = true;
      return guard;
    }
    const choice = await this.prompt(
      {
        kind: "read",
        account: this.account(),
        dream: s.dream,
        object: `${item.label} · ${item.id}`,
        source: frontend.label ?? s.source,
        layer: module,
        usage: details.purpose,
        contents: details.contents,
        changed: !!previous,
        persistent: this.vault.persistent,
      },
      signal,
    );
    guard();
    if (choice === "run") this.allowed.add(id);
    else if (choice === "always" && this.vault.persistent) {
      await this.vault.update<Permission[]>(
        preferences,
        (rows) => {
          const next = rows?.filter((x) => x.object !== object) ?? [];
          ensure(next.length < 512, "LOCAL_QUOTA");
          return [
            ...next,
            {
              object,
              binding,
              dream: s.dream,
              resource: item.id,
              label: item.label,
              kind: item.kind,
              updated: now(),
              declaration: details,
            },
          ];
        },
        guard,
      );
    } else ensure(choice === "once", "LOCAL_PRIVACY_CANCELLED");
    guard();
    return guard;
  }
}

type RecordRow = { revision: string; value: unknown };
type FileRow = RecordRow & { data: string };
type Transfer = {
  name: string;
  id: string;
  bytes: Uint8Array<ArrayBuffer>;
  write: boolean;
  offset: number;
  expires: number;
  parent?: string | null;
};

function verifyFile(bytes: Uint8Array) {
  ensure(bytes.length >= 43 && bytes.length <= max, invalid);
  const data = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const size = data.getUint32(6);
  const preview = data.getUint32(10);
  ensure(
    new TextDecoder().decode(bytes.subarray(0, 5)) === "DHCM1" &&
      ((bytes[5] === 0 && !preview) ||
        (bytes[5] === 1 && preview >= 29 && preview <= 256 * 1024)) &&
      size >= 29 &&
      size + preview + 14 === bytes.length,
    invalid,
  );
}

export class LocalObjects {
  private transfer?: Transfer;
  private timer?: ReturnType<typeof setTimeout>;
  constructor(
    private readonly vault: Vault,
    private readonly privateReads: ReadPermissions,
  ) {}
  clear() {
    this.transfer?.bytes.fill(0);
    this.transfer = undefined;
    clearTimeout(this.timer);
  }
  async access(scope: Scope, module: string, req: Dict, signal: AbortSignal, guard: () => void) {
    const r = scope.program.resources.find((v) => v.id === req.resource);
    ensure(
      r &&
        r.access === "owner" &&
        r.location === "local" &&
        r.id !== scope.program.requirements.localState,
    );
    ensure(!r.verification, "VAULT_UNAVAILABLE");
    const op = dict(req.operation);
    const object = uuid(op.object);
    const key = `objects:${await hash(encode([scope.dream, r.id, r.kind, r.classification, r.encrypted]))}`;
    const read = op.kind === "get" || op.kind === "preview";
    const check = read ? await this.privateReads.read(scope, r, module, signal, guard) : guard;
    check();
    if (
      r.kind === "folder" &&
      r.encrypted &&
      ["pick", "preview", "part", "finish", "cancel", "remove"].includes(str(op.kind))
    )
      return this.file(key, object, op, check);
    if (op.kind === "get") {
      const rows = await this.vault.get<Record<string, RecordRow>>(key);
      const row = rows?.[object];
      ensure(row, "NOT_FOUND");
      ensure(op.revision == null || op.revision === row.revision, conflict);
      check();
      return row;
    }
    const revision = crypto.randomUUID();
    await this.vault.update<Record<string, RecordRow>>(
      key,
      (prior) => {
        const rows = prior ?? {};
        if (op.kind === "remove") {
          ensure(r.encrypted && rows[object]?.revision === uuid(op.revision), conflict);
          delete rows[object];
        } else {
          ensure(op.kind === "put" && Object.hasOwn(op, "value"));
          ensure((rows[object]?.revision ?? null) === (op.parent ?? null), conflict);
          ensure(encode(op.value).length <= (r.encrypted ? 65536 : 24576), "OBJECT_LIMIT");
          rows[object] = { revision, value: op.value };
        }
        ensure(encode(rows).length <= 512 * 1024, "LOCAL_QUOTA");
        return rows;
      },
      check,
    );
    return op.kind === "remove" ? { removed: true } : { revision };
  }
  private async file(key: string, object: string, op: Dict, guard: () => void) {
    const name = `file:${key}:${object}`;
    if (op.kind === "remove") {
      this.clear();
      await this.vault.update<FileRow>(
        name,
        (old) => {
          ensure(old?.revision === uuid(op.revision), conflict);
          return undefined;
        },
        guard,
      );
      return { removed: true };
    }
    if (op.kind === "pick" || op.kind === "preview") {
      this.clear();
      const write = op.kind === "pick";
      const file = write ? undefined : await this.vault.get<FileRow>(name);
      ensure(write || file, "NOT_FOUND");
      if (file) ensure(op.revision == null || op.revision === file.revision, conflict);
      const bytes = file
        ? unbase64url(file.data, max)
        : new Uint8Array(integer(op.size, 43, max, "OBJECT_LIMIT"));
      if (file) verifyFile(bytes);
      const id = crypto.randomUUID();
      guard();
      this.transfer = {
        name,
        id,
        bytes,
        write,
        offset: 0,
        expires: performance.now() + 90000,
        parent: op.parent == null ? null : uuid(op.parent),
      };
      this.timer = setTimeout(() => this.clear(), 90000);
      return file
        ? { transfer: id, size: bytes.length, value: file.value, revision: file.revision }
        : { transfer: id };
    }
    const t = this.transfer;
    ensure(t && t.id === op.transfer && t.name === name && t.expires > performance.now());
    if (op.kind === "cancel") {
      this.clear();
      return {};
    }
    if (op.kind === "finish") {
      try {
        ensure(
          t.write &&
            t.offset === t.bytes.length &&
            isDict(op.value) &&
            encode(op.value).length <= 65536,
          invalid,
        );
        verifyFile(t.bytes);
        const revision = crypto.randomUUID();
        const data = base64url(t.bytes);
        await this.vault.update<FileRow>(
          name,
          (old) => {
            ensure((old?.revision ?? null) === t.parent, conflict);
            return { revision, value: op.value, data };
          },
          guard,
        );
        return { revision };
      } finally {
        this.clear();
      }
    }
    ensure(op.kind === "part" && op.offset === t.offset && t.offset < t.bytes.length, invalid);
    const length = Math.min(chunk, t.bytes.length - t.offset);
    const value: Dict = {};
    if (t.write) {
      const input = unbase64url(op.data, chunk);
      ensure(input.length === length, invalid);
      t.bytes.set(input, t.offset);
    } else value.data = base64url(t.bytes.subarray(t.offset, t.offset + length));
    t.offset += length;
    if (!t.write && t.offset === t.bytes.length) this.clear();
    return value;
  }
}
