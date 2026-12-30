/** Authority for one managed-room business call. Only the hotel backend
 * supplies accepted replies. Credentials never come from presentation data. */
import { ExplicitAuthority } from "./business-explicit.js";
import type { BusinessRequest } from "./local-business.js";

type Row = Record<string, unknown>;
function need(ok: unknown): asserts ok {
  if (!ok) throw Error("OPERATION_DENIED");
}
function row(v: unknown): Row {
  need(v && typeof v === "object" && !Array.isArray(v));
  return v as Row;
}
function list(v: unknown, max: number): unknown[] {
  need(Array.isArray(v) && v.length <= max);
  return v;
}
function text(v: unknown): string {
  need(typeof v === "string" && v.length > 0);
  return v;
}
function id(v: unknown) {
  const s = text(v);
  need(
    /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(s) &&
      s !== "00000000-0000-0000-0000-000000000000",
  );
  return s;
}
function number(v: unknown) {
  need(typeof v === "number" && Number.isSafeInteger(v) && v >= 0);
  return v;
}
function one(v: unknown, ...known: string[]) {
  return typeof v === "string" && known.includes(v);
}
function b64(group: string) {
  return btoa(
    String.fromCharCode(
      ...group
        .replaceAll("-", "")
        .match(/../g)!
        .map((h) => Number.parseInt(h, 16)),
    ),
  );
}
function fields(v: Row, ...names: string[]) {
  need(Object.keys(v).every((k) => names.includes(k)));
}
function same(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return false;
  const x = a as Row;
  const y = b as Row;
  return (
    Array.isArray(x) === Array.isArray(y) &&
    Object.keys(x).length === Object.keys(y).length &&
    Object.keys(x).every((k) => Object.hasOwn(y, k) && same(x[k], y[k]))
  );
}
function outbox(op: string) {
  return one(op, "messages.pending", "messages.discard");
}
function pendingList(value: unknown) {
  let prior = "";
  for (const raw of list(value, 32)) {
    const item = row(raw);
    fields(item, "id", "attachment");
    const key = id(item.id);
    need(typeof item.attachment === "boolean" && key > prior);
    prior = key;
  }
}
const read = "e2eeRead";
const send = "e2eeSend";
type Grant = {
  session: string;
  permission: string;
  device: string;
  module: string;
  ticket: string;
  expires: number;
};
type Entry = { message: string; file?: string };
type Sender = { id: string; file?: string; epoch: number; ciphertext: string };
type Change = { added?: string; removed?: string; commit: string; hash: string; epoch: number };

// One registry per attached surface. A guest's ref is only a lookup key,
// never proof that it selected or was approved for a particular room.
export class RoomGrants {
  private readonly grants = new Map<string, Grant>();
  clear() {
    this.grants.clear();
  }
  close(grant: Grant) {
    for (const [key, g] of this.grants)
      if (g.session === grant.session && g.device === grant.device && g.module === grant.module)
        this.grants.delete(key);
  }
  known(group: unknown) {
    return Array.from(this.grants.values()).some((g) => g.session === group);
  }
  remember(ref: string, g: Grant) {
    for (const [key, prior] of this.grants)
      if (
        prior.expires <= Date.now() / 1000 ||
        (prior.session === g.session &&
          prior.permission === g.permission &&
          prior.device === g.device)
      )
        this.grants.delete(key);
    need(this.grants.size < 512 && !this.grants.has(ref) && g.expires > Date.now() / 1000);
    this.grants.set(ref, g);
  }
  get(ref: string, body: Row, module: string) {
    const grant = this.grants.get(ref);
    need(
      grant &&
        grant.expires > Date.now() / 1000 &&
        grant.module === module &&
        body.ref === ref &&
        grant.session === body.session &&
        grant.device === body.device &&
        grant.ticket === body.ticket &&
        grant.permission === body.permission,
    );
    return grant;
  }
}

export class RoomAuthority {
  private readonly spent = new Set<string>();
  private readonly choices = new Set<string>();
  private readonly devices = new Map<string, string>();
  private readonly revoked = new Set<string>();
  private readonly welcomes = new Map<string, Row>();
  private readonly commits = new Map<string, string>();
  private readonly inbox = new Map<string, Entry>();
  private calls = 0;
  private reference?: string;
  private deviceId?: string;
  private session?: string;
  private challenge?: Row;
  private state?: Row;
  private groupEpoch?: number;
  private tree?: string;
  private recovery?: Row;
  readonly explicit = new ExplicitAuthority();
  private claim?: Row;
  private prepared?: string;
  private pending?: Change;
  private confirmed?: Change;
  private file?: { id: string; request: string; staged: boolean };
  private queue?: Sender;
  private receipt?: { id: string; sequence: string };
  private outboxGrant?: Row;
  private discardCipher?: string;
  private pendingStatus = 0;
  private welcomeChecked = false;
  private attempt?: {
    body: Row;
    phase: "sent" | "lost" | "checking" | "retry" | "received" | "settled";
  };
  private count?: number;
  constructor(
    private readonly handles: RoomGrants,
    private readonly textHash?: string,
  ) {}
  private once(key: string) {
    need(!this.spent.has(key));
    this.spent.add(key);
  }
  private bound(request: BusinessRequest, body: Row) {
    const input = request.call.input;
    const op = request.call.name.slice("secure.".length);
    const ref = id(op === "sessions.open" ? this.reference : input.ref);
    const grant = this.handles.get(ref, body, request.module);
    if (one(op, "messages.list", "messages.read", "attachments.open", "history.status"))
      need(grant.permission === read);
    if (
      one(
        op,
        "messages.send",
        "messages.retry",
        "messages.pending",
        "messages.discard",
        "messages.retract",
        "attachments.prepare",
        "members.invite",
        "members.remove",
      )
    )
      need(grant.permission === send);
    return grant;
  }
  private managesRoom(g: Grant) {
    return (
      g.permission === send &&
      this.state?.manager === true &&
      this.state.managerAvailable === true &&
      (this.state.initialized === false ? this.state.owner === true : this.state.joined === true)
    );
  }
  private manager(g: Grant) {
    return (
      this.managesRoom(g) &&
      (this.state?.owner === true || (this.welcomeChecked && !this.welcomes.size))
    );
  }
  private sync(op: string, g: Grant) {
    need(
      this.state &&
        one(
          op,
          "sessions.open",
          "sessions.watch",
          "messages.send",
          "messages.retry",
          "messages.list",
          "messages.read",
          "history.status",
          "attachments.prepare",
          "attachments.open",
          "members.invite",
          "members.remove",
        ),
    );
    if (one(op, "sessions.watch", "members.invite", "members.remove")) need(this.managesRoom(g));
  }
  // Invoked by the transport on an interrupted send only. A renderer's
  // description of a timeout is never sufficient to issue a retry ID.
  lostReceipt(req: BusinessRequest, d: Row) {
    const s = row(d.sealed);
    need(
      d.source === req.module &&
        s.action === "send" &&
        this.attempt?.phase === "sent" &&
        same(s, this.attempt.body) &&
        !this.pendingStatus,
    );
    this.bound(req, s);
    this.attempt.phase = "lost";
  }
  presentation(req: BusinessRequest, value: unknown): unknown {
    this.explicit.presentation(req, value);
    if (req.call.name === "secure.history.requestRecovery") {
      const v = row(value);
      need(Object.keys(v).length === 1 && (v.completed === false || typeof v.error === "string"));
      return value;
    }
    const op = req.call.name.slice("secure.".length);
    if (outbox(op)) {
      const v = row(value);
      if (typeof v.error === "string") {
        fields(v, "error");
        need(v.error !== "DELIVERY_UNCONFIRMED");
        return value;
      }
      if (
        op === "messages.discard" &&
        v.completed === false &&
        !this.spent.has("mlsDiscardDelivery")
      ) {
        fields(v, "completed");
        return value;
      }
      need(this.outboxGrant);
      this.bound(req, this.outboxGrant);
      if (op === "messages.pending") {
        fields(v, "pending");
        need(this.spent.has("mlsListPendingDeliveries"));
        // The device never uploads its list in the authorization request.
        pendingList(v.pending);
      } else {
        fields(v, "completed");
        need(v.completed === true && this.spent.has("mlsDiscardDelivery"));
      }
      return value;
    }
    const delivery = one(
      req.call.name,
      "secure.messages.send",
      "secure.messages.retry",
      "secure.attachments.prepare",
    );
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      need(
        !delivery ||
          (req.call.name === "secure.attachments.prepare" && value === null && !this.queue),
      );
      return value;
    }
    const v = row(value);
    if (Object.hasOwn(v, "retryId") || v.error === "DELIVERY_UNCONFIRMED") {
      fields(v, "error", "retryId");
      need(
        delivery &&
          this.attempt?.phase === "retry" &&
          v.error === "DELIVERY_UNCONFIRMED" &&
          id(v.retryId) === this.queue?.id,
      );
    } else if (!delivery) return value;
    else if (typeof v.error === "string") {
      fields(v, "error");
      return value;
    } else {
      // Compare the exact public receipt before the business module chooses
      // the fields it will expose to its frontend.
      need(this.attempt?.phase === "settled" && this.receipt && same(v, this.receipt));
    }
    this.bound(req, this.attempt.body);
    return value;
  }
  command(req: BusinessRequest, d: Row) {
    const { name, input } = req.call;
    need(
      ++this.calls <= 2048 &&
        name.startsWith("secure.") &&
        !name.startsWith("secure.mls.") &&
        d.source === req.module &&
        !Object.hasOwn(d, "mls"),
    );
    const op = name.slice("secure.".length);
    const s = row(d.sealed);
    const v = text(s.action);
    const device = id(s.device);
    if (v === "member") {
      need(op === "members.self");
      return this.once(v);
    }
    if (one(v, "rooms", "create", "begin", "confirm")) {
      const permission = input.access === "send" ? send : read;
      need(
        op === "sessions.open" &&
          one(input.access, "send", "read") &&
          id(s.ref) &&
          (v === "create" ? permission === send : s.permission === permission),
      );
      if (v === "rooms") {
        this.once(v);
        this.reference = id(s.ref);
        this.deviceId = device;
        return;
      }
      need(s.ref === this.reference && device === this.deviceId && this.spent.has("rooms:ok"));
      if (v === "create") {
        need(!this.session);
        return this.once(v);
      }
      const group = id(s.session);
      if (v === "begin") {
        need(this.choices.has(group) && s.purpose === input.purpose);
        this.once(v);
        this.session = group;
        return;
      }
      need(
        this.session === group && this.challenge && this.spent.has("permit") && text(s.signature),
      );
      return this.once(v);
    }
    const g = this.bound(req, s);
    if (outbox(op)) {
      need(v === "status" && !this.outboxGrant);
      fields(input, "ref", ...(op === "messages.discard" ? ["id"] : []));
      if (op === "messages.discard") id(input.id);
      this.outboxGrant = structuredClone(s);
      this.pendingStatus++;
      return;
    }
    if (this.attempt) need(v === "status" && this.attempt.phase === "lost");
    if (v === "close") {
      need(op === "sessions.close");
      return this.once(v);
    }
    if (v === "status") {
      need(
        one(
          op,
          "sessions.open",
          "sessions.watch",
          "messages.send",
          "messages.retry",
          "messages.list",
          "messages.read",
          "history.status",
          "attachments.prepare",
          "attachments.open",
          "members.invite",
          "members.remove",
        ),
      );
      if (this.attempt) this.attempt.phase = "checking";
      this.pendingStatus++;
      return;
    }
    if (v === "mls") {
      this.sync(op, g);
      return this.control(g, op, text(s.command), row(s.mls));
    }
    if (v === "invite" || v === "remove") {
      need(
        op === `members.${v}` &&
          id(s.member) === input.member &&
          this.manager(g) &&
          (this.state?.initialized === false || this.groupEpoch !== undefined),
      );
      return this.once(v);
    }
    if (v === "retract") {
      need(op === "messages.retract" && id(s.message) === input.id);
      return this.once(v);
    }
    need(this.state);
    if (v === "list") {
      need(
        one(op, "messages.list", "messages.read", "history.status", "attachments.open") &&
          /^\d{1,19}$/.test(text(s.after)),
      );
      if (one(op, "messages.list", "history.status")) need(s.after === (input.after ?? "0"));
      return;
    }
    if (v === "fileRead" || v === "fileExport") {
      need(op === "attachments.open" && id(s.message) === input.id && number(s.part) >= 0);
      need([...this.inbox.values()].some((x) => x.message === s.message && x.file === id(s.id)));
      if (v === "fileExport") {
        need(input.action === "export" && s.part === 0);
        this.once(v);
      }
      return;
    }
    if (v === "fileBegin") {
      need(
        op === "attachments.prepare" &&
          id(s.request) &&
          s.name === "sealed.bin" &&
          s.kind === "application/ciphertext",
      );
      return this.once(v);
    }
    if (one(v, "filePart", "fileCommit", "fileAbort")) {
      need(
        op === "attachments.prepare" &&
          this.file &&
          !this.file.staged &&
          this.file.request === s.request &&
          this.file.id === s.id &&
          !this.spent.has("fileAbort"),
      );
      if (v === "filePart") {
        number(s.part);
        need(!this.spent.has("fileCommit"));
      } else this.once(v);
      return;
    }
    need(
      v === "send" &&
        this.queue &&
        one(op, "messages.send", "messages.retry", "attachments.prepare"),
    );
    const delivery = row(s.delivery);
    fields(
      delivery,
      "id",
      "groupId",
      "route",
      "transportGroup",
      "epoch",
      "ciphertextB64",
      "fileId",
    );
    need(
      !this.pendingStatus &&
        this.state.joined === true &&
        this.state.managerAvailable === true &&
        this.revoked.size === 0 &&
        s.roster === row(this.state.context).roster &&
        delivery.groupId === g.session &&
        delivery.transportGroup === g.session &&
        delivery.route === "room" &&
        delivery.id === this.queue.id &&
        delivery.ciphertextB64 === this.queue.ciphertext &&
        delivery.epoch === this.queue.epoch &&
        delivery.fileId === this.queue.file,
    );
    this.once(v);
    this.attempt = { body: structuredClone(s), phase: "sent" };
  }
  private control(g: Grant, op: string, cmd: string, m: Row) {
    if (one(op, "members.invite", "members.remove"))
      need(one(cmd, "mlsFetchWelcomes", "mlsAckWelcome", "mlsGroupStatus", "mlsFetchCommits"));
    need(m.deviceId === g.device && (m.groupId === undefined || m.groupId === g.session));
    if (cmd === "mlsPublishKeyPackages") {
      need(op === "sessions.open" && this.count && list(m.packagesB64, 32).length === this.count);
      return this.once(cmd);
    }
    if (cmd === "mlsFetchWelcomes") return;
    if (cmd === "mlsAckWelcome") {
      need(this.welcomes.has(id(m.welcomeId)));
      return this.once(`ack:${m.welcomeId}`);
    }
    if (cmd === "mlsClaimKeyPackage") {
      need(
        this.manager(g) &&
          this.groupEpoch !== undefined &&
          this.revoked.size === 0 &&
          this.devices.has(id(m.targetDevice)) &&
          m.targetDevice !== g.device,
      );
      this.claim = undefined;
      return;
    }
    need(m.groupId === g.session);
    if (cmd === "mlsGroupStatus" || cmd === "mlsFetchCommits") return;
    need(this.manager(g));
    if (cmd === "mlsCreateGroup") {
      need(this.state?.initialized === false);
      return this.once("cloud:create");
    }
    need(cmd === "mlsSubmitCommit" && !this.pending);
    const transition = this.transition(g, m);
    if (this.recovery) {
      const saved = this.recovery;
      need(
        ["commitB64", "nextTreeHash", "addedDevices", "removedDevices", "welcomeB64"].every((k) =>
          same(saved[k] ?? null, m[k] ?? null),
        ),
      );
    } else if (transition.added) {
      need(
        this.claim &&
          this.prepared === transition.added &&
          this.claim.deviceId === transition.added &&
          this.claim.travelerId === this.devices.get(transition.added),
      );
    } else need(this.prepared === transition.removed);
    this.pending = transition;
    this.claim = undefined;
    this.prepared = undefined;
    this.recovery = undefined;
  }
  private transition(g: Grant, m: Row) {
    const a = list(m.addedDevices, 1);
    const r = list(m.removedDevices, 1);
    need(a.length + r.length === 1);
    const epoch = number(m.expectedEpoch);
    need(this.groupEpoch === epoch);
    const transition: Change = { epoch, hash: text(m.nextTreeHash), commit: text(m.commitB64) };
    if (a.length) {
      const add = row(a[0]);
      const target = id(add.deviceId);
      need(
        target !== g.device &&
          this.revoked.size === 0 &&
          text(m.welcomeB64) &&
          this.devices.get(target) === id(add.travelerId) &&
          add.historyMode === "after_join",
      );
      transition.added = target;
    } else {
      const target = id(r[0]);
      need(m.welcomeB64 == null && this.revoked.has(target));
      transition.removed = target;
    }
    return transition;
  }
  accepted(req: BusinessRequest, d: Row, wire: unknown) {
    const envelope = row(wire);
    need(
      one(envelope.state, "CURRENT", "UPDATE_AVAILABLE") &&
        envelope.epoch === d.epoch &&
        d.source === req.module,
    );
    const s = row(d.sealed);
    const verb = text(s.action);
    const output = envelope.result;
    if (verb === "rooms") {
      for (const room of list(output, 512)) this.choices.add(id(row(room).session));
      return this.once("rooms:ok");
    }
    if (verb === "create") {
      this.choices.add(id(row(output).session));
      return;
    }
    if (verb === "begin") {
      const challenge = row(output);
      const scope = row(challenge.scope);
      need(
        scope.app === d.dream &&
          scope.package === d.digest &&
          scope.generation === String(d.epoch) &&
          scope.session === this.session &&
          scope.device === this.deviceId &&
          scope.permission === s.permission &&
          scope.purpose === s.purpose,
      );
      this.challenge = challenge;
      return;
    }
    if (verb === "confirm") {
      const result = row(output);
      need(s.session === this.session && s.ref === this.reference && this.deviceId === s.device);
      this.handles.remember(id(s.ref), {
        session: id(s.session),
        permission: text(s.permission),
        device: id(s.device),
        module: req.module,
        ticket: text(result.ticket),
        expires: number(result.expires),
      });
      this.challenge = undefined;
      return;
    }
    if (verb === "close") return this.handles.close(this.bound(req, s));
    if (!one(verb, "status", "mls", "fileBegin", "fileCommit", "list", "send")) return;
    const g = this.bound(req, s);
    const result = row(output);
    if (verb === "status") {
      need(this.pendingStatus > 0);
      this.pendingStatus--;
      const ctx = row(result.context);
      need(
        ctx.app === d.dream &&
          ctx.session === g.session &&
          ctx.epoch === String(d.epoch) &&
          text(ctx.roster),
      );
      if (!this.state || row(this.state.context).roster !== ctx.roster) {
        this.groupEpoch = undefined;
        this.tree = undefined;
        this.recovery = undefined;
        this.prepared = undefined;
        this.claim = undefined;
        this.inbox.clear();
        this.welcomeChecked = false;
        this.welcomes.clear();
      }
      this.devices.clear();
      for (const record of list(result.devices, 1024)) {
        const device = row(record);
        this.devices.set(id(device.deviceId), id(device.userId));
      }
      this.state = result;
      if (
        this.attempt?.phase === "checking" &&
        result.joined === true &&
        result.managerAvailable === true &&
        this.devices.has(g.device) &&
        ctx.roster === this.attempt.body.roster
      )
        this.attempt.phase = "retry";
      return;
    }
    if (verb === "mls") {
      const m = row(s.mls);
      const cmd = text(s.command);
      if (cmd === "mlsGroupStatus") {
        need(result.groupId === g.session);
        this.groupEpoch = number(result.epoch);
        this.tree = text(result.treeHash);
        this.revoked.clear();
        for (const v of list(result.revokedDeviceIds, 256)) {
          const device = id(v);
          need(device !== g.device && !this.revoked.has(device));
          this.revoked.add(device);
        }
      } else if (cmd === "mlsCreateGroup") {
        need(result.groupId === g.session);
      } else if (cmd === "mlsClaimKeyPackage") {
        need(
          result.deviceId === m.targetDevice &&
            this.devices.get(id(result.deviceId)) === id(result.travelerId) &&
            text(result.packageB64),
        );
        this.claim = result;
      } else if (cmd === "mlsFetchWelcomes") {
        this.recordWelcomes(result, g.session);
        this.welcomeChecked = true;
      } else if (cmd === "mlsAckWelcome") {
        need(result.completed === true && this.welcomes.delete(id(m.welcomeId)));
      } else if (cmd === "mlsFetchCommits") {
        this.recordCommits(result.commits);
      } else if (cmd === "mlsSubmitCommit") {
        const commit = this.pending;
        need(commit && m.commitB64 === commit.commit && m.expectedEpoch === commit.epoch);
        if (result.error === "MLS_EPOCH_CONFLICT") {
          this.recordCommits(result.missingCommits);
          this.groupEpoch = number(result.currentEpoch);
          this.tree = undefined;
          if (this.commits.get(commit.commit) !== commit.hash) {
            this.once(`conflict:${commit.commit}`);
            return;
          }
        } else {
          need(number(result.epoch) === commit.epoch + 1 && result.treeHash === commit.hash);
          this.groupEpoch = result.epoch as number;
          this.tree = commit.hash;
        }
        if (commit.removed) this.revoked.delete(commit.removed);
        this.confirmed = commit;
        this.pending = undefined;
      }
    } else if (verb === "fileBegin") {
      this.file = { id: id(result.id), request: id(s.request), staged: result.committed === true };
    } else if (verb === "fileCommit") {
      need(
        this.file &&
          s.id === this.file.id &&
          s.request === this.file.request &&
          result.staged === true,
      );
      this.file.staged = true;
    } else if (verb === "send") {
      const delivery = row(s.delivery);
      need(this.attempt?.phase === "sent" && same(s, this.attempt.body));
      need(
        result.stored === true &&
          number(result.seq) > 0 &&
          result.id === delivery.id &&
          result.groupId === g.session &&
          result.route === "room" &&
          result.transportGroup === g.session &&
          result.epoch === delivery.epoch &&
          this.queue &&
          delivery.id === this.queue.id &&
          delivery.ciphertextB64 === this.queue.ciphertext,
      );
      this.receipt = { id: this.queue.id, sequence: String(result.seq) };
      this.attempt.phase = "received";
    } else {
      this.inbox.clear();
      for (const entry of list(result.items, 128)) {
        const item = row(entry);
        if (item.state !== "SEALED" || !item.delivery) continue;
        const m = row(item.delivery);
        need(
          id(m.id) === item.message &&
            m.groupId === g.session &&
            m.transportGroup === g.session &&
            m.route === "room",
        );
        if (m.fileId !== undefined) id(m.fileId);
        this.inbox.set(text(m.ciphertextB64), {
          message: id(m.id),
          file: m.fileId as string | undefined,
        });
      }
    }
  }
  private recordCommits(items: unknown) {
    this.commits.clear();
    for (const item of list(items, 256)) {
      const entry = row(item);
      this.commits.set(text(entry.commitB64), text(entry.treeHash));
    }
  }
  private recordWelcomes(result: Row, session?: string) {
    this.welcomes.clear();
    for (const item of list(result.welcomes, 256)) {
      const w = row(item);
      if (session) need(w.groupId === session);
      this.welcomes.set(id(w.id), w);
    }
  }
  private join(a: Row) {
    fields(a, "groupIdB64", "welcomeB64", "epoch");
    const match = [...this.welcomes.values()].find(
      (w) =>
        b64(id(w.groupId)) === a.groupIdB64 &&
        w.welcomeB64 === text(a.welcomeB64) &&
        w.epoch === number(a.epoch),
    );
    need(match);
    this.once(`welcome:${match.id}`);
  }
  private outboxDevice(op: string, action: string, grant: Grant, input: Row, a: Row) {
    need(
      this.outboxGrant &&
        !this.pendingStatus &&
        this.state?.joined === true &&
        this.devices.has(grant.device) &&
        a.groupIdB64 === b64(grant.session),
    );
    if (op === "messages.pending") {
      fields(a, "groupIdB64");
      need(action === "mlsListPendingDeliveries");
      return this.once(action);
    }
    need(id(a.id) === input.id);
    if (action === "mlsPendingDelivery") {
      fields(a, "groupIdB64", "id", "delivery");
      let cipher: string | undefined;
      if (a.delivery !== undefined) {
        const packet = row(a.delivery);
        fields(packet, "epoch", "ciphertextB64", "fileId");
        number(packet.epoch);
        if (packet.fileId !== undefined) id(packet.fileId);
        cipher = text(packet.ciphertextB64);
      }
      this.once(action);
      this.discardCipher = cipher;
      return;
    }
    fields(a, "groupIdB64", "id", "ciphertextB64");
    need(
      action === "mlsDiscardDelivery" &&
        this.discardCipher &&
        this.discardCipher === a.ciphertextB64,
    );
    this.once(action);
    this.discardCipher = undefined;
  }
  device(req: BusinessRequest, d: Row) {
    fields(
      d,
      "dream",
      "source",
      "digest",
      "version",
      "hostSdkVersion",
      "sdk",
      "protocolVersion",
      "manifestVersion",
      "epoch",
      "dreamCall",
      "ref",
      "session",
      "device",
      "ticket",
      "permission",
      "op",
      "nonce",
      "args",
    );
    need(d.source === req.module && id(d.nonce) && id(d.device) && ++this.calls <= 2048);
    const action = text(d.op);
    const a = row(d.args);
    const input = req.call.input;
    const op = req.call.name.slice("secure.".length);
    if (op.startsWith("mls."))
      return this.explicit.device(req, d, a, this.textHash, (id) => this.handles.known(id));
    if (action === "permit") {
      fields(a, "challenge", "approved");
      need(
        op === "sessions.open" &&
          this.challenge &&
          d.ref === this.reference &&
          d.device === this.deviceId &&
          d.session === this.session &&
          d.permission === row(this.challenge.scope).permission &&
          same(a.challenge, this.challenge) &&
          same(a.approved, this.challenge.scope),
      );
      return this.once(action);
    }
    const grant = this.bound(req, d);
    if (outbox(op)) return this.outboxDevice(op, action, grant, input, a);
    this.sync(op, grant);
    if (this.attempt) need(action === "mlsSettleDelivery" && this.attempt.phase === "received");
    if (one(op, "members.invite", "members.remove"))
      need(one(action, "mlsGroupSummary", "mlsJoinFromWelcome", "mlsProcessCommit"));
    if (action === "mlsGenerateKeyPackages") {
      fields(a, "count");
      need(op === "sessions.open" && number(this.state?.available) < 2 && a.count === 2);
      this.once(action);
      this.count = 2;
      return;
    }
    need(a.groupIdB64 === b64(grant.session));
    switch (action) {
      case "mlsCreateGroup":
        fields(a, "groupIdB64");
        need(this.manager(grant) && this.state?.initialized === false);
        return this.once(action);
      case "mlsGroupSummary":
        fields(a, "groupIdB64");
        return;
      case "mlsJoinFromWelcome":
        return this.join(a);
      case "mlsPendingMembership": {
        fields(a, "groupIdB64", "epoch", "treeHash", "pending");
        need(
          this.manager(grant) &&
            number(a.epoch) === this.groupEpoch &&
            text(a.treeHash) === this.tree,
        );
        if (a.pending !== undefined) {
          const pending = row(a.pending);
          fields(
            pending,
            "commitB64",
            "nextTreeHash",
            "addedDevices",
            "removedDevices",
            "welcomeB64",
          );
          this.transition(grant, { ...pending, expectedEpoch: this.groupEpoch });
          this.recovery = pending;
        } else this.recovery = undefined;
        return;
      }
      case "mlsProcessCommit":
        fields(a, "groupIdB64", "commitB64", "treeHash");
        need(this.commits.get(text(a.commitB64)) === text(a.treeHash));
        this.commits.delete(text(a.commitB64));
        return;
      case "mlsPrepareAddMember":
        fields(a, "groupIdB64", "packageB64");
        need(
          this.manager(grant) &&
            this.revoked.size === 0 &&
            this.claim &&
            this.claim.packageB64 === text(a.packageB64),
        );
        this.prepared = id(this.claim.deviceId);
        return;
      case "mlsPrepareRemoveMember": {
        fields(a, "groupIdB64", "target");
        const target = row(a.target);
        fields(target, "instanceId", "userId", "deviceId");
        need(this.manager(grant) && this.revoked.has(id(target.deviceId)));
        this.prepared = id(target.deviceId);
        return;
      }
      case "mlsConfirmPendingCommit":
        fields(a, "groupIdB64", "commitB64", "treeHash", "epoch");
        need(
          this.confirmed &&
            this.confirmed.commit === a.commitB64 &&
            this.confirmed.hash === a.treeHash &&
            this.confirmed.epoch + 1 === a.epoch,
        );
        this.confirmed = undefined;
        return;
      case "mlsDiscardPendingCommit":
        fields(a, "groupIdB64", "commitB64");
        need(
          this.pending &&
            this.pending.commit === a.commitB64 &&
            this.spent.has(`conflict:${this.pending.commit}`),
        );
        this.pending = undefined;
        return;
      case "mlsOpenDelivery": {
        fields(a, "groupIdB64", "ciphertextB64");
        const item = this.inbox.get(text(a.ciphertextB64));
        need(
          item &&
            (op === "history.status" ||
              (item.message === input.id &&
                ((op === "messages.read" && !item.file) ||
                  (op === "attachments.open" && item.file)))),
        );
        return;
      }
      case "mlsSettleDelivery":
        fields(a, "groupIdB64", "id", "ciphertextB64");
        need(
          this.attempt?.phase === "received" &&
            this.receipt &&
            a.id === this.receipt.id &&
            this.queue &&
            a.ciphertextB64 === this.queue.ciphertext,
        );
        this.once(action);
        this.attempt.phase = "settled";
        return;
      case "mlsPendingDelivery":
        fields(a, "groupIdB64", "id", "delivery");
        need(op === "messages.retry" && id(a.id) === input.id);
        break;
      case "mlsQueueDelivery": {
        fields(a, "groupIdB64", "id", "plaintextHash", "aadB64", "fileId", "delivery");
        const message = id(a.id);
        if (op === "messages.send") {
          need(
            (input.id === undefined || input.id === message) &&
              a.fileId === undefined &&
              text(a.plaintextHash) === this.textHash,
          );
        } else need(op === "attachments.prepare" && this.file?.staged && a.fileId === this.file.id);
        const aad = [
          "daydream.delivery/1",
          grant.session,
          "room",
          message,
          null,
          null,
          ...(a.fileId ? [a.fileId] : []),
        ];
        need(a.aadB64 === btoa(JSON.stringify(aad)));
        break;
      }
      default:
        throw Error("OPERATION_DENIED");
    }
    need(
      this.state?.joined === true &&
        this.state.managerAvailable === true &&
        !this.revoked.size &&
        this.groupEpoch !== undefined,
    );
    if (action === "mlsPendingDelivery" && !a.delivery) return this.once("queue");
    const delivery = row(a.delivery);
    fields(delivery, "epoch", "ciphertextB64", "fileId");
    if (action === "mlsQueueDelivery")
      need(a.fileId === delivery.fileId && delivery.epoch === this.groupEpoch);
    const sender = {
      id: id(a.id),
      file: delivery.fileId === undefined ? undefined : id(delivery.fileId),
      epoch: number(delivery.epoch),
      ciphertext: text(delivery.ciphertextB64),
    };
    this.once("queue");
    this.queue = sender;
  }
}
