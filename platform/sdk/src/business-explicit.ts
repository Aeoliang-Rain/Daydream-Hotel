/** Per-call authority for explicit MLS operations. The hotel backend supplies
 * the request and accepted network receipts. Room handles are never valid. */
import type { BusinessRequest } from "./local-business.js";

type Row = Record<string, unknown>;
const one = (v: unknown, ...choices: string[]) => typeof v === "string" && choices.includes(v);
function need(v: unknown): asserts v {
  if (!v) throw Error("OPERATION_DENIED");
}
function row(v: unknown): Row {
  need(v && typeof v === "object" && !Array.isArray(v));
  return v as Row;
}
function list(v: unknown, max: number) {
  need(Array.isArray(v) && v.length <= max);
  return v as unknown[];
}
function fields(v: Row, ...keys: string[]) {
  need(Object.keys(v).every((k) => keys.includes(k)));
}
function text(v: unknown) {
  need(typeof v === "string" && v.length);
  return v;
}
function num(v: unknown) {
  need(typeof v === "number" && Number.isSafeInteger(v) && v >= 0);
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
function tree(v: unknown) {
  const s = text(v);
  need(/^[0-9a-f]{64}$/i.test(s));
  return s.toLowerCase();
}
function groupId(v: unknown) {
  const s = text(v);
  need(/^[A-Za-z0-9+/]{22}==$/.test(s));
  const raw = atob(s);
  need(raw.length === 16 && s === btoa(raw));
  const h = Array.from(raw, (c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join("");
  return id(
    [h.slice(0, 8), h.slice(8, 12), h.slice(12, 16), h.slice(16, 20), h.slice(20)].join("-"),
  );
}
function address(input: Row, aad: unknown, history: boolean) {
  const raw = text(aad);
  need(/^[A-Za-z0-9+/=]{1,512}$/.test(raw));
  let coordinates: unknown;
  try {
    coordinates = JSON.parse(atob(raw));
  } catch {
    throw Error("OPERATION_DENIED");
  }
  const message = id(list(coordinates, 6)[3]);
  const route = text(input.route);
  need(/^[a-z][a-z0-9_.-]{0,63}$/.test(route));
  need(
    raw ===
      btoa(
        JSON.stringify([
          "daydream.delivery/1",
          id(input.groupId),
          route,
          message,
          history ? id(input.sourceId) : null,
          history ? id(input.targetDeviceId) : null,
        ]),
      ),
  );
  return message;
}
type Pending = {
  group: string;
  epoch: number;
  commit: string;
  hash: string;
  welcome?: string;
  target?: string;
  stage: "prepared" | "sent" | "confirmed" | "conflict";
};
type Replay = { group: string; commit: string; hash: string; epoch: number };

export class ExplicitAuthority {
  private sender?: string;
  private created?: string;
  private pair?: string;
  private newPair = false;
  private createdReceipt = false;
  private claim?: Row;
  private pending?: Pending;
  private status?: { group: string; epoch: number; revoked: Set<string> };
  private readonly welcomes = new Map<string, Row>();
  private readonly packets = new Map<string, string>();
  private readonly readable = new Set<string>();
  private readonly once = new Set<string>();
  private replay: Replay[] = [];
  private readonly caughtUp = new Set<string>();
  private conflict?: { group: string; epoch: number; through: number };
  private delivery?: Row;
  private stored?: Row;

  private consume(key: string) {
    need(!this.once.has(key));
    this.once.add(key);
  }
  private senderId(device: unknown) {
    const who = id(device);
    need(!this.sender || this.sender === who);
    this.sender = who;
    return who;
  }
  private known(group: string) {
    return (
      this.readable.has(group) ||
      Array.from(this.welcomes.values()).some((w) => w.groupId === group)
    );
  }
  private group(verb: string, input: Row, group: string) {
    if (one(verb, "fetch", "syncWelcomes")) return this.known(group);
    if (verb === "shareHistory") return this.pair === group;
    return input.groupId === group;
  }

  // Called in addition to the general command and membership checks.
  command(verb: string, cmd: string, input: Row, m: Row) {
    this.senderId(m.deviceId);
    need(!this.once.has("posted"));
    switch (cmd) {
      case "mlsCreateGroup":
        need(id(m.groupId) === this.created);
        break;
      case "mlsPublishKeyPackages":
        need(this.once.has("packages") && list(m.packagesB64, 16).length === 16);
        break;
      case "mlsFetchWelcomes":
        if (verb === "fetch") need(this.once.has("messages"));
        break;
      case "mlsAckWelcome": {
        const w = this.welcomes.get(id(m.welcomeId));
        need(w && this.caughtUp.has(id(w.groupId)) && !this.replay.length);
        this.consume(`ack:${m.welcomeId}`);
        break;
      }
      case "mlsGroupStatus":
        need(this.group(verb, input, id(m.groupId)) && !this.pending && !this.conflict);
        break;
      case "mlsFetchCommits": {
        const group = id(m.groupId);
        const after = num(m.afterEpoch);
        need(this.group(verb, input, group) && !this.pending && !this.replay.length);
        if (this.conflict) need(this.conflict.group === group && this.conflict.epoch === after);
        else need(!one(verb, "addMember", "removeMember", "selfUpdate"));
        if (verb === "syncCommits" && !this.once.has("page") && input.afterEpoch !== undefined)
          need(after === input.afterEpoch);
        this.once.add("page");
        break;
      }
      case "mlsClaimKeyPackage":
        need(!this.claim && !this.pending && !this.conflict && !this.once.has("changed"));
        break;
      case "mlsSubmitCommit": {
        const p = this.pending;
        need(
          p?.stage === "prepared" &&
            p.group === m.groupId &&
            p.commit === m.commitB64 &&
            p.epoch === m.expectedEpoch &&
            p.hash === tree(m.nextTreeHash) &&
            (m.welcomeB64 ?? undefined) === p.welcome,
        );
        if (p.target)
          need(
            (p.welcome
              ? row(list(m.addedDevices, 1)[0]).deviceId
              : list(m.removedDevices, 1)[0]) === p.target,
          );
        break;
      }
      case "mlsPostMessage":
        need(
          this.delivery &&
            this.delivery.id === m.id &&
            this.delivery.epoch === m.epoch &&
            this.delivery.ciphertextB64 === m.ciphertextB64 &&
            this.delivery.group === m.transportGroup,
        );
        break;
    }
  }
  issued(cmd: string) {
    if (cmd === "mlsSubmitCommit") {
      need(this.pending?.stage === "prepared");
      this.pending.stage = "sent";
    }
    if (cmd === "mlsPostMessage") this.consume("posted");
  }
  private commits(group: string, after: number, items: unknown) {
    const next: Replay[] = [];
    let cursor = after;
    for (const raw of list(items, 128)) {
      const c = row(raw);
      need(num(c.epoch) === cursor + 1 && id(c.actorDevice));
      next.push({ group, commit: text(c.commitB64), hash: tree(c.treeHash), epoch: ++cursor });
    }
    return next;
  }
  conflictReceipt(m: Row, result: Row) {
    const p = this.pending;
    need(
      p?.stage === "sent" &&
        p.commit === m.commitB64 &&
        p.epoch === m.expectedEpoch &&
        p.group === m.groupId &&
        p.hash === tree(m.nextTreeHash) &&
        this.sender === m.deviceId &&
        result.error === "MLS_EPOCH_CONFLICT" &&
        num(result.currentEpoch) > p.epoch,
    );
    const page = this.commits(p.group, p.epoch, result.missingCommits);
    const first = page[0];
    const last = page.at(-1);
    need(first && last && last.epoch <= num(result.currentEpoch));
    if (first.commit === p.commit) {
      need(
        p.hash === first.hash &&
          row(list(result.missingCommits, 128)[0]).actorDevice === this.sender,
      );
      return { epoch: first.epoch, treeHash: m.nextTreeHash };
    }
    p.stage = "conflict";
    this.conflict = { group: p.group, epoch: p.epoch, through: num(result.currentEpoch) };
    this.replay = page;
  }
  result(req: BusinessRequest, cmd: string, m: Row, result: Row) {
    const verb = req.call.name.slice("secure.mls.".length);
    const input = req.call.input;
    const device = this.senderId(m.deviceId);
    switch (cmd) {
      case "mlsCreateGroup":
        need(result.groupId === this.created && result.groupId === m.groupId);
        this.createdReceipt = true;
        if (verb === "shareHistory") this.pair = id(result.groupId);
        break;
      case "mlsFetchWelcomes": {
        // Only manual sync may consume the entire device inbox. A fetch
        // may join its own group and this page's directed transports.
        const grants = new Map<string, Row>();
        for (const raw of list(result.welcomes, 64)) {
          const w = row(raw);
          const group = id(w.groupId);
          text(w.welcomeB64);
          num(w.epoch);
          const key = id(w.id);
          if (
            verb === "syncWelcomes" ||
            (verb === "fetch" &&
              this.once.has("messages") &&
              (group === input.groupId || this.readable.has(group)))
          )
            grants.set(key, w);
        }
        this.welcomes.clear();
        for (const [k, w] of grants) this.welcomes.set(k, w);
        this.once.add("welcomes");
        break;
      }
      case "mlsFetchMessages":
      case "mlsPrepareHistory": {
        const history = cmd === "mlsPrepareHistory";
        const packets = new Map<string, string>();
        for (const raw of history ? [result.source] : list(result.messages, 16)) {
          const item = row(raw);
          const group = id(item.transportGroup);
          need(item.groupId === input.groupId && item.route === input.route && id(item.id));
          if (group === item.groupId) need(item.sourceId === null && item.targetDeviceId === null);
          else need(!history && id(item.sourceId) && item.targetDeviceId === device);
          if (history)
            need(item.id === input.sourceId && result.targetDeviceId === input.targetDeviceId);
          packets.set(text(item.ciphertextB64), group);
        }
        if (history) {
          this.newPair = result.transportGroup === null;
          if (!this.newPair) {
            const pair = id(result.transportGroup);
            need(pair !== input.groupId);
            this.pair = pair;
          }
        } else {
          // An empty authenticated page still covers the requested group.
          id(input.groupId);
          this.consume("messages");
        }
        for (const [cipher, group] of packets) {
          this.packets.set(cipher, group);
          this.readable.add(group);
        }
        break;
      }
      case "mlsFetchCommits": {
        const group = id(m.groupId);
        this.replay = this.commits(group, num(m.afterEpoch), result.commits);
        if (this.conflict)
          need(this.replay.length && this.replay.at(-1)!.epoch <= this.conflict.through);
        this.caughtUp.delete(group);
        if (result.hasMore !== true) this.caughtUp.add(group);
        break;
      }
      case "mlsClaimKeyPackage":
        need(
          result.deviceId === m.targetDevice && id(result.travelerId) && text(result.packageB64),
        );
        this.claim = result;
        break;
      case "mlsGroupStatus": {
        const group = id(m.groupId);
        need(result.groupId === group);
        const revoked = list(result.revokedDeviceIds, 256).map(id);
        need(!revoked.includes(device) && new Set(revoked).size === revoked.length);
        this.status = { group, epoch: num(result.epoch), revoked: new Set(revoked) };
        break;
      }
      case "mlsSubmitCommit": {
        const p = this.pending;
        need(
          p?.stage === "sent" &&
            p.group === m.groupId &&
            p.commit === m.commitB64 &&
            result.epoch === p.epoch + 1 &&
            tree(result.treeHash) === p.hash,
        );
        p.stage = "confirmed";
        break;
      }
      case "mlsPostMessage": {
        need(
          this.delivery &&
            result.stored === true &&
            result.id === this.delivery.id &&
            result.groupId === input.groupId &&
            result.route === input.route &&
            result.transportGroup === this.delivery.group &&
            result.epoch === this.delivery.epoch &&
            num(result.seq) > 0,
        );
        this.stored = result;
        break;
      }
    }
  }
  presentation(req: BusinessRequest, value: unknown) {
    if (!one(req.call.name, "secure.mls.post", "secure.mls.shareHistory")) return;
    const v = row(value);
    if (typeof v.error === "string") {
      fields(v, "error");
      return;
    }
    need(
      this.stored &&
        v.stored === true &&
        v.id === this.stored.id &&
        v.seq === this.stored.seq &&
        v.groupId === this.stored.groupId,
    );
    if (req.call.name === "secure.mls.shareHistory") need(v.sourceId === req.call.input.sourceId);
  }
  device(
    req: BusinessRequest,
    d: Row,
    a: Row,
    binding: string | undefined,
    managed: (id: string) => boolean,
  ) {
    need(
      ["session", "ref", "permission", "ticket"].every((k) => !Object.hasOwn(d, k)) &&
        !this.once.has("posted"),
    );
    const device = this.senderId(d.device);
    const input = req.call.input;
    const verb = req.call.name.slice("secure.mls.".length);
    const op = text(d.op);
    if (op === "mlsGenerateKeyPackages") {
      fields(a, "count");
      need(
        a.count === 16 &&
          (verb === "ensureKeyPackages" ||
            (one(verb, "createGroup", "shareHistory") && this.createdReceipt) ||
            (one(verb, "syncWelcomes", "fetch") && this.once.has("welcomes"))),
      );
      return this.consume("packages");
    }
    const group = groupId(a.groupIdB64);
    need(!managed(group));
    const direct = group === input.groupId;
    const send = one(verb, "post", "encrypt");
    const history = verb === "shareHistory";
    const status = this.status;
    const valid = this.group(verb, input, group);
    switch (op) {
      case "mlsCreateGroup":
        fields(a, "groupIdB64");
        need(
          (verb === "createGroup" && (input.groupId === undefined || direct)) ||
            (history && !direct && this.newPair && this.once.has("source")),
        );
        this.consume(op);
        this.created = group;
        return;
      case "mlsJoinFromWelcome": {
        fields(a, "groupIdB64", "epoch", "welcomeB64");
        need(one(verb, "fetch", "syncWelcomes"));
        const w = [...this.welcomes.values()].find(
          (w) =>
            w.groupId === group && w.epoch === num(a.epoch) && w.welcomeB64 === text(a.welcomeB64),
        );
        need(w);
        return this.consume(`join:${w.id}`);
      }
      case "mlsGroupSummary":
        fields(a, "groupIdB64");
        need(
          valid &&
            (send ||
              history ||
              one(verb, "summary", "fetch", "syncWelcomes") ||
              (verb === "removeMember" && input.targetDevice !== undefined) ||
              (verb === "syncCommits" && input.afterEpoch === undefined)),
        );
        if (!send && !history && !one(verb, "fetch", "syncWelcomes")) this.consume(op);
        return;
      case "mlsDecryptApplication":
        fields(a, "groupIdB64", "ciphertextHash");
        need(
          direct &&
            verb === "decrypt" &&
            text(input.ciphertextB64) &&
            text(a.ciphertextHash) === binding,
        );
        return this.consume(op);
      case "mlsExportSecret": {
        fields(a, "groupIdB64", "labelB64", "contextB64", "len");
        need(
          direct &&
            verb === "exportSnapshotKey" &&
            a.len === 32 &&
            a.labelB64 === btoa("ddh-snapshot"),
        );
        const bytes = new Uint8Array(8);
        new DataView(bytes.buffer).setBigUint64(0, BigInt(num(input.epoch)));
        need(a.contextB64 === btoa(String.fromCharCode(...bytes)));
        return this.consume(op);
      }
      case "mlsOpenDelivery": {
        fields(a, "groupIdB64", "ciphertextB64", "historySource");
        const cipher = text(a.ciphertextB64);
        need(this.packets.get(cipher) === group);
        if (history) {
          need(direct && a.historySource === true);
          this.consume("source");
        } else need(verb === "fetch" && !Object.hasOwn(a, "historySource"));
        this.packets.delete(cipher);
        return;
      }
      case "mlsProcessCommit": {
        fields(a, "groupIdB64", "commitB64", "treeHash");
        const item = this.replay[0];
        need(
          item &&
            !this.pending &&
            item.group === group &&
            item.commit === a.commitB64 &&
            item.hash === tree(a.treeHash),
        );
        this.replay.shift();
        if (this.conflict) {
          this.conflict.epoch = item.epoch;
          if (item.epoch === this.conflict.through) this.conflict = undefined;
        }
        return;
      }
      case "mlsConfirmPendingCommit": {
        fields(a, "groupIdB64", "commitB64", "treeHash", "epoch");
        const p = this.pending;
        need(
          p?.stage === "confirmed" &&
            p.group === group &&
            p.commit === a.commitB64 &&
            p.epoch + 1 === a.epoch &&
            p.hash === tree(a.treeHash),
        );
        if (send) {
          need(status?.group === group && p.target && status.revoked.delete(p.target));
          status.epoch = p.epoch + 1;
        } else this.once.add("changed");
        this.pending = undefined;
        return;
      }
      case "mlsDiscardPendingCommit": {
        fields(a, "groupIdB64", "commitB64");
        const p = this.pending;
        need(p?.stage === "conflict" && p.group === group && p.commit === a.commitB64);
        this.pending = undefined;
        if (send) this.status = undefined;
        return;
      }
    }
    need(valid && !this.pending && !this.conflict && !this.replay.length);
    if (op === "mlsEncryptApplication" || op === "mlsPrepareDelivery") {
      need(status?.group === group && !status.revoked.size);
      if (op === "mlsEncryptApplication") {
        fields(a, "groupIdB64", "plaintextHash", "aadHash");
        need(verb === "encrypt" && `${tree(a.plaintextHash)}:${tree(a.aadHash)}` === binding);
      } else {
        fields(a, "groupIdB64", "plaintextHash", "aadB64", "delivery", "historySource");
        if (history)
          need(
            a.historySource === true &&
              !Object.hasOwn(a, "plaintextHash") &&
              this.once.has("source"),
          );
        else
          need(
            verb === "post" &&
              !Object.hasOwn(a, "historySource") &&
              text(a.plaintextHash) === binding,
          );
        const message = address(input, a.aadB64, history);
        const output = row(a.delivery);
        fields(output, "epoch", "ciphertextB64");
        need(output.epoch === status.epoch && text(output.ciphertextB64) && !this.delivery);
        this.delivery = { ...output, id: message, group };
      }
      return this.consume(op);
    }
    need(!this.once.has("changed"));
    let target: string | undefined;
    if (op === "mlsPrepareAddMember") {
      fields(a, "groupIdB64", "packageB64", "bundle");
      need(
        (verb === "addMember" || (history && this.newPair)) &&
          this.claim &&
          this.claim.packageB64 === text(a.packageB64),
      );
      target = id(this.claim.deviceId);
      need(target === (history ? input.targetDeviceId : input.targetDevice));
    } else if (op === "mlsPrepareRemoveMember") {
      fields(a, "groupIdB64", "target", "bundle");
      const t = row(a.target);
      fields(t, "instanceId", "userId", "deviceId");
      target = id(t.deviceId);
      need(target !== device && id(t.userId) && id(t.instanceId));
      if (send) need(status?.group === group && status.revoked.has(target));
      else {
        need(verb === "removeMember");
        if (input.targetDevice !== undefined) need(target === input.targetDevice);
        else {
          const expected = row(input.target);
          need(
            t.instanceId === expected.instanceId &&
              t.userId === expected.userId &&
              target === expected.deviceId,
          );
        }
      }
    } else {
      fields(a, "groupIdB64", "bundle");
      need(op === "mlsPrepareSelfUpdate" && verb === "selfUpdate");
    }
    const b = row(a.bundle);
    fields(b, "commitB64", "nextTreeHashHex", "expectedEpoch", "welcomeB64");
    const epoch = num(b.expectedEpoch);
    if (send) need(status && epoch === status.epoch);
    const welcome = b.welcomeB64 === undefined ? undefined : text(b.welcomeB64);
    need((op === "mlsPrepareAddMember") === !!welcome);
    this.pending = {
      group,
      target,
      epoch,
      commit: text(b.commitB64),
      hash: tree(b.nextTreeHashHex),
      welcome,
      stage: "prepared",
    };
    this.claim = undefined;
  }
}
