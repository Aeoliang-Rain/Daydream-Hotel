/** Per-ticket MLS membership authority. Only the browser backend supplies
 * authenticated replies. No keys, messages or commit bodies are retained. */
import type { BusinessRequest } from "./local-business.js";

type Fields = Record<string, unknown>;
const scoped = new Set([
  "post",
  "encrypt",
  "addMember",
  "removeMember",
  "selfUpdate",
  "shareHistory",
]);
const receipts = new Set([
  "mlsGroupStatus",
  "mlsSubmitCommit",
  "mlsPrepareHistory",
  "mlsCreateGroup",
  "mlsClaimKeyPackage",
]);
const maxRemovals = 256;
const maxAttempts = 5;

function need(value: unknown): asserts value {
  if (!value) throw Error("OPERATION_DENIED");
}
function row(value: unknown): Fields {
  need(value && typeof value === "object" && !Array.isArray(value));
  return value as Fields;
}
function id(value: unknown) {
  need(
    typeof value === "string" &&
      /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(value) &&
      value !== "00000000-0000-0000-0000-000000000000",
  );
  return value;
}
function epoch(value: unknown) {
  need(typeof value === "number" && Number.isSafeInteger(value) && value >= 0);
  return value;
}

class Removals {
  epoch = 0;
  remaining = new Set<string>();
  private readonly completed = new Set<string>();
  private pending?: string;
  private retry?: string;
  private attempts = 0;

  refresh(result: Fields, sender: string) {
    const next = epoch(result.epoch);
    need(next >= this.epoch && (!this.pending || next > this.epoch));
    const list = result.revokedDeviceIds;
    need(Array.isArray(list) && list.length + this.completed.size <= maxRemovals);
    const remaining = new Set<string>();
    for (const item of list) {
      const device = id(item);
      need(device !== sender && !this.completed.has(device) && !remaining.has(device));
      remaining.add(device);
    }
    const prior = this.pending ?? this.retry;
    if (prior)
      need(
        remaining.size === this.remaining.size && list.every((item) => this.remaining.has(item)),
      );
    this.retry = prior;
    this.pending = undefined;
    if (!this.retry) this.attempts = 0;
    this.epoch = next;
    this.remaining = remaining;
  }

  begin(device: string, expected: number) {
    need(
      !this.pending &&
        (!this.retry || this.retry === device) &&
        this.attempts < maxAttempts &&
        expected === this.epoch &&
        this.remaining.has(device),
    );
    this.pending = device;
    this.attempts++;
  }

  confirm(m: Fields, result: Fields) {
    need(
      this.pending &&
        Array.isArray(m.removedDevices) &&
        m.removedDevices.length === 1 &&
        m.removedDevices[0] === this.pending &&
        m.expectedEpoch === this.epoch &&
        epoch(result.epoch) === this.epoch + 1 &&
        result.treeHash === m.nextTreeHash,
    );
    this.remaining.delete(this.pending);
    this.completed.add(this.pending);
    this.epoch++;
    this.pending = undefined;
    this.retry = undefined;
    this.attempts = 0;
  }
}

export class MlsAuthority {
  private sender?: string;
  private historyPrepared = false;
  private pair?: string;
  private pairReady = false;
  private claim?: { device: string; traveler: string };
  private removals?: Removals;

  // Only an individual, previously attested removal may replace the ordinary
  // once-per-command rule. Keep all explicit membership operations one-shot.
  command(verb: string, cmd: string, args: Fields, m: Fields, members: boolean): boolean {
    if (!scoped.has(verb)) return false;
    const sender = id(m.deviceId);
    need(!this.sender || this.sender === sender);
    const group = id(args.groupId);
    const history = verb === "shareHistory";
    if (history) {
      switch (cmd) {
        case "mlsPrepareHistory":
          need(!this.historyPrepared);
          break;
        case "mlsCreateGroup":
          need(this.historyPrepared && !this.pair && id(m.groupId) !== group);
          break;
        case "mlsClaimKeyPackage":
          need(this.pair && !this.pairReady);
          break;
        case "mlsSubmitCommit":
          need(this.pair === id(m.groupId) && !this.pairReady && m.expectedEpoch === 0);
          break;
        case "mlsGroupStatus":
        case "mlsFetchCommits":
          need(this.pairReady && this.pair === id(m.groupId));
          break;
        case "mlsPostMessage":
          need(this.pairReady && this.pair === id(m.transportGroup));
          break;
      }
    }
    if (cmd === "mlsPostMessage" && verb === "post")
      need(this.removals && !this.removals.remaining.size && this.removals.epoch === m.epoch);
    if (cmd === "mlsSubmitCommit") {
      const added = m.addedDevices;
      const removed = m.removedDevices;
      need(Array.isArray(added) && Array.isArray(removed));
      if (history || verb === "addMember") {
        const item = row(added[0]);
        const mode = history ? "after_join" : (args.historyMode ?? "after_join");
        need(
          this.claim &&
            !removed.length &&
            added.length === 1 &&
            item.deviceId === this.claim.device &&
            item.travelerId === this.claim.traveler &&
            item.historyMode === mode,
        );
      } else {
        need(!added.length && m.welcomeB64 == null);
        if (verb === "selfUpdate") need(!removed.length);
        else {
          need(removed.length === 1 && members);
          const device = id(removed[0]);
          if (verb === "post" || verb === "encrypt") {
            need(this.removals);
            this.removals.begin(device, epoch(m.expectedEpoch));
            return true;
          }
          const target = Object.hasOwn(args, "targetDevice")
            ? args.targetDevice
            : row(args.target).deviceId;
          need(verb === "removeMember" && device === id(target) && device !== sender);
        }
      }
    }
    this.sender = sender;
    return false;
  }

  accepted(request: BusinessRequest, cmd: string, d: Fields, value: unknown, members: boolean) {
    if (!receipts.has(cmd)) return;
    const verb = request.call.name.slice("secure.mls.".length);
    if (!scoped.has(verb)) return;
    const args = request.call.input;
    const reply = row(value);
    need(
      d.source === request.module &&
        reply.epoch === d.epoch &&
        (reply.state === "CURRENT" || reply.state === "UPDATE_AVAILABLE"),
    );
    const result = row(reply.result);
    const m = row(d.mls);
    const sender = id(m.deviceId);
    need(this.sender === sender);
    if (cmd === "mlsGroupStatus" && (verb === "post" || verb === "encrypt")) {
      need(m.groupId === args.groupId && result.groupId === m.groupId);
      // Reject before the host stages any membership change in its vault.
      need(members || (Array.isArray(result.revokedDeviceIds) && !result.revokedDeviceIds.length));
      const grant = this.removals ?? new Removals();
      grant.refresh(result, sender);
      this.removals = grant;
    } else if (cmd === "mlsSubmitCommit" && (verb === "post" || verb === "encrypt")) {
      need(this.removals && m.groupId === args.groupId);
      this.removals.confirm(m, result);
    } else if (cmd === "mlsPrepareHistory" && verb === "shareHistory") {
      need(
        !this.historyPrepared &&
          result.targetDeviceId === args.targetDeviceId &&
          row(result.source).id === args.sourceId,
      );
      if (result.transportGroup !== null) {
        this.pair = id(result.transportGroup);
        this.pairReady = true;
      }
      this.historyPrepared = true;
    } else if (cmd === "mlsCreateGroup" && verb === "shareHistory") {
      need(this.historyPrepared && !this.pair && result.groupId === m.groupId);
      this.pair = id(result.groupId);
    } else if (cmd === "mlsClaimKeyPackage") {
      need(result.deviceId === m.targetDevice);
      this.claim = { device: id(result.deviceId), traveler: id(result.travelerId) };
    } else if (cmd === "mlsSubmitCommit" && verb === "shareHistory") {
      need(this.pair === id(m.groupId) && result.epoch === 1);
      this.pairReady = true;
    }
  }
}
