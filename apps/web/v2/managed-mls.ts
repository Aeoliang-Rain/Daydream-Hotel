import type {
  Access,
  MlsMemberIdentity,
  MlsPrepared,
  SealedCommand,
  Summary,
} from "../../../platform/sdk/src/e2ee";
import { type MlsDelivery, createMlsDelivery } from "../../../platform/sdk/src/mls-delivery";
import type { Identity } from "./device-host";
import { type LocalVaultOp, createMlsHostSession, groupIdUuidToB64 } from "./mls-host";
import { coordinates, openDelivery } from "./mls-mailbox";

type Context = { app: string; session: string; epoch: string; roster: string };
export type RoomState = {
  context: Context;
  latest: string;
  available: number;
  devices: Identity[];
  owner: boolean;
  manager: boolean;
  managerAvailable: boolean;
  initialized: boolean;
  joined: boolean;
};
export type RoomItem = Summary & {
  message: string;
  attachment: boolean;
  context: Context;
  delivery?: MlsDelivery & { fileId?: string };
};
type Queued = { epoch: number; ciphertextB64: string; fileId?: string };
type Options = {
  session: string;
  access: Access;
  dream: string;
  epoch: number;
  device: Identity;
  call: <T>(action: string, params?: object) => Promise<T>;
  local: LocalVaultOp;
};

const route = "room";
const uuid = (value: unknown): value is string =>
  typeof value === "string" && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(value);
const invalid = () => Error("INVALID_MLS_RESPONSE");
const denied = () => Error("ROOM_ACCESS_DENIED");
const changed = () => Error("ROSTER_CHANGED");
const waiting = () => Error("RECIPIENT_NOT_READY");
const unavailable = () => Error("ROOM_MANAGER_UNAVAILABLE");

/** Only a known pending change can trigger membership recovery guidance. */
export class PendingMembershipChanged extends Error {
  constructor() {
    super("ROSTER_CHANGED");
  }
}

/** Created only after the backend reported an uncertain send and revalidated this grant. */
export class DeliveryUnconfirmed extends Error {
  constructor(readonly retryId: string) {
    super("DELIVERY_UNCONFIRMED");
  }
}

const same = (a: MlsMemberIdentity, b: MlsMemberIdentity) =>
  a.deviceId === b.deviceId && a.userId === b.userId && a.instanceId === b.instanceId;
const controls = new Set<SealedCommand>([
  "mlsPublishKeyPackages",
  "mlsClaimKeyPackage",
  "mlsCreateGroup",
  "mlsSubmitCommit",
  "mlsFetchWelcomes",
  "mlsAckWelcome",
  "mlsFetchCommits",
  "mlsGroupStatus",
]);

/** A private adapter for one approved hotel room. No raw MLS operation is exposed to the caller. */
export function createRoomMls(options: Options) {
  const { session: groupId, device, call, local } = options;
  const groupIdB64 = groupIdUuidToB64(groupId);
  const sending = options.access === "send";
  let synchronizedRoster: string | undefined;
  const mls = createMlsHostSession({
    managedRoom: groupId,
    controlCall: async <T>(command: SealedCommand, body: unknown) => {
      if (
        !controls.has(command) ||
        !body ||
        typeof body !== "object" ||
        ("groupId" in body && body.groupId !== groupId)
      )
        throw denied();
      const value = await call<T>("mls", { command, mls: { ...body, deviceId: device.deviceId } });
      if (
        command === "mlsAckWelcome" &&
        (!value || typeof value !== "object" || !("completed" in value) || value.completed !== true)
      )
        throw invalid();
      return value;
    },
    localOp: local,
    currentDevice: async () => device,
    trustedDevices: async () => {
      throw denied();
    },
    minKeyPackages: 2,
    replenishBatch: 2,
  });

  function inRoom(context: Context) {
    return (
      context?.app === options.dream &&
      context.session === groupId &&
      context.epoch === String(options.epoch) &&
      typeof context.roster === "string" &&
      context.roster.length > 0
    );
  }

  async function status() {
    const state = await call<RoomState>("status");
    if (
      !inRoom(state?.context) ||
      typeof state.latest !== "string" ||
      typeof state.owner !== "boolean" ||
      typeof state.manager !== "boolean" ||
      typeof state.managerAvailable !== "boolean" ||
      typeof state.initialized !== "boolean" ||
      typeof state.joined !== "boolean" ||
      (state.joined && !state.initialized) ||
      (state.manager && (!state.managerAvailable || (state.initialized && !state.joined))) ||
      (!state.initialized && (state.owner !== state.manager || !state.managerAvailable)) ||
      !Number.isSafeInteger(state.available) ||
      state.available < 0 ||
      !Array.isArray(state.devices) ||
      state.devices.length > 256 ||
      state.devices.some(
        (d) =>
          !uuid(d.deviceId) || !uuid(d.userId) || d.instanceId !== device.instanceId || d.revokedAt,
      ) ||
      new Set(state.devices.map((d) => d.deviceId)).size !== state.devices.length ||
      !state.devices.some((d) => same(d, device))
    )
      throw denied();
    if (!state.manager) synchronizedRoster = undefined;
    return state;
  }

  async function aligned() {
    const remote = await mls.control.groupStatus(groupId);
    let summary = await mls.groupSummary(groupId);
    if (summary.epoch < remote.epoch) {
      const sync = await mls.syncCommits(groupId, summary.epoch);
      if (sync.summary) summary = sync.summary;
    }
    const revoked = new Set(remote.revokedDeviceIds);
    const members = new Map(summary.members.map((m) => [m.deviceId, m]));
    if (
      summary.groupIdB64 !== groupIdB64 ||
      summary.epoch !== remote.epoch ||
      summary.treeHashHex.toLowerCase() !== remote.treeHash.toLowerCase() ||
      members.size !== summary.members.length ||
      members.size > 256 ||
      !summary.members.some((m) => same(m, device)) ||
      revoked.has(device.deviceId) ||
      revoked.size !== remote.revokedDeviceIds.length ||
      remote.revokedDeviceIds.some((id) => !members.has(id))
    )
      throw Error("MLS_GROUP_CHANGED");
    return { remote, members, revoked };
  }

  async function join(state: RoomState) {
    if (!state.joined) throw waiting();
    // Another device of the owner's account can manage membership only
    // after processing its own Welcome, just like any other joining device.
    if (!state.owner) {
      const result = await mls.syncWelcomes();
      if (result.quarantined || result.pending) throw invalid();
    }
    return aligned();
  }

  async function authorizeMembership() {
    if (!sending) throw denied();
    const state = await status();
    if (!state.managerAvailable) throw unavailable();
    if (!state.manager) throw denied();
    if (state.initialized) await join(state);
  }

  // Resume only an exact, still-authorized pending proposal. A newer remote
  // epoch was already processed above, including our own lost acknowledgement.
  async function manage(state: RoomState, initial: Awaited<ReturnType<typeof aligned>>) {
    let group = initial;
    const approved = new Map(state.devices.map((d) => [d.deviceId, d]));
    const { remote } = group;
    const pending = await local<MlsPrepared | null>("mlsPendingMembership", {
      groupIdB64,
      epoch: remote.epoch,
      treeHash: remote.treeHash,
    });
    if (pending) {
      const { bundle, addedDevices = [], removedDevices = [] } = pending;
      const [add] = addedDevices;
      const [remove] = removedDevices;
      if (
        bundle.groupIdB64 !== groupIdB64 ||
        bundle.expectedEpoch !== remote.epoch ||
        addedDevices.length + removedDevices.length !== 1 ||
        !(add
          ? add.historyMode === "after_join" && uuid(add.deviceId) && uuid(add.travelerId)
          : uuid(remove))
      )
        throw changed();
      if (
        add
          ? group.revoked.size > 0 ||
            group.members.has(add.deviceId) ||
            approved.get(add.deviceId)?.userId !== add.travelerId
          : !remove || !group.revoked.has(remove)
      )
        throw new PendingMembershipChanged();
      try {
        await mls.resumeMembership(groupId, pending);
      } catch (error) {
        if (error instanceof Error && error.message === "ROSTER_CHANGED")
          throw new PendingMembershipChanged();
        throw error;
      }
      group = await aligned();
    }
    const { members, revoked } = group;
    let mutated = false;
    for (const [id, member] of members) {
      const target = approved.get(id);
      if (!revoked.has(id) && (!target || !same(member, target))) throw changed();
    }
    // A removed device may already be approved again. Always remove its old
    // membership before issuing a fresh Welcome, even for the same account.
    for (const id of revoked) {
      await mls.removeMember(groupId, members.get(id)!, revoked);
      mutated = true;
      revoked.delete(id);
      members.delete(id);
    }
    for (const target of approved.values()) {
      if (!members.has(target.deviceId)) {
        await mls.addMember(groupId, target.deviceId, "after_join", target.userId);
        mutated = true;
      }
    }
    return mutated ? aligned() : group;
  }

  async function synchronize(initial: RoomState) {
    if (!initial.managerAvailable) throw unavailable();
    let state = initial;
    const roster = state.context.roster;
    if (!state.initialized && state.owner && state.manager && sending) {
      await mls.createGroup(groupId);
      state = await status();
      if (!state.managerAvailable) throw unavailable();
      if (state.context.roster !== roster) throw changed();
    }
    let group = await join(state);
    if (state.manager && sending) group = await manage(state, group);
    const current = await status();
    if (!current.managerAvailable) throw unavailable();
    if (!current.joined || current.context.roster !== roster || group.revoked.size) throw changed();
    if (
      group.members.size !== current.devices.length ||
      current.devices.some((d) => {
        const m = group.members.get(d.deviceId);
        return !m || !same(m, d);
      })
    )
      throw waiting();
    synchronizedRoster = roster;
    return group.remote.epoch;
  }

  async function observe(opening: boolean) {
    const state = await status();
    if (!state.managerAvailable) return state;
    if (opening && state.available < 2) {
      const result = await mls.ensureKeyPackages();
      if (!Number.isSafeInteger(result.available) || result.available < 1) throw invalid();
    }
    if (state.manager && sending && (opening || synchronizedRoster !== state.context.roster)) {
      try {
        await synchronize(state);
      } catch (error) {
        // Consent can be completed while a newly approved peer is still
        // publishing its KeyPackages. Sending itself always requires readiness.
        if (
          !(error instanceof Error) ||
          !["RECIPIENT_NOT_READY", "MLS_KEY_PACKAGE_EXHAUSTED"].includes(error.message)
        )
          throw error;
      }
    }
    return state;
  }

  async function unconfirmed(id: string, roster: string): Promise<never> {
    // The business backend independently binds this exact packet to the
    // dispatch. If offline, do not surface an id based on a stale approval.
    const current = await status().catch((error: unknown) => {
      if (
        error instanceof TypeError ||
        (error instanceof Error &&
          (error.name === "TimeoutError" ||
            [
              "OFFLINE",
              "CONNECTION_FAILED",
              "REQUEST_TIMEOUT",
              "UPSTREAM_UNAVAILABLE",
              "BROWSER_BACKEND_UNAVAILABLE",
            ].includes(error.message)))
      )
        throw Error("DELIVERY_STATUS_UNKNOWN");
      throw error;
    });
    if (!current.joined) throw denied();
    if (!current.managerAvailable) throw unavailable();
    if (current.context.roster !== roster) throw changed();
    throw new DeliveryUnconfirmed(id);
  }

  async function send(id: string, text?: string, reviewed?: RoomState, fileId?: string) {
    if (!sending || !uuid(id) || (fileId !== undefined && !uuid(fileId))) throw denied();
    const state = await status();
    const { roster } = state.context;
    if (fileId && reviewed?.context.roster !== roster) throw changed();
    const epoch = await synchronize(state);
    const address = { groupId, route, id };
    let packet: Queued | null;
    if (text === undefined) {
      packet = await local<Queued | null>("mlsPendingDelivery", { groupIdB64, id });
      if (!packet) throw Error("MISSING_KEY");
    } else {
      const plaintext = new TextEncoder().encode(text);
      const aad = new TextEncoder().encode(coordinates(address, fileId));
      try {
        packet = await local<Queued>("mlsQueueDelivery", {
          groupIdB64,
          id,
          plaintext,
          aad,
          ...(fileId ? { fileId } : {}),
        });
      } finally {
        plaintext.fill(0);
        aad.fill(0);
      }
      if (packet?.epoch !== epoch || packet.fileId !== fileId) throw invalid();
    }
    const { ciphertextB64, fileId: file } = packet;
    if (packet.epoch > epoch || (file !== undefined && !uuid(file))) throw invalid();
    const transport = createMlsDelivery(async <T>(command: SealedCommand, body: unknown) => {
      if (command !== "mlsPostMessage" || !body || typeof body !== "object") throw denied();
      try {
        return await call<T>("send", {
          roster,
          delivery: { ...body, ...(file ? { fileId: file } : {}) },
        });
      } catch (error) {
        if (!(error instanceof Error) || error.message !== "DELIVERY_TRANSPORT_LOST") throw error;
        return unconfirmed(id, roster);
      }
    });
    const receipt = await transport.postMessage({
      ...address,
      transportGroup: groupId,
      epoch: packet.epoch,
      ciphertextB64,
    });
    if ((await local<boolean>("mlsSettleDelivery", { groupIdB64, id, ciphertextB64 })) !== true)
      throw invalid();
    return { id, sequence: String(receipt.seq) };
  }

  async function outbox() {
    if (!sending || !(await status()).joined) throw denied();
    const entries = await local<{ id: string; attachment: boolean }[]>("mlsListPendingDeliveries", {
      groupIdB64,
    });
    if (
      !Array.isArray(entries) ||
      entries.length > 32 ||
      entries.some(
        (entry, i) =>
          !uuid(entry?.id) ||
          typeof entry.attachment !== "boolean" ||
          (i > 0 && entries[i - 1]!.id >= entry.id),
      )
    )
      throw invalid();
    return { pending: entries.map(({ id, attachment }) => ({ id, attachment })) };
  }

  async function discard(id: string) {
    if (!sending || !uuid(id) || !(await status()).joined) throw denied();
    const packet = await local<Queued | null>("mlsPendingDelivery", { groupIdB64, id });
    if (!packet) throw Error("MISSING_KEY");
    const cleared = await local<boolean>("mlsDiscardDelivery", {
      groupIdB64,
      id,
      ciphertextB64: packet.ciphertextB64,
    });
    if (cleared !== true) throw invalid();
    return { completed: true };
  }

  function validate(item: RoomItem) {
    const p = item?.delivery;
    if (
      !inRoom(item?.context) ||
      !uuid(item.id) ||
      item.id !== item.message ||
      typeof item.own !== "boolean" ||
      typeof item.attachment !== "boolean" ||
      !["SEALED", "RETRACTED", "SENDER_REVOKED", "MISSING_KEY"].includes(item.state) ||
      (item.state !== "SEALED" && (p !== undefined || item.attachment)) ||
      (item.state === "SEALED" && !p)
    )
      throw invalid();
    if (
      p &&
      (p.groupId !== groupId ||
        p.transportGroup !== groupId ||
        p.route !== route ||
        p.id !== item.message ||
        !Number.isSafeInteger(p.seq) ||
        p.seq < 1 ||
        String(p.seq) !== item.sequence ||
        !Number.isSafeInteger(p.epoch) ||
        p.epoch < 0 ||
        !uuid(p.senderId) ||
        !uuid(p.senderDevice) ||
        item.own !== (p.senderId === device.userId) ||
        p.sourceId !== null ||
        p.targetDeviceId !== null ||
        typeof p.ciphertextB64 !== "string" ||
        !p.ciphertextB64.length ||
        p.ciphertextB64.length > 87384 ||
        item.attachment !== (p.fileId !== undefined) ||
        (p.fileId !== undefined && !uuid(p.fileId)))
    )
      throw invalid();
  }

  async function list(after: string, refresh: boolean) {
    if (sending || typeof after !== "string" || !/^\d{1,19}$/.test(after)) throw denied();
    const state = refresh ? await status() : undefined;
    if (state?.joined) await join(state);
    const { items } = await call<{ items: RoomItem[] }>("list", { after });
    if (!Array.isArray(items) || items.length > 20) throw invalid();
    let cursor = BigInt(after);
    for (const item of items) {
      validate(item);
      if (state && item.context.roster !== state.context.roster) throw changed();
      if (state && !state.joined && item.delivery) throw denied();
      if (typeof item.sequence !== "string" || !/^[1-9]\d{0,18}$/.test(item.sequence))
        throw invalid();
      const next = BigInt(item.sequence);
      if (next <= cursor) throw invalid();
      cursor = next;
    }
    return items;
  }

  async function read(item: RoomItem) {
    if (sending) throw denied();
    validate(item);
    if (!item.delivery) throw Error("MISSING_KEY");
    const bytes = await openDelivery(
      { local, device: mls.device, encodeGroup: groupIdUuidToB64 },
      item.delivery,
      item.delivery.fileId,
    );
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } finally {
      bytes.fill(0);
    }
  }
  return Object.freeze({ status, observe, authorizeMembership, send, outbox, discard, list, read });
}
