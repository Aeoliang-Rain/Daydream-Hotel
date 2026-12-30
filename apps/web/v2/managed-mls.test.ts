// @vitest-environment node
// Attachment upload needs the standard File.arrayBuffer and Blob.stream APIs.
import { describe, expect, it, vi } from "vitest";
import type {
  MlsCommitBundle,
  MlsGroupSummary,
  MlsMemberIdentity,
  MlsPrepared,
  MlsSubmit,
  SealedCommand,
  Session,
} from "../../../platform/sdk/src/e2ee";
import type { Program } from "../../../platform/sdk/src/program";
import type { Identity } from "./device-host";
import { type RoomItem, type RoomState, createRoomMls } from "./managed-mls";
import { createMlsHostSession, groupIdUuidToB64 } from "./mls-host";
import { programSessions } from "./secure-host";

const bridge = vi.hoisted(() => ({ rpc: vi.fn(), operation: vi.fn(), status: vi.fn() }));
const browser = vi.hoisted(() => vi.fn(() => true));
vi.mock("./browser/connection", () => ({ browserBackend: browser }));
vi.mock("./connection", () => ({ native: false, rpc: bridge.rpc }));
vi.mock("./device-host", () => ({
  status: bridge.status,
  operation: bridge.operation,
  assertAccount: () => {},
}));

const groupId = "11111111-1111-4111-8111-111111111111";
const groupIdB64 = groupIdUuidToB64(groupId);
const id = "22222222-2222-4222-8222-222222222222";
const fileId = "33333333-3333-4333-8333-333333333333";
const device: Identity = {
  instanceId: crypto.randomUUID(),
  userId: crypto.randomUUID(),
  deviceId: crypto.randomUUID(),
  identityDhPubKeyBase64: "YQ==",
  identitySignPubKeyBase64: "Yg==",
  revokedAt: null,
};
const peer = { ...device, deviceId: crypto.randomUUID(), userId: crypto.randomUUID() };
const context = { session: groupId, app: crypto.randomUUID(), epoch: "9", roster: "first" };
const hash = (epoch: number) => epoch.toString(16).padStart(2, "0").repeat(32);
const body = { groupId, transportGroup: groupId, route: "room", id };
const text = "辛苦了 ☀";
const aad = (file?: string, message: string = id) =>
  JSON.stringify([
    "daydream.delivery/1",
    groupId,
    "room",
    message,
    null,
    null,
    ...(file ? [file] : []),
  ]);
const summary = (epoch: number, members: MlsMemberIdentity[]): MlsGroupSummary => ({
  groupIdB64,
  epoch,
  treeHashHex: hash(epoch),
  members,
});
const proposal = (epoch: number, add: boolean): MlsCommitBundle => ({
  groupIdB64,
  expectedEpoch: epoch,
  nextEpoch: epoch + 1,
  commitB64: btoa(`proposal${epoch}`),
  nextTreeHashHex: hash(epoch + 1),
  welcomeB64: add ? "d2VsY29tZQ==" : null,
});
const packet = {
  ...body,
  epoch: 1,
  seq: 5,
  sourceId: null,
  targetDeviceId: null,
  senderId: peer.userId,
  senderDevice: peer.deviceId,
  ciphertextB64: "Y2lwaGVy",
};

function fixture() {
  const requested: string[] = [];
  const submitted: MlsSubmit[] = [];
  const deliveries: object[] = [];
  const state: RoomState = {
    context: { ...context },
    devices: [device],
    latest: "",
    owner: true,
    manager: true,
    managerAvailable: true,
    joined: true,
    initialized: true,
    available: 2,
  };
  const data = {
    current: summary(1, [device]),
    present: true,
    revoked: [] as string[],
    items: [] as RoomItem[],
    welcomes: [] as { id: string; groupId: string; epoch: number; welcomeB64: string }[],
    pending: null as MlsPrepared | null,
    delivery: null as { epoch: number; ciphertextB64: string; fileId?: string } | null,
    receipt: true,
    ack: true,
    welcomeMembers: [device, peer] as MlsMemberIdentity[],
    queuedId: "",
    last: { plaintext: new Uint8Array(), aad: new Uint8Array() },
    opened: aad(),
    openedText: text,
    queued: "",
  };
  function control(command: SealedCommand, input: unknown) {
    requested.push(command);
    const value = input as MlsSubmit & { targetDevice: string; packagesB64: string[] };
    switch (command) {
      case "mlsGroupStatus":
        return {
          groupId,
          epoch: data.current.epoch,
          treeHash: data.current.treeHashHex,
          revokedDeviceIds: [...data.revoked],
        };
      case "mlsPublishKeyPackages":
        expect(value.packagesB64).toEqual(["YQ==", "Yg=="]);
        state.available += 2;
        return { available: state.available, inserted: 2 };
      case "mlsCreateGroup":
        state.initialized = true;
        state.joined = true;
        return { groupId, epoch: 0, treeHash: hash(0) };
      case "mlsClaimKeyPackage":
        expect(value.targetDevice).toBe(peer.deviceId);
        expect(data.revoked).toEqual([]);
        return { deviceId: peer.deviceId, travelerId: peer.userId, packageB64: "YQ==" };
      case "mlsSubmitCommit":
        submitted.push(value);
        return { epoch: value.expectedEpoch + 1, treeHash: value.nextTreeHash };
      case "mlsFetchWelcomes":
        return { welcomes: data.welcomes };
      case "mlsFetchCommits":
        return { commits: [], hasMore: false };
      case "mlsAckWelcome":
        return { completed: data.ack };
      default:
        throw Error(command);
    }
  }
  function cloud(action: string, params?: object) {
    const value = params as {
      command: SealedCommand;
      mls: { deviceId: string };
      delivery: typeof body & { epoch: number; ciphertextB64: string };
      roster: string;
    };
    if (action === "mls") {
      expect(value.mls.deviceId).toBe(device.deviceId);
      return control(value.command, value.mls);
    }
    requested.push(action);
    if (action === "status") return structuredClone(state);
    if (action === "list") return { items: data.items };
    if (action === "send") {
      expect(value.roster).toBe(state.context.roster);
      deliveries.push(value.delivery);
      return {
        ...body,
        id: value.delivery.id,
        epoch: value.delivery.epoch,
        stored: true,
        seq: 5,
        route: data.receipt ? "room" : "other",
      };
    }
    throw Error(action);
  }
  function vault(op: string, raw: unknown) {
    requested.push(op);
    const args = raw as {
      groupIdB64: string;
      count: number;
      id: string;
      ciphertextB64: string;
      epoch: number;
      fileId?: string;
      plaintext: Uint8Array<ArrayBuffer>;
      aad: Uint8Array<ArrayBuffer>;
    };
    if (op === "mlsGenerateKeyPackages") {
      expect(args.count).toBe(2);
      return { packages: [{ packageB64: "YQ==" }, { packageB64: "Yg==" }] };
    }
    expect(args.groupIdB64).toBe(groupIdB64);
    switch (op) {
      case "mlsGroupSummary":
        if (!state.initialized || !data.present) throw Error("MISSING_KEY");
        return data.current;
      case "mlsCreateGroup":
        data.current = summary(0, [device]);
        return data.current;
      case "mlsPendingMembership":
        return data.pending;
      case "mlsPrepareAddMember":
        return proposal(data.current.epoch, true);
      case "mlsPrepareRemoveMember":
        return proposal(data.current.epoch, false);
      case "mlsConfirmPendingCommit":
        data.pending = null;
        data.revoked = [];
        data.current = summary(
          args.epoch,
          submitted.at(-1)?.addedDevices?.length ? [device, peer] : [device],
        );
        return data.current;
      case "mlsLeaveLocal":
        return;
      case "mlsJoinFromWelcome":
        data.present = true;
        data.current = summary(args.epoch, data.welcomeMembers);
        return data.current;
      case "mlsQueueDelivery":
        data.queuedId = args.id;
        data.last = { plaintext: args.plaintext, aad: args.aad };
        data.queued = new TextDecoder().decode(args.plaintext);
        expect(new TextDecoder().decode(args.aad)).toBe(aad(args.fileId, args.id));
        data.delivery = {
          epoch: data.current.epoch,
          ciphertextB64: packet.ciphertextB64,
          ...(args.fileId ? { fileId: args.fileId } : {}),
        };
        return data.delivery;
      case "mlsListPendingDeliveries":
        expect(args).toEqual({ groupIdB64 });
        return data.delivery ? [{ id: data.queuedId, attachment: !!data.delivery.fileId }] : [];
      case "mlsPendingDelivery":
        if (args.id !== data.queuedId) return null;
        return data.delivery;
      case "mlsDiscardDelivery":
      case "mlsSettleDelivery":
        expect(args).toEqual({
          groupIdB64,
          id: data.queuedId,
          ciphertextB64: data.delivery?.ciphertextB64,
        });
        data.delivery = null;
        return true;
      case "mlsOpenDelivery":
        return {
          groupIdB64,
          epoch: packet.epoch,
          sender: peer,
          aadB64: btoa(data.opened),
          plaintextB64: btoa(String.fromCharCode(...new TextEncoder().encode(data.openedText))),
        };
      default:
        throw Error(op);
    }
  }
  const options = {
    session: groupId,
    dream: context.app,
    epoch: 9,
    device,
    call: async <T>(action: string, params?: object) => cloud(action, params) as T,
    local: async <T>(op: string, args: unknown) => vault(op, args) as T,
  };
  return {
    writer: createRoomMls({ ...options, access: "send" }),
    reader: createRoomMls({ ...options, access: "read" }),
    state,
    data,
    requested,
    submitted,
    deliveries,
    cloud,
    vault,
  };
}

function application(
  secure: Program["layers"][string]["secure"] = ["read", "send", "media", "members"],
) {
  const f = fixture();
  const { cloud, vault, data } = f;
  const scopes: { op: string; scope: Record<string, unknown> }[] = [];
  const refs: string[] = [];
  const prompts: string[] = [];
  const behavior = {
    retract: false,
    cancelPick: false,
    cancelDiscard: false,
    queueError: "",
    sendError: "",
    statusError: "",
    onSend: () => {},
  };
  let sent = false;
  bridge.status.mockResolvedValue({ device, generation: "local-generation" });
  bridge.rpc.mockImplementation(async (cmd: string, env: { sealed: Record<string, string> }) => {
    if (cmd === "devices") return { devices: [{ device, state: "trusted" }] };
    const s = env.sealed;
    const action = s.action!;
    refs.push(s.ref!);
    if (sent && action === "status" && behavior.statusError) throw Error(behavior.statusError);
    function perform() {
      switch (action) {
        case "rooms":
          return [{ session: groupId, joined: true, owner: true }];
        case "begin":
          return { scope: { policy: "2" } };
        case "confirm":
          return { ticket: "approved", expires: Math.floor(Date.now() / 1000) + 300 };
        case "close":
          return { closed: true };
        case "fileBegin":
          return { id: fileId, received: [], committed: false };
        case "filePart":
          return { stored: true };
        case "fileCommit":
          return { staged: true };
        case "invite":
        case "remove":
          f.requested.push(action);
          return { completed: true };
        default:
          return cloud(action, s);
      }
    }
    const result = perform();
    if (action === "send") {
      sent = true;
      behavior.onSend();
      if (behavior.sendError) throw Error(behavior.sendError);
    }
    return { result, epoch: 9 };
  });
  bridge.operation.mockImplementation(
    async (
      _account: unknown,
      op: string,
      _generation: string,
      args: Record<string, unknown>,
      _transfer: unknown,
      scope: Record<string, unknown>,
    ) => {
      scopes.push({ op, scope });
      if (op === "permit") return "signature";
      if (!scope.ticket) throw Error("MLS_ACCESS_DENIED");
      if (op === "mlsQueueDelivery" && behavior.queueError) throw Error(behavior.queueError);
      const { dream: _dream, deviceId: _deviceId, ...payload } = args;
      const value = vault(op, payload);
      if (op === "mlsOpenDelivery" && behavior.retract)
        data.items = [
          {
            id,
            message: id,
            sequence: "5",
            state: "RETRACTED",
            own: false,
            attachment: false,
            context,
          },
        ];
      return value;
    },
  );
  const identity = {
    dream: context.app,
    digest: "a".repeat(64),
    epoch: 9,
    version: "0.1.0",
    hostSdkVersion: "0.5.1",
    dreamCall: "first-dispatch",
    issuingModule: "local",
  };
  const layers: Program["layers"] = {
    local: {
      role: "local",
      kind: "js",
      interface: 1,
      version: "0.1.0",
      secure,
      requires: {},
      sha256: "b".repeat(64),
    },
  };
  const program = { layers } as Program;
  const host = programSessions(
    {
      id: device.userId,
      instance: device.instanceId,
      product: "traveler",
      revision: 1,
      name: "Alice",
      favorites: [],
      version: "0.3.1",
      channel: "stable",
    },
    identity,
    program,
    "local",
    {
      prompt: async (p) => {
        prompts.push(p.kind);
        if (p.kind === "discard" && behavior.cancelDiscard) return null;
        if (p.kind === "pick") {
          if (behavior.cancelPick) return null;
          p.select(new File([text], "example.txt", { type: "text/plain" }));
        }
        return groupId;
      },
      dismiss: () => {},
    },
  );
  const invoke = (name: string, input: Record<string, unknown>) =>
    host.invoke({ name: `secure.${name}`, input, version: 1 });
  const open = (access: "read" | "send") =>
    invoke("sessions.open", { purpose: "mail", access }) as Promise<Session>;
  return { ...f, prompts, scopes, refs, behavior, identity, host, invoke, open };
}

describe("explicit group operations with a local business dispatch", () => {
  it("binds each offline read to its own dispatch without requiring a room or mailbox", async () => {
    const f = application(["read"]);
    const seen: string[] = [];
    const expected = summary(1, [device]);
    const { ciphertextB64 } = packet;
    const plaintextB64 = btoa(String.fromCharCode(...new TextEncoder().encode(text)));
    const key = new Uint8Array(32).fill(7);
    const keyB64 = btoa(String.fromCharCode(...key));
    const receipt = { ...f.identity, source: "local" };
    const fakeScope = { ticket: "unused", ref: id, session: groupId, dreamCall: "unused" };
    let network = 0;
    bridge.rpc.mockImplementation(async (cmd: string) => {
      network++;
      if (network > 1 || cmd !== "devices") throw Error("OFFLINE");
      return { devices: [{ device, state: "trusted" }] };
    });
    bridge.operation.mockImplementation(
      async (
        _account: unknown,
        op: string,
        generation: string,
        args: Record<string, unknown>,
        _transfer: unknown,
        business: Record<string, unknown>,
      ) => {
        expect(generation).toBe("local-generation");
        expect(business).toMatchObject({
          source: receipt.source,
          dream: receipt.dream,
          digest: receipt.digest,
          epoch: receipt.epoch,
          dreamCall: f.identity.dreamCall,
        });
        for (const field of ["ticket", "session", "ref", "permission"])
          expect(field in business || field in args).toBe(false);
        expect(args).toMatchObject({ groupIdB64, deviceId: device.deviceId, dream: context.app });
        seen.push(`${op}:${business.dreamCall}`);
        if (op === "mlsGroupSummary") return expected;
        if (op === "mlsDecryptApplication") {
          expect(args.ciphertextB64).toBe(ciphertextB64);
          return { sender: peer, epoch: 1, plaintextB64 };
        }
        if (op === "mlsExportSecret") {
          expect(args.label).toEqual(new TextEncoder().encode("ddh-snapshot"));
          expect(args.context).toEqual(Uint8Array.of(0, 0, 0, 0, 0, 0, 0, 1));
          expect(args.len).toBe(32);
          return key;
        }
        throw Error(op);
      },
    );
    expect(await f.invoke("mls.summary", { groupId, ...fakeScope })).toEqual(expected);
    f.identity.dreamCall = "second";
    expect(await f.invoke("mls.decrypt", { groupId, ciphertextB64 })).toEqual({
      sender: peer,
      epoch: 1,
      text,
    });
    f.identity.dreamCall = "remote";
    browser.mockReturnValueOnce(false);
    expect(await f.invoke("mls.exportSnapshotKey", { groupId, epoch: 1 })).toEqual({
      error: "ROOM_ACCESS_DENIED",
    });
    f.identity.dreamCall = "third";
    expect(await f.invoke("mls.exportSnapshotKey", { groupId, epoch: 1 })).toEqual({
      keyB64,
      epoch: 1,
    });
    expect(key).toEqual(new Uint8Array(32));
    f.identity.dreamCall = "";
    expect(await f.invoke("mls.summary", { groupId })).toEqual({ error: "ROOM_ACCESS_DENIED" });
    f.identity.dreamCall = "other";
    f.identity.issuingModule = "other-module";
    expect(await f.invoke("mls.decrypt", { groupId, ciphertextB64 })).toEqual({
      error: "ROOM_ACCESS_DENIED",
    });
    expect(network).toBe(1);
    expect(seen).toEqual([
      "mlsGroupSummary:first-dispatch",
      "mlsDecryptApplication:second",
      "mlsExportSecret:third",
    ]);
    f.host.dispose();
  });

  it("stops a pending or revoked device before and after a trusted local read", async () => {
    const f = application(["read"]);
    const states = ["pending", "pending", "trusted", "revoked", "revoked"];
    const seen: string[] = [];
    bridge.rpc.mockImplementation(async () => ({ devices: [{ device, state: states.shift() }] }));
    bridge.operation.mockImplementation(async (_: unknown, op: string) => {
      seen.push(op);
      return f.data.current;
    });
    for (const state of ["pending", "revoked"]) {
      f.identity.dreamCall = crypto.randomUUID();
      expect(await f.invoke("devices.status", {})).toEqual({ state });
      f.identity.dreamCall = crypto.randomUUID();
      expect(await f.invoke("mls.summary", { groupId })).toEqual({
        error: "DEVICE_NOT_AUTHORIZED",
      });
      if (state === "pending") {
        f.identity.dreamCall = crypto.randomUUID();
        expect(await f.invoke("mls.summary", { groupId })).toEqual(f.data.current);
      }
    }
    expect(states).toEqual([]);
    expect(seen).toEqual(["mlsGroupSummary"]);
    f.host.dispose();
  });

  it("does not reuse a formerly trusted identity after a key mismatch", async () => {
    const f = application(["read"]);
    let checks = 0;
    bridge.rpc.mockImplementation(async () => {
      checks++;
      const identity = checks === 1 ? device : { ...device, identitySignPubKeyBase64: "Yw==" };
      return { devices: [{ device: identity, state: "trusted" }] };
    });
    expect(await f.invoke("devices.status", {})).toEqual({ state: "trusted" });
    f.identity.dreamCall = crypto.randomUUID();
    expect(await f.invoke("devices.status", {})).toEqual({ error: "SECURE_UNAVAILABLE" });
    f.identity.dreamCall = crypto.randomUUID();
    expect(await f.invoke("mls.summary", { groupId })).toEqual({ error: "SECURE_UNAVAILABLE" });
    expect(checks).toBe(3);
    expect(f.scopes).toEqual([]);
    f.host.dispose();
  });

  it("never borrows the next dispatch to finish a device action or continue a commit", async () => {
    const f = application(["read", "send", "members"]);
    const calls: string[] = [];
    bridge.operation.mockImplementation(async (_: unknown, op: string) => {
      calls.push(op);
      f.identity.dreamCall = crypto.randomUUID();
      return f.data.current;
    });
    expect(await f.invoke("mls.summary", { groupId })).toEqual({ error: "ROOM_ACCESS_DENIED" });
    bridge.rpc.mockImplementation(async (cmd: string, env: Record<string, unknown>) => {
      if (cmd === "devices") return { devices: [{ device, state: "trusted" }] };
      expect(env.dreamCall).toBe(f.identity.dreamCall);
      calls.push(cmd);
      f.identity.dreamCall = crypto.randomUUID();
      return {
        epoch: 9,
        result: { deviceId: peer.deviceId, travelerId: peer.userId, packageB64: "YQ==" },
      };
    });
    expect(await f.invoke("mls.addMember", { groupId, targetDevice: peer.deviceId })).toEqual({
      error: "ROOM_ACCESS_DENIED",
    });
    expect(calls).toEqual(["mlsGroupSummary", "mlsClaimKeyPackage"]);
    f.host.dispose();
  });

  it("keeps the original business call through Welcome, fetch and a separate history submission", async () => {
    const f = application();
    let pair = "";
    let pairB64 = "";
    let joined = false;
    const ops: string[] = [];
    const source = { groupId, route: "room" };
    const target = { ...source, sourceId: id, targetDeviceId: peer.deviceId };
    const verify = (op: string, scope: Record<string, unknown>) => {
      expect(scope).toMatchObject({
        source: "local",
        digest: f.identity.digest,
        dream: context.app,
        epoch: f.identity.epoch,
        dreamCall: f.identity.dreamCall,
      });
      expect("session" in scope || "ticket" in scope).toBe(false);
      ops.push(op);
    };
    bridge.rpc.mockImplementation(async (cmd: string, env: Record<string, unknown>) => {
      if (cmd === "devices") return { devices: [{ device, state: "trusted" }] };
      verify(cmd, env);
      const m = env.mls as Record<string, unknown>;
      expect(m.deviceId).toBe(device.deviceId);
      const reply = (result: object) => ({ result, epoch: 9 });
      if (cmd === "mlsFetchWelcomes")
        return reply({ welcomes: [{ id, groupId, epoch: 1, welcomeB64: "YQ==" }] });
      if (cmd === "mlsFetchCommits") return reply({ commits: [], hasMore: false });
      if (cmd === "mlsAckWelcome") return reply({ completed: true });
      if (cmd === "mlsPublishKeyPackages") return reply({ inserted: 16, available: 16 });
      if (cmd === "mlsFetchMessages") return reply({ messages: [packet], hasMore: false });
      if (cmd === "mlsPrepareHistory")
        return reply({
          source: packet,
          transportGroup: null,
          targetDeviceId: peer.deviceId,
          historyMode: "approved_history",
          joinKind: "member",
        });
      if (cmd === "mlsCreateGroup") {
        pair = String(m.groupId);
        expect(groupIdUuidToB64(pair)).toBe(pairB64);
        return reply({ groupId: pair, epoch: 0, treeHash: hash(0) });
      }
      if (cmd === "mlsClaimKeyPackage")
        return reply({ deviceId: peer.deviceId, travelerId: peer.userId, packageB64: "YQ==" });
      if (cmd === "mlsSubmitCommit") return reply({ epoch: 1, treeHash: hash(1) });
      if (cmd === "mlsGroupStatus")
        return reply({ groupId: pair, epoch: 1, treeHash: hash(1), revokedDeviceIds: [] });
      if (cmd === "mlsPostMessage") {
        expect(m).toMatchObject({ ...target, transportGroup: pair });
        return reply({ ...m, seq: 8, stored: true });
      }
      throw Error(cmd);
    });
    bridge.operation.mockImplementation(
      async (
        _account: unknown,
        op: string,
        _generation: string,
        args: Record<string, unknown>,
        _transfer: unknown,
        scope: Record<string, unknown>,
      ) => {
        verify(op, scope);
        expect(args).toMatchObject({ dream: context.app, deviceId: device.deviceId });
        if (op === "mlsGenerateKeyPackages")
          return { packages: Array.from({ length: 16 }, () => ({ packageB64: "YQ==" })) };
        if (op === "mlsJoinFromWelcome") {
          joined = true;
          return f.data.current;
        }
        if (op === "mlsOpenDelivery") {
          expect(args).toEqual({
            dream: context.app,
            deviceId: device.deviceId,
            groupIdB64,
            ciphertextB64: packet.ciphertextB64,
            ...(f.identity.dreamCall === "share" ? { historySource: true } : {}),
          });
          return f.vault(op, args);
        }
        if (op === "mlsCreateGroup") {
          pairB64 = String(args.groupIdB64);
          return { ...summary(0, [device]), groupIdB64: pairB64 };
        }
        if (op === "mlsPrepareAddMember") return { ...proposal(0, true), groupIdB64: pairB64 };
        if (op === "mlsConfirmPendingCommit" || op === "mlsGroupSummary") {
          if (!joined) throw Error("MISSING_KEY");
          if (args.groupIdB64 === groupIdB64) return f.data.current;
          return { ...summary(1, [device, peer]), groupIdB64: pairB64 };
        }
        if (op === "mlsPrepareDelivery") {
          expect(args.groupIdB64).toBe(pairB64);
          expect(new TextDecoder().decode(args.plaintext as Uint8Array)).toBe(text);
          expect("historySource" in args).toBe(false);
          return { epoch: 1, ciphertextB64: packet.ciphertextB64 };
        }
        throw Error(op);
      },
    );
    f.identity.dreamCall = "fetch";
    expect(await f.invoke("mls.fetch", source)).toMatchObject({ items: [{ id, text }] });
    expect(ops).toEqual([
      "mlsFetchMessages",
      "mlsFetchWelcomes",
      "mlsGroupSummary",
      "mlsJoinFromWelcome",
      "mlsFetchCommits",
      "mlsAckWelcome",
      "mlsGenerateKeyPackages",
      "mlsPublishKeyPackages",
      "mlsGroupSummary",
      "mlsFetchCommits",
      "mlsOpenDelivery",
    ]);
    ops.length = 0;
    f.identity.dreamCall = "share";
    expect(await f.invoke("mls.shareHistory", target)).toMatchObject({ sourceId: id, seq: 8 });
    expect(ops).toEqual([
      "mlsPrepareHistory",
      "mlsOpenDelivery",
      "mlsCreateGroup",
      "mlsCreateGroup",
      "mlsClaimKeyPackage",
      "mlsPrepareAddMember",
      "mlsSubmitCommit",
      "mlsConfirmPendingCommit",
      "mlsGroupSummary",
      "mlsGroupStatus",
      "mlsGroupSummary",
      "mlsPrepareDelivery",
      "mlsPostMessage",
    ]);
    f.host.dispose();
  });
});

describe("approved room sessions using the MLS mailbox", () => {
  it("binds the live dispatch and room approval separately, and rechecks a retraction after open", async () => {
    const { data, scopes, refs, behavior, identity, host, invoke } = application();
    const { ref } = (await invoke("sessions.open", {
      purpose: "read mail",
      access: "read",
    })) as Session;
    expect(refs.every((r) => r === ref)).toBe(true);
    expect(scopes[0]?.scope.dreamCall).toBe("first-dispatch");
    identity.dreamCall = "list-dispatch";
    data.items = [
      {
        id,
        message: id,
        sequence: "5",
        context,
        state: "SEALED",
        own: false,
        attachment: false,
        delivery: packet,
      },
    ];
    expect(await invoke("messages.list", { ref })).toEqual([
      { id, sequence: "5", own: false, state: "SEALED" },
    ]);
    identity.dreamCall = "read-dispatch";
    expect(await invoke("messages.read", { ref, id })).toEqual({ text });
    expect(scopes.at(-1)).toMatchObject({
      op: "mlsOpenDelivery",
      scope: {
        source: "local",
        dreamCall: "read-dispatch",
        ref,
        ticket: "approved",
        session: groupId,
        permission: "e2eeRead",
        device: device.deviceId,
      },
    });
    identity.dreamCall = "explicit-dispatch";
    expect(await invoke("mls.summary", { groupId, ref, ticket: "approved" })).toEqual({
      error: "MLS_ACCESS_DENIED",
    });
    expect(scopes.at(-1)?.scope.ticket).toBe(undefined);
    expect(scopes.at(-1)?.scope.session).toBe(undefined);
    behavior.retract = true;
    identity.dreamCall = "retracted-dispatch";
    expect(await invoke("messages.read", { ref, id })).toEqual({ error: "ROOM_ACCESS_DENIED" });
    await invoke("sessions.close", { ref });
    expect(await invoke("messages.list", { ref })).toEqual({ error: "ROOM_ACCESS_DENIED" });
    host.dispose();
  });

  it("publishes a bounded batch at consent, waits for the owner and preserves unavailable rows", async () => {
    const { writer, reader, state, data, requested } = fixture();
    state.initialized = state.joined = state.owner = false;
    state.manager = false;
    state.available = 0;
    await reader.observe(true);
    await writer.observe(true);
    expect(requested.filter((op) => op === "mlsPublishKeyPackages")).toEqual([
      "mlsPublishKeyPackages",
    ]);
    await expect(writer.send(id, text)).rejects.toThrow("RECIPIENT_NOT_READY");
    data.items = [
      {
        id,
        message: id,
        own: false,
        sequence: "5",
        attachment: false,
        state: "MISSING_KEY",
        context,
      },
    ];
    expect(await reader.list("0", true)).toEqual(data.items);
    expect(requested.includes("mlsQueueDelivery")).toBe(false);
    expect(requested.includes("mlsCreateGroup")).toBe(false);
    state.owner = true;
    state.manager = true;
    await writer.observe(false);
    expect(state.joined).toBe(true);
  });

  it("removes a stale device before issuing that device a fresh after_join welcome", async () => {
    const { state, data, writer, submitted } = fixture();
    state.devices.push(peer);
    data.current.members.push(peer);
    data.revoked.push(peer.deviceId);
    expect(await writer.send(id, text)).toEqual({ id, sequence: "5" });
    expect(submitted.map((p) => [p.removedDevices, p.addedDevices])).toEqual([
      [[peer.deviceId], []],
      [[], [{ travelerId: peer.userId, deviceId: peer.deviceId, historyMode: "after_join" }]],
    ]);
    expect(data.queued).toBe(text);
    expect(data.last.plaintext.every((n) => n === 0)).toBe(true);
    expect(data.last.aad.every((n) => n === 0)).toBe(true);
  });

  it("stops a non-owner with a stale roster before queuing or changing membership", async () => {
    const { writer, state, data, requested, submitted } = fixture();
    state.owner = false;
    state.manager = false;
    data.current.members.push(peer);
    data.revoked.push(peer.deviceId);
    await expect(writer.send(id, text)).rejects.toThrow("ROSTER_CHANGED");
    expect(requested.includes("mlsQueueDelivery")).toBe(false);
    expect(submitted).toEqual([]);
  });

  it("joins a second device on the owner's account before it can update the roster", async () => {
    const f = application();
    const formerOwnerDevice = { ...peer, userId: device.userId };
    f.state.owner = false;
    f.data.present = false;
    f.data.welcomeMembers = [device, formerOwnerDevice];
    f.data.revoked.push(formerOwnerDevice.deviceId);
    f.data.welcomes = [{ id, groupId, epoch: 2, welcomeB64: "YQ==" }];
    f.data.ack = false;
    expect(await f.open("send")).toEqual({ error: "INVALID_MLS_RESPONSE" });
    expect(f.submitted).toEqual([]);
    f.data.ack = true;
    const { ref } = await f.open("send");
    expect(
      f.requested.filter((name) =>
        ["mlsJoinFromWelcome", "mlsAckWelcome", "mlsPrepareRemoveMember"].includes(name),
      ),
    ).toEqual(["mlsJoinFromWelcome", "mlsAckWelcome", "mlsAckWelcome", "mlsPrepareRemoveMember"]);
    expect(f.submitted[0]?.removedDevices).toEqual([formerOwnerDevice.deviceId]);
    f.data.welcomes = [];
    f.requested.length = 0;
    expect(await f.invoke("members.invite", { ref, member: peer.userId })).toEqual({
      completed: true,
    });
    expect(f.requested).toEqual([
      "status",
      "mlsFetchWelcomes",
      "mlsGroupStatus",
      "mlsGroupSummary",
      "invite",
    ]);
    f.state.manager = false;
    expect(await f.invoke("members.remove", { ref, member: peer.userId })).toEqual({
      error: "ROOM_ACCESS_DENIED",
    });
    expect(f.requested.includes("remove")).toBe(false);
    f.host.dispose();
  });

  it("reports a lost manager, preserves approved reads and never lets a new device inherit them", async () => {
    const f = application();
    f.state.owner = false;
    f.state.manager = false;
    f.state.managerAvailable = false;
    const { ref, managerAvailable } = await f.open("send");
    expect(managerAvailable).toBe(false);
    expect(f.prompts).toEqual(["authorize", "managerUnavailable"]);
    expect(await f.invoke("messages.send", { ref, text })).toEqual({
      error: "ROOM_MANAGER_UNAVAILABLE",
    });
    expect(f.requested.includes("mlsQueueDelivery")).toBe(false);
    f.data.items = [
      {
        id,
        message: id,
        sequence: "5",
        context,
        state: "SEALED",
        own: false,
        attachment: false,
        delivery: packet,
      },
    ];
    const read = await f.open("read");
    await f.invoke("messages.list", { ref: read.ref });
    expect(await f.invoke("messages.read", { ref: read.ref, id })).toEqual({ text });
    f.state.joined = false;
    expect(await f.invoke("messages.read", { ref: read.ref, id })).toEqual({
      error: "ROOM_ACCESS_DENIED",
    });
    expect(f.requested.filter((op) => op === "mlsOpenDelivery")).toEqual(["mlsOpenDelivery"]);
    f.host.dispose();
  });

  it("only opens recovery guidance with read access and never claims that history was recovered", async () => {
    const sender = application(["send"]);
    expect(await sender.invoke("history.requestRecovery", {})).toEqual({
      error: "ROOM_ACCESS_DENIED",
    });
    expect(sender.prompts).toEqual([]);
    sender.host.dispose();
    const reader = application(["read"]);
    expect(await reader.invoke("history.requestRecovery", {})).toEqual({ completed: false });
    reader.identity.dreamCall = "";
    expect(await reader.invoke("history.requestRecovery", {})).toEqual({
      error: "ROOM_ACCESS_DENIED",
    });
    expect(reader.prompts).toEqual(["recovery"]);
    expect(reader.requested).toEqual([]);
    reader.host.dispose();
  });

  for (const command of ["messages.send", "attachments.prepare"]) {
    it(`returns only this ${command} queue id on receipt loss and retries the original packet`, async () => {
      const f = application();
      const { ref } = await f.open("send");
      f.behavior.sendError = "DELIVERY_TRANSPORT_LOST";
      const pending = await f.invoke(
        command,
        command === "messages.send" ? { ref, text } : { ref },
      );
      const retryId = f.data.queuedId;
      expect(retryId.length).toBe(36);
      expect(retryId === fileId).toBe(false);
      expect(pending).toEqual({ error: "DELIVERY_UNCONFIRMED", retryId });
      expect(f.requested.at(-1)).toBe("status");
      expect(f.requested.includes("mlsSettleDelivery")).toBe(false);
      expect(await f.invoke("messages.retry", { ref, id: retryId })).toEqual(pending);
      f.behavior.sendError = "";
      expect(await f.invoke("messages.retry", { ref, id: retryId })).toEqual({
        id: retryId,
        sequence: "5",
      });
      expect(f.deliveries).toEqual([f.deliveries[0], f.deliveries[0], f.deliveries[0]]);
      expect(f.requested.filter((op) => op === "mlsQueueDelivery")).toEqual(["mlsQueueDelivery"]);
      expect(f.data.delivery).toBe(null);
      f.host.dispose();
    });
  }

  for (const command of ["messages.send", "attachments.prepare"]) {
    it(`lets a fresh grant review and explicitly abandon ${command} without a delivery claim`, async () => {
      const f = application();
      const original = await f.open("send");
      f.behavior.sendError = "DELIVERY_TRANSPORT_LOST";
      f.behavior.statusError = "OFFLINE";
      expect(
        await f.invoke(
          command,
          command === "messages.send" ? { ref: original.ref, text } : { ref: original.ref },
        ),
      ).toEqual({ error: "DELIVERY_STATUS_UNKNOWN" });
      f.behavior.statusError = "";
      const id = f.data.queuedId;
      const { ref } = await f.open("send");
      const inbox = await f.open("read");
      expect(await f.invoke("messages.pending", { ref: original.ref })).toEqual({
        error: "ROOM_ACCESS_DENIED",
      });
      expect(await f.invoke("messages.pending", { ref: inbox.ref })).toEqual({
        error: "ROOM_ACCESS_DENIED",
      });
      expect(f.requested.includes("mlsListPendingDeliveries")).toBe(false);
      f.state.managerAvailable = false;
      f.state.owner = f.state.manager = false;
      expect(await f.invoke("messages.pending", { ref })).toEqual({
        pending: [{ id, attachment: command === "attachments.prepare" }],
      });
      f.behavior.cancelDiscard = true;
      expect(await f.invoke("messages.discard", { ref, id })).toEqual({ completed: false });
      expect(f.requested.includes("mlsDiscardDelivery")).toBe(false);
      f.behavior.cancelDiscard = false;
      expect(await f.invoke("messages.discard", { ref, id: crypto.randomUUID() })).toEqual({
        error: "MISSING_KEY",
      });
      expect(f.data.delivery).not.toBeNull();
      expect(await f.invoke("messages.discard", { ref, id })).toEqual({ completed: true });
      expect(await f.invoke("messages.pending", { ref })).toEqual({ pending: [] });
      expect(f.requested.includes("mlsSettleDelivery")).toBe(false);
      expect(f.deliveries.length).toBe(1);
      f.state.joined = false;
      expect(await f.invoke("messages.pending", { ref })).toEqual({ error: "ROOM_ACCESS_DENIED" });
      f.host.dispose();
    });
  }

  it("gives no retry id for a cancelled picker, failed queue, rejection or invalid receipt", async () => {
    const f = application();
    const { ref } = await f.open("send");
    f.behavior.cancelPick = true;
    expect(await f.invoke("attachments.prepare", { ref })).toEqual({ error: "CANCELLED" });
    f.behavior.queueError = "OUTBOX_FULL";
    expect(await f.invoke("messages.send", { ref, id, text })).toEqual({ error: "OUTBOX_FULL" });
    expect(f.deliveries).toEqual([]);
    f.behavior.queueError = "";
    f.data.receipt = false;
    expect(await f.invoke("messages.send", { ref, id, text })).toEqual({
      error: "INVALID_MLS_RESPONSE",
    });
    f.behavior.sendError = "ROOM_ACCESS_DENIED";
    expect(await f.invoke("messages.retry", { ref, id })).toEqual({ error: "ROOM_ACCESS_DENIED" });
    f.host.dispose();
  });

  it("suppresses retry IDs after a revoked, offline, changed or unrelated dispatch", async () => {
    for (const [failure, expected] of [
      ["CONSENT_EXPIRED", "CONSENT_EXPIRED"],
      ["OFFLINE", "DELIVERY_STATUS_UNKNOWN"],
      ["roster", "ROSTER_CHANGED"],
      ["dream", "ROOM_ACCESS_DENIED"],
      ["dispatch", "SECURE_UNAVAILABLE"],
    ] as const) {
      const f = application();
      const { ref } = await f.open("send");
      f.behavior.sendError = "DELIVERY_TRANSPORT_LOST";
      f.behavior.onSend = () => {
        if (failure === "roster") f.state.context.roster = "new";
        else if (failure === "dream") f.state.context.app = crypto.randomUUID();
        else if (failure === "dispatch") f.identity.dreamCall = "another-call";
        else f.behavior.statusError = failure;
      };
      expect(await f.invoke("messages.send", { ref, id, text })).toEqual({ error: expected });
      expect(f.prompts.includes("deliveryUnknown")).toBe(failure === "OFFLINE");
      expect(f.requested.includes("mlsSettleDelivery")).toBe(false);
      f.host.dispose();
    }
    const f = application();
    const { ref } = await f.open("send");
    f.state.context.app = crypto.randomUUID();
    expect(await f.invoke("messages.retry", { ref, id })).toEqual({ error: "ROOM_ACCESS_DENIED" });
    expect(f.requested.includes("mlsPendingDelivery")).toBe(false);
    f.host.dispose();
  });

  it("resumes only the original pending proposal with a currently approved target", async () => {
    const { state, data, writer, submitted, requested } = fixture();
    const bundle = proposal(1, true);
    data.pending = {
      bundle,
      addedDevices: [
        { deviceId: peer.deviceId, travelerId: peer.userId, historyMode: "after_join" },
      ],
      removedDevices: [],
    };
    await expect(writer.send(id, text)).rejects.toThrow("ROSTER_CHANGED");
    expect(submitted).toEqual([]);
    state.devices.push(peer);
    await writer.send(id, text);
    expect(submitted.map((p) => p.commitB64)).toEqual([bundle.commitB64]);
    expect(requested.includes("mlsClaimKeyPackage")).toBe(false);
    expect(data.pending).toBe(null);
  });

  it("offers recovery steps only for a verified pending membership with a changed roster", async () => {
    const f = application();
    const { ref } = await f.open("send");
    f.data.pending = {
      bundle: proposal(1, true),
      addedDevices: [
        { deviceId: peer.deviceId, travelerId: peer.userId, historyMode: "after_join" },
      ],
      removedDevices: [],
    };
    expect(await f.invoke("messages.send", { ref, id, text })).toEqual({ error: "ROSTER_CHANGED" });
    expect(f.prompts).toEqual(["authorize", "membershipChanged"]);
    expect(f.submitted).toEqual([]);
    expect(f.requested.includes("mlsDiscardPendingCommit")).toBe(false);
    f.data.pending = null;
    f.behavior.queueError = "OPERATION_DENIED";
    expect(await f.invoke("messages.send", { ref, id, text })).toEqual({
      error: "SECURE_UNAVAILABLE",
    });
    expect(f.prompts).toEqual(["authorize", "membershipChanged"]);
    f.host.dispose();
  });

  it("binds attachment and roster, keeps a mismatched receipt pending and retries the exact bytes", async () => {
    const { state, data, writer, requested, deliveries } = fixture();
    const reviewed = await writer.status();
    state.context.roster = "changed";
    await expect(writer.send(id, text, reviewed, fileId)).rejects.toThrow("ROSTER_CHANGED");
    expect(requested.includes("mlsQueueDelivery")).toBe(false);
    data.receipt = false;
    await expect(writer.send(id, text, state, fileId)).rejects.toThrow("INVALID_MLS_RESPONSE");
    expect(requested.includes("mlsSettleDelivery")).toBe(false);
    data.receipt = true;
    data.current = summary(2, [device]);
    expect(await writer.send(id)).toEqual({ id, sequence: "5" });
    const original = { ...body, epoch: 1, ciphertextB64: packet.ciphertextB64, fileId };
    expect(deliveries).toEqual([original, original]);
    expect(data.delivery).toBe(null);
    expect(requested.filter((op) => op === "mlsQueueDelivery")).toEqual(["mlsQueueDelivery"]);
    await expect(writer.send(id)).rejects.toThrow("MISSING_KEY");
  });

  it("accepts only the current room's welcome and never hands ordinary history to this room", async () => {
    const { reader, state, data, requested } = fixture();
    state.owner = false;
    state.manager = false;
    const welcome = { id, groupId, epoch: 3, welcomeB64: "YQ==" };
    data.welcomes = [{ ...welcome, groupId: crypto.randomUUID() }];
    await expect(reader.list("0", true)).rejects.toThrow("MLS_ACCESS_DENIED");
    expect(requested.includes("mlsLeaveLocal")).toBe(false);
    data.welcomes = [welcome];
    await reader.list("0", true);
    await reader.list("0", true);
    expect(
      requested.filter((s) => ["mlsLeaveLocal", "mlsJoinFromWelcome", "mlsAckWelcome"].includes(s)),
    ).toEqual(["mlsJoinFromWelcome", "mlsAckWelcome", "mlsAckWelcome"]);
    const item: RoomItem = {
      id,
      message: id,
      own: false,
      sequence: "5",
      attachment: false,
      state: "SEALED",
      context,
      delivery: packet,
    };
    expect(await reader.read(item)).toBe(text);
    await expect(
      reader.read({ ...item, delivery: { ...packet, transportGroup: crypto.randomUUID() } }),
    ).rejects.toThrow("INVALID_MLS_RESPONSE");
    const attachment = { ...item, attachment: true, delivery: { ...packet, fileId } };
    await expect(reader.read(attachment)).rejects.toThrow("INVALID_MLS_RESPONSE");
    data.opened = aad(fileId);
    expect(await reader.read(attachment)).toBe(text);
    await expect(reader.read({ ...attachment, attachment: false })).rejects.toThrow(
      "INVALID_MLS_RESPONSE",
    );
  });

  it("keeps an explicit group's own room route on the explicit transport", async () => {
    const explicit = createMlsHostSession({
      controlCall: async <T>(command: SealedCommand, data: unknown) => {
        if (command === "mlsGroupStatus")
          return { groupId, epoch: 1, treeHash: hash(1), revokedDeviceIds: [] } as T;
        if (command === "mlsPostMessage") return { ...(data as object), seq: 5, stored: true } as T;
        throw Error(command);
      },
      localOp: async <T>(op: string) => {
        if (op === "mlsGroupSummary") return summary(1, [device]) as T;
        if (op === "mlsPrepareDelivery") return packet as T;
        throw Error(op);
      },
      trustedDevices: async () => [{ device, state: "trusted" }],
    });
    expect((await explicit.post(groupId, "room", text)).seq).toBe(5);
  });
});
