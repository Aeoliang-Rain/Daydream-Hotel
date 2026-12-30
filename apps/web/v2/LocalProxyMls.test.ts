import { afterEach, expect, it } from "vitest";
import { localPolicySource } from "../../../platform/sdk/src/local-business";
import type { Program } from "../../../platform/sdk/src/program";
import type { Engine } from "./browser/engine";
import { type Dict, type Profile, hash as digest } from "./browser/shared";
import { Tickets } from "./browser/tickets";
import { createMlsHostSession, groupIdUuidToB64 } from "./mls-host";

const group = crypto.randomUUID();
const other = crypto.randomUUID();
const actor = crypto.randomUUID();
const one = crypto.randomUUID();
const two = crypto.randomUUID();
const traveler = crypto.randomUUID();
const hash = "ab".repeat(32);
const instanceId = crypto.randomUUID();
const identity = (deviceId: string) => ({ instanceId, userId: traveler, deviceId });
const target = identity(one);
const message = crypto.randomUUID();
const source = (id: string) => ({
  id,
  groupId: group,
  transportGroup: group,
  route: "room",
  sourceId: null,
  targetDeviceId: null,
  ciphertextB64: "source",
});
const hashText = (text: string) => digest(new TextEncoder().encode(text));
const commitB64 = "cmVtb3Zl";
const bundle = (expectedEpoch: number, add = false) => ({
  expectedEpoch,
  commitB64,
  nextTreeHashHex: hash,
  ...(add ? { welcomeB64: "welcome" } : {}),
});
const sessions = new Set<Tickets>();
afterEach(() => {
  for (const tickets of sessions) tickets.clear();
  sessions.clear();
});

async function setup(verb = "post", input: Dict = {}, members = true) {
  const program = {
    actions: [],
    layers: {
      main: { role: "frontend", requires: { sender: 1 } },
      sender: {
        role: "local",
        kind: "js",
        interface: 1,
        requires: {},
        secure: members ? ["send", "read", "members"] : ["send"],
      },
    },
  } as unknown as Program;
  const route = {
    intent: "chat.perform",
    operation: `secure.mls.${verb}`,
    input: { groupId: group, route: "room", ...input },
    display: "all",
  };
  const code = localPolicySource({ routes: [route] }, program);
  program.layers.sender!.body = btoa(code)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
  const engine = { program, charge() {} } as unknown as Engine;
  const tickets = new Tickets(
    engine,
    {} as Profile,
    () => {},
    () => true,
  );
  sessions.add(tickets);
  const signal = new AbortController().signal;
  const intent = { name: route.intent, version: 1, input: {} };
  const { ticket } = await tickets.dispatch(
    { intent, request: crypto.randomUUID() },
    "main",
    signal,
    () => {},
  );
  function request(command: string, mls: Dict) {
    return tickets.authorize(
      command,
      {
        dreamCall: ticket,
        epoch: 3,
        source: "sender",
        mls: { deviceId: actor, groupId: group, ...mls },
      },
      "main",
      signal,
      () => {},
    );
  }
  function local(op: string, args: Dict = {}, extra: Dict = {}) {
    return tickets.authorize(
      "roomDevice",
      {
        dreamCall: ticket,
        epoch: 3,
        source: "sender",
        device: actor,
        nonce: crypto.randomUUID(),
        op,
        args: {
          ...(op === "mlsGenerateKeyPackages" ? {} : { groupIdB64: groupIdUuidToB64(group) }),
          ...args,
        },
        ...extra,
      },
      "main",
      signal,
      () => {},
    );
  }
  function prepare(device: string, expectedEpoch: number) {
    return local("mlsPrepareRemoveMember", {
      target: identity(device),
      bundle: bundle(expectedEpoch),
    });
  }
  function confirm(epoch: number, groupId: string = group) {
    return local("mlsConfirmPendingCommit", {
      groupIdB64: groupIdUuidToB64(groupId),
      epoch,
      treeHash: hash,
      commitB64,
    });
  }
  function open() {
    return local("mlsOpenDelivery", { ciphertextB64: "source", historySource: true });
  }
  function historical(id: string) {
    const groupIdB64 = groupIdUuidToB64(other);
    request("mlsGroupStatus", { groupId: other }).finish(
      reply({ groupId: other, epoch: 1, revokedDeviceIds: [] }),
      true,
    );
    local("mlsPrepareDelivery", {
      groupIdB64,
      historySource: true,
      aadB64: btoa(JSON.stringify(["daydream.delivery/1", group, "room", message, id, one])),
      delivery: { epoch: 1, ciphertextB64: "wire" },
    });
  }
  function status(epoch: number, revokedDeviceIds: string[], remote = true) {
    const permit = request("mlsGroupStatus", {});
    permit.finish(
      { state: "CURRENT", epoch: 3, result: { groupId: group, epoch, revokedDeviceIds } },
      remote,
    );
  }
  function submit(device: string, expectedEpoch: number, extra: Dict = {}) {
    return request("mlsSubmitCommit", {
      addedDevices: [],
      removedDevices: [device],
      expectedEpoch,
      nextTreeHash: hash,
      commitB64,
      ...extra,
    });
  }
  return { request, status, submit, tickets, local, prepare, confirm, open, historical };
}
const reply = (result: Dict) => ({ state: "CURRENT", epoch: 3, result });
const accepted = (epoch: number) => reply({ epoch, treeHash: hash });

it("binds two removal receipts to one device, group, epoch and live business ticket", async () => {
  const { request, status, submit, local, prepare, confirm } = await setup("post", {
    text: "hello",
  });
  const send = () =>
    request("mlsPostMessage", {
      route: "room",
      transportGroup: group,
      epoch: 5,
      id: message,
      ciphertextB64: "wire",
    });
  status(3, [one, two], false);
  expect(() => submit(one, 3)).toThrow("OPERATION_DENIED");
  status(3, [one, two]);
  expect(send).toThrow("OPERATION_DENIED");
  expect(() => submit(other, 3)).toThrow("OPERATION_DENIED");
  expect(() => submit(one, 3, { groupId: other })).toThrow("OPERATION_DENIED");
  expect(() => submit(one, 3, { deviceId: other })).toThrow("OPERATION_DENIED");
  expect(() => submit(one, 3, { removedDevices: [one, two] })).toThrow("OPERATION_DENIED");
  expect(() => submit(one, 3, { addedDevices: [{ deviceId: other }] })).toThrow("OPERATION_DENIED");
  expect(() => submit(one, 3)).toThrow();
  prepare(one, 3);
  const first = submit(one, 3);
  expect(() => submit(two, 4)).toThrow("OPERATION_DENIED");
  expect(() => first.finish(accepted(5), true)).toThrow("OPERATION_DENIED");
  first.finish(accepted(4), true);
  confirm(4);
  expect(() => submit(one, 4)).toThrow("OPERATION_DENIED");
  expect(() => status(4, [one, two])).toThrow("OPERATION_DENIED");
  prepare(two, 4);
  submit(two, 4).finish(accepted(5), true);
  confirm(5);
  expect(send).toThrow();
  local("mlsPrepareDelivery", {
    aadB64: btoa(JSON.stringify(["daydream.delivery/1", group, "room", message, null, null])),
    plaintextHash: await hashText("hello"),
    delivery: { epoch: 5, ciphertextB64: "wire" },
  });
  send();
  expect(send).toThrow("OPERATION_DENIED");
  expect(() => request("mlsGroupStatus", {})).toThrow("OPERATION_DENIED");
});

it("rejects a different group, stale account epoch, expired ticket or missing members capability", async () => {
  const { request, status, submit, tickets } = await setup("encrypt");
  const probe = request("mlsGroupStatus", {});
  const result = { groupId: group, epoch: 3, revokedDeviceIds: [one] };
  expect(() => probe.finish(reply({ ...result, groupId: other }), true)).toThrow(
    "OPERATION_DENIED",
  );
  expect(() => probe.finish({ ...reply(result), epoch: 4 }, true)).toThrow("OPERATION_DENIED");
  expect(() => status(3, [actor])).toThrow("OPERATION_DENIED");
  expect(() => status(3, [one, one])).toThrow("OPERATION_DENIED");
  expect(() =>
    status(
      3,
      Array.from({ length: 257 }, () => crypto.randomUUID()),
    ),
  ).toThrow("OPERATION_DENIED");
  expect(() => submit(one, 3)).toThrow("OPERATION_DENIED");
  tickets.clear();
  expect(() => probe.finish(reply(result), true)).toThrow("CALL_EXPIRED");
  const limited = await setup("encrypt", {}, false);
  expect(() => limited.status(3, [one])).toThrow("OPERATION_DENIED");
  expect(() => limited.submit(one, 3)).toThrow("OPERATION_DENIED");
});

it("requires a newer authenticated status for each retry and limits the same target to five attempts", async () => {
  const { status, submit, local, prepare } = await setup("encrypt");
  status(0, [one, two]);
  for (let epoch = 0; epoch < 5; epoch++) {
    prepare(one, epoch);
    const tx = submit(one, epoch);
    const winning = { epoch: epoch + 1, actorDevice: other, commitB64: "win", treeHash: hash };
    expect(() => local("mlsDiscardPendingCommit", { commitB64 })).toThrow();
    tx.conflict({
      error: "MLS_EPOCH_CONFLICT",
      currentEpoch: epoch + 1,
      missingCommits: [winning],
    });
    local("mlsDiscardPendingCommit", { commitB64 });
    local("mlsProcessCommit", { commitB64: "win", treeHash: hash });
    expect(() => status(epoch, [one, two])).toThrow("OPERATION_DENIED");
    expect(() => submit(one, epoch)).toThrow("OPERATION_DENIED");
    status(epoch + 1, [one, two]);
    expect(() => submit(two, epoch + 1)).toThrow("OPERATION_DENIED");
  }
  prepare(one, 5);
  expect(() => submit(one, 5)).toThrow("OPERATION_DENIED");
});

it("binds explicit updates to their kind, target and current claim", async () => {
  const remove = await setup("removeMember", { target });
  expect(() => remove.prepare(two, 1)).toThrow();
  remove.prepare(one, 1);
  expect(() => remove.submit(two, 1)).toThrow("OPERATION_DENIED");
  remove.submit(one, 1);
  expect(() => remove.submit(one, 2)).toThrow("OPERATION_DENIED");
  const self = await setup("selfUpdate");
  self.local("mlsPrepareSelfUpdate", { bundle: bundle(1) });
  expect(() => self.submit(one, 1)).toThrow("OPERATION_DENIED");
  self.submit(one, 1, { removedDevices: [] });
  const add = await setup("addMember", { targetDevice: one });
  const item = { travelerId: traveler, deviceId: one, historyMode: "after_join" };
  const invite = (patch: Dict = {}) =>
    add.submit(one, 1, {
      addedDevices: [{ ...item, ...patch }],
      welcomeB64: "welcome",
      removedDevices: [],
    });
  expect(() => invite()).toThrow("OPERATION_DENIED");
  add
    .request("mlsClaimKeyPackage", { targetDevice: one })
    .finish(reply({ ...item, packageB64: "kp" }), true);
  add.local("mlsPrepareAddMember", { packageB64: "kp", bundle: bundle(1, true) });
  expect(() => invite({ historyMode: "approved_history" })).toThrow("OPERATION_DENIED");
  expect(() => invite({ travelerId: other })).toThrow("OPERATION_DENIED");
  expect(() => invite({ deviceId: two })).toThrow("OPERATION_DENIED");
  invite();
});

it("limits historical delivery to the server-selected pair and excludes general member removal", async () => {
  const sourceId = crypto.randomUUID();
  const address = { route: "room", sourceId, targetDeviceId: one };
  const { request, submit, open, historical } = await setup("shareHistory", address);
  const post = (transportGroup: string) =>
    request("mlsPostMessage", {
      ...address,
      transportGroup,
      id: message,
      ciphertextB64: "wire",
      epoch: 1,
    });
  request("mlsPrepareHistory", address).finish(
    reply({
      source: source(sourceId),
      targetDeviceId: one,
      transportGroup: other,
    }),
    true,
  );
  expect(() => post(group)).toThrow("OPERATION_DENIED");
  expect(() => submit(one, 1, { groupId: other })).toThrow("OPERATION_DENIED");
  expect(() => post(other)).toThrow();
  open();
  historical(sourceId);
  post(other);
});

it("binds a new history pair to its creation and member receipts", async () => {
  const sourceId = crypto.randomUUID();
  const address = { route: "room", sourceId, targetDeviceId: one };
  const { request, submit, local, confirm, open, historical } = await setup(
    "shareHistory",
    address,
  );
  const create = () => request("mlsCreateGroup", { groupId: other });
  expect(create).toThrow("OPERATION_DENIED");
  request("mlsPrepareHistory", address).finish(
    reply({
      source: source(sourceId),
      targetDeviceId: one,
      transportGroup: null,
    }),
    true,
  );
  open();
  const groupIdB64 = groupIdUuidToB64(other);
  local("mlsCreateGroup", { groupIdB64 });
  const creation = create();
  const claim = () => request("mlsClaimKeyPackage", { targetDevice: one });
  expect(claim).toThrow("OPERATION_DENIED");
  creation.finish(reply({ groupId: other }), true);
  const item = { travelerId: traveler, deviceId: one, historyMode: "after_join" };
  claim().finish(reply({ ...item, packageB64: "kp" }), true);
  local("mlsPrepareAddMember", { groupIdB64, packageB64: "kp", bundle: bundle(0, true) });
  const pair = (groupId: string) =>
    submit(one, 0, {
      addedDevices: [item],
      welcomeB64: "welcome",
      removedDevices: [],
      groupId,
    });
  expect(() => pair(group)).toThrow("OPERATION_DENIED");
  const receipt = pair(other);
  const deliver = () =>
    request("mlsPostMessage", {
      ...address,
      transportGroup: other,
      id: message,
      ciphertextB64: "wire",
      epoch: 1,
    });
  expect(deliver).toThrow("OPERATION_DENIED");
  receipt.finish(accepted(1), true);
  confirm(1, other);
  historical(sourceId);
  deliver();
});

it.each(["same", "removed", "extra"])(
  "rechecks the revoked set after a conflict (%s)",
  async (change) => {
    const unchanged = change === "same";
    const { request, local } = await setup("encrypt", { text: "\u0001" });
    const groupIdB64 = groupIdUuidToB64(group);
    let epoch = 0;
    let attempts = 0;
    let probes = 0;
    const calls: string[] = [];
    const host = createMlsHostSession({
      controlCall: async <T>(command: string, payload: unknown) => {
        const permit = request(command, payload as Dict);
        if (command === "mlsGroupStatus") {
          probes++;
          const result = {
            groupId: group,
            treeHash: hash,
            epoch,
            revokedDeviceIds:
              epoch === 0 || unchanged ? [one] : change === "removed" ? [] : [one, two],
          };
          permit.finish(reply(result), true);
          return result as T;
        }
        if (command !== "mlsSubmitCommit") throw Error(command);
        if (++attempts === 1) {
          const conflict = {
            error: "MLS_EPOCH_CONFLICT",
            currentEpoch: 1,
            missingCommits: [{ epoch: 1, actorDevice: other, commitB64: "d2lu", treeHash: hash }],
          };
          permit.conflict(conflict);
          throw Object.assign(Error("MLS_EPOCH_CONFLICT"), conflict);
        }
        permit.finish(accepted(2), true);
        return { epoch: 2, treeHash: hash } as T;
      },
      localOp: async <T>(op: string, raw: unknown) => {
        calls.push(op);
        const args = raw as Dict;
        if (op === "mlsEncryptApplication")
          local(op, {
            plaintextHash: await digest(args.plaintext as Uint8Array<ArrayBuffer>),
            aadHash: await digest(args.aad as Uint8Array<ArrayBuffer>),
          });
        else
          local(op, {
            ...args,
            ...(op === "mlsPrepareRemoveMember" ? { bundle: bundle(epoch) } : {}),
          });
        if (op === "mlsPrepareRemoveMember")
          return {
            groupIdB64,
            expectedEpoch: epoch,
            nextEpoch: epoch + 1,
            commitB64: "cmVtb3Zl",
            welcomeB64: null,
            nextTreeHashHex: hash,
          } as T;
        if (op === "mlsDiscardPendingCommit") return undefined as T;
        if (op === "mlsProcessCommit") epoch = 1;
        if (op === "mlsConfirmPendingCommit") epoch = 2;
        if (op === "mlsEncryptApplication") return "c2VhbGVk" as T;
        return { groupIdB64, epoch, treeHashHex: hash, members: [target] } as T;
      },
      trustedDevices: async () => [],
    });
    const result = host.encryptMessage(group, new Uint8Array([1]));
    if (unchanged) await expect(result).resolves.toMatchObject({ evictedDevices: [one] });
    else await expect(result).rejects.toThrow("OPERATION_DENIED");
    expect(probes).toBe(2);
    expect(attempts).toBe(unchanged ? 2 : 1);
    expect(calls.filter((c) => c === "mlsPrepareRemoveMember")).toHaveLength(attempts);
    expect(calls.includes("mlsEncryptApplication")).toBe(unchanged);
  },
);

it("cannot turn a host hint or incomplete directory into a removal decision", async () => {
  const called: string[] = [];
  const host = createMlsHostSession({
    controlCall: async <T>() =>
      ({
        groupId: group,
        epoch: 1,
        treeHash: hash,
        revokedDeviceIds: [],
      }) as T,
    localOp: async <T>(op: string) => {
      called.push(op);
      return { epoch: 1, members: [{ userId: traveler, deviceId: one }] } as T;
    },
    trustedDevices: async () => [],
  });
  await expect(host.encryptMessage(group, new Uint8Array(), undefined, [one])).rejects.toThrow(
    "MLS_ACCESS_DENIED",
  );
  expect(called).toEqual(["mlsGroupSummary"]);
});

it("requires the exact local action and group even without a hotel mailbox or room ref", async () => {
  const { local, tickets } = await setup("decrypt", { ciphertextB64: "c2VhbGVk" });
  const cipher = { ciphertextHash: await hashText("c2VhbGVk") };
  const open = (extra: Dict = {}, outer: Dict = {}) =>
    local("mlsDecryptApplication", { ...cipher, ...extra }, outer);
  for (const patch of [
    { ref: other },
    { session: other },
    { ticket: "room" },
    { source: "main" },
    { dreamCall: other },
  ])
    expect(() => open({}, patch)).toThrow();
  expect(() => open({ groupIdB64: groupIdUuidToB64(other) })).toThrow();
  expect(() => open({ ciphertextHash: hash })).toThrow();
  expect(() => open({ ciphertextB64: "c2VhbGVk" })).toThrow();
  for (const op of [
    "mlsOpenDelivery",
    "mlsLeaveLocal",
    "mlsGroupSummary",
    "mlsPrepareSelfUpdate",
    "mlsExportSecret",
    "mlsGenerateKeyPackages",
    "mlsPendingMembership",
  ])
    expect(() => local(op)).toThrow();
  open();
  expect(() => open()).toThrow();
  tickets.clear();
  expect(() => open()).toThrow();
  const summary = await setup("summary");
  expect(() => summary.local("mlsGroupSummary", { groupIdB64: groupIdUuidToB64(other) })).toThrow();
  summary.local("mlsGroupSummary");
  expect(() => summary.local("mlsGroupSummary")).toThrow();
});

it("restricts snapshot export to its label, epoch and requested group", async () => {
  const { local } = await setup("exportSnapshotKey", { epoch: 256 });
  const exportKey = (extra: Dict = {}) =>
    local("mlsExportSecret", {
      labelB64: btoa("ddh-snapshot"),
      contextB64: btoa(String.fromCharCode(0, 0, 0, 0, 0, 0, 1, 0)),
      len: 32,
      ...extra,
    });
  for (const wrong of [
    { len: 64 },
    { labelB64: btoa("other") },
    { contextB64: btoa("12345678") },
    { groupIdB64: groupIdUuidToB64(other) },
  ])
    expect(() => exportKey(wrong)).toThrow();
  exportKey();
  expect(() => exportKey()).toThrow();
});

it("limits key generation, commit replay and directed reads to known receipts", async () => {
  const { local, request } = await setup("fetch");
  expect(() => local("mlsGenerateKeyPackages", { count: 16 })).toThrow();
  const packet = {
    ...source(message),
    transportGroup: other,
    targetDeviceId: actor,
    sourceId: one,
  };
  const page = request("mlsFetchMessages", { route: "room", after: 0 });
  const args = { groupIdB64: groupIdUuidToB64(other), ciphertextB64: "source" };
  const read = (patch: Dict = {}) => local("mlsOpenDelivery", { ...args, ...patch });
  page.finish(reply({ messages: [packet] }), false);
  expect(() => read()).toThrow();
  expect(() => request("mlsFetchCommits", { groupId: other, afterEpoch: 1 })).toThrow();
  expect(() => request("mlsFetchWelcomes", {})).toThrow();
  page.finish(reply({ messages: [packet] }), true);
  request("mlsFetchWelcomes", {}).finish(reply({ welcomes: [] }), true);
  expect(() => local("mlsGenerateKeyPackages", { count: 1 })).toThrow();
  local("mlsGenerateKeyPackages", { count: 16 });
  expect(() => local("mlsGenerateKeyPackages", { count: 16 })).toThrow();
  const sync = request("mlsFetchCommits", { groupId: other, afterEpoch: 1 });
  const replay = (patch: Dict = {}) =>
    local("mlsProcessCommit", { groupIdB64: args.groupIdB64, commitB64, treeHash: hash, ...patch });
  expect(() => replay()).toThrow();
  sync.finish(
    reply({ commits: [{ actorDevice: one, epoch: 2, commitB64, treeHash: hash }] }),
    true,
  );
  expect(() => replay({ commitB64: "other" })).toThrow();
  expect(() => replay({ groupIdB64: groupIdUuidToB64(group) })).toThrow();
  replay();
  expect(() => replay()).toThrow();
  expect(() => read({ historySource: true })).toThrow();
  expect(() => read({ groupIdB64: groupIdUuidToB64(group) })).toThrow();
  read();
  expect(() => read()).toThrow();
});

it("limits automatic Welcome processing to the requested group and verified page transports", async () => {
  const unrelated = crypto.randomUUID();
  const welcomes = [group, other, unrelated].map((groupId) => ({
    id: crypto.randomUUID(),
    groupId,
    epoch: 1,
    welcomeB64: "welcome",
  }));
  const copy = { ...source(message), transportGroup: other, targetDeviceId: actor, sourceId: one };
  for (const [verb, messages, allowed] of [
    ["fetch", [], [group]],
    ["fetch", [copy], [group, other]],
    ["syncWelcomes", [], [group, other, unrelated]],
  ] as const) {
    const { local, request } = await setup(verb);
    if (verb === "fetch") {
      const page = request("mlsFetchMessages", { route: "room", after: 0 });
      expect(() => request("mlsFetchWelcomes", {})).toThrow();
      page.finish(reply({ messages }), true);
    }
    request("mlsFetchWelcomes", {}).finish(reply({ welcomes }), true);
    for (const { id, groupId, epoch, welcomeB64 } of welcomes) {
      const scope = { groupIdB64: groupIdUuidToB64(groupId) };
      const summary = () => local("mlsGroupSummary", scope);
      const join = () => local("mlsJoinFromWelcome", { ...scope, epoch, welcomeB64 });
      const sync = () => request("mlsFetchCommits", { groupId, afterEpoch: epoch });
      const ack = () => request("mlsAckWelcome", { welcomeId: id });
      if (!allowed.includes(groupId)) {
        expect(summary).toThrow();
        expect(join).toThrow();
        expect(sync).toThrow();
        expect(ack).toThrow();
        continue;
      }
      summary();
      join();
      expect(ack).toThrow();
      sync().finish(reply({ commits: [], hasMore: false }), true);
      ack();
      expect(ack).toThrow();
    }
  }
});

it("requires approved content and AAD, a matching status and no unconfirmed member changes", async () => {
  const { local, status } = await setup("encrypt", { text: "text", aad: "aad" });
  const input = { plaintextHash: await hashText("text"), aadHash: await hashText("aad") };
  const encrypt = (extra: Dict = {}) => local("mlsEncryptApplication", { ...input, ...extra });
  expect(() => encrypt()).toThrow();
  status(2, []);
  for (const extra of [{ plaintextHash: hash }, { aadHash: hash }, { plaintextB64: "dGV4dA==" }])
    expect(() => encrypt(extra)).toThrow();
  encrypt();
  expect(() => encrypt()).toThrow();
  const post = await setup("post", { text: "text" });
  post.status(2, []);
  const delivery = { epoch: 2, ciphertextB64: "sealed" };
  const prepare = (patch: Dict = {}) =>
    post.local("mlsPrepareDelivery", {
      plaintextHash: input.plaintextHash,
      delivery,
      aadB64: btoa(JSON.stringify(["daydream.delivery/1", group, "room", message, null, null])),
      ...patch,
    });
  expect(() => prepare({ historySource: true })).toThrow();
  expect(() => prepare({ plaintextHash: hash })).toThrow();
  expect(() =>
    prepare({
      aadB64: btoa(JSON.stringify(["daydream.delivery/1", group, "other", message, null, null])),
    }),
  ).toThrow();
  prepare();
  const submit = (patch: Dict = {}) =>
    post.request("mlsPostMessage", {
      ...delivery,
      id: message,
      route: "room",
      transportGroup: group,
      ...patch,
    });
  expect(() => submit({ id: other })).toThrow();
  expect(() => submit({ ciphertextB64: "different" })).toThrow();
  const attempt = submit();
  const saved = {
    stored: true,
    seq: 1,
    id: message,
    route: "room",
    groupId: group,
    transportGroup: group,
    epoch: 2,
  };
  expect(() => attempt.finish(reply({ ...saved, id: other }), true)).toThrow();
  attempt.finish(reply(saved), true);
});

it("only an authenticated matching winner may confirm an already accepted proposal", async () => {
  const { local, submit, confirm } = await setup("selfUpdate");
  local("mlsPrepareSelfUpdate", { bundle: bundle(2) });
  expect(() => submit(one, 2, { removedDevices: [], commitB64: "swapped" })).toThrow();
  const tx = submit(one, 2, { removedDevices: [] });
  const conflict = {
    error: "MLS_EPOCH_CONFLICT",
    currentEpoch: 3,
    missingCommits: [{ epoch: 3, actorDevice: actor, commitB64, treeHash: hash }],
  };
  for (const wrong of [
    { error: "CONFLICT" },
    { currentEpoch: 2 },
    { missingCommits: [] },
    { missingCommits: [{ ...conflict.missingCommits[0], actorDevice: two }] },
  ])
    expect(() => tx.conflict({ ...conflict, ...wrong })).toThrow();
  expect(() => confirm(3)).toThrow();
  tx.conflict(conflict);
  expect(() => local("mlsDiscardPendingCommit", { commitB64 })).toThrow();
  confirm(3);
  expect(() => confirm(3)).toThrow();
});
