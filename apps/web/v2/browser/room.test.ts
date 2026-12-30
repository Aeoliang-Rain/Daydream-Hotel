import { afterEach, expect, it, vi } from "vitest";
import { RoomAuthority, RoomGrants } from "../../../../platform/sdk/src/business-room";
import { type BusinessRequest, projectFields } from "../../../../platform/sdk/src/local-business";
import type { Engine } from "./engine";
import { type Dict, type Profile, hash, utf8 } from "./shared";
import { Tickets, messageTextHash } from "./tickets";

const uuid = () => crypto.randomUUID();
const source = "bridge";
const dream = uuid();
const device = uuid();
const user = uuid();
const ref = uuid();
const session = uuid();
const message = uuid();
const index = { dream, source, epoch: 3, digest: "package" };
const groupIdB64 = btoa(
  String.fromCharCode(
    ...session
      .replaceAll("-", "")
      .match(/../g)!
      .map((x) => Number.parseInt(x, 16)),
  ),
);
const state = {
  context: { app: dream, session, epoch: "3", roster: "approved" },
  devices: [{ deviceId: device, userId: user }],
  owner: true,
  manager: true,
  managerAvailable: true,
  initialized: true,
  joined: true,
  available: 2,
};
const packet = { epoch: 6, ciphertextB64: "stored ciphertext" };
const delivery = {
  ...packet,
  groupId: session,
  transportGroup: session,
  route: "room",
  id: message,
};
const wire = (result: unknown) => ({ epoch: 3, state: "CURRENT", result });
const request = (name: string, input: Dict = {}): BusinessRequest => ({
  module: source,
  call: { name: `secure.${name}`, input, version: 1 },
});
const clear = new Set<Tickets>();
afterEach(() => {
  for (const tickets of clear) tickets.clear();
  clear.clear();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function fixture(access: "read" | "send" = "send") {
  const tickets = new Tickets(
    {
      program: { layers: { bridge: { secure: ["send", "read", "members", "media"] } } },
    } as unknown as Engine,
    {} as Profile,
    () => {},
    () => true,
  );
  clear.add(tickets);
  const permission = access === "send" ? "e2eeSend" : "e2eeRead";
  const grant = { device, ref, session, permission, ticket: "room-grant" };
  function issue(name: string, input: Dict = {}, textHash?: string) {
    const task = uuid();
    const req = request(name, input);
    const ticket = tickets.service(task, req, textHash);
    const reply = (value: unknown) => tickets.serviceReply(task, req, value);
    const send = (command: string, data: Dict) =>
      tickets.authorize(
        command,
        { ...index, dreamCall: ticket, ...data },
        "main",
        new AbortController().signal,
        () => {},
      );
    const action = (action: string, extra: Dict = {}) =>
      send("sealed", { sealed: { ...grant, action, ...extra } });
    const call = (op: string, args: Dict, extra: Dict = {}) =>
      send("roomDevice", { ...grant, op, nonce: uuid(), args: { groupIdB64, ...args }, ...extra });
    const control = (command: string, fields: Dict = {}) =>
      action("mls", { command, mls: { deviceId: device, groupId: session, ...fields } });
    const status = (extra: Dict = {}) =>
      action("status").finish(wire({ ...state, ...extra }), true);
    const group = (revokedDeviceIds: string[] = []) =>
      control("mlsGroupStatus").finish(
        wire({ groupId: session, treeHash: "tree", epoch: 6, revokedDeviceIds }),
        true,
      );
    return { task, ticket, reply, send, action, call, control, status, group };
  }
  const purpose = "show this room";
  const begin = issue("sessions.open", { access, purpose });
  const scope = {
    device,
    session,
    permission,
    purpose,
    app: dream,
    package: index.digest,
    generation: "3",
    instance: uuid(),
    user,
    policy: "1",
  };
  const challenge = { scope, nonce: uuid(), expires: Date.now() / 1000 + 90 };
  const proof = { device, ref, session, permission };
  const permit = (approved: Dict) =>
    begin.send("roomDevice", {
      ...proof,
      op: "permit",
      nonce: uuid(),
      args: { challenge, approved },
    });
  function open() {
    begin.action("rooms").finish(wire([{ session }]), true);
    begin.action("begin", { purpose }).finish(wire(challenge), true);
    permit(scope);
    begin
      .action("confirm", { signature: "device signature" })
      .finish(wire({ ticket: grant.ticket, expires: Math.floor(Date.now() / 1000) + 300 }), true);
    return begin;
  }
  return { grant, issue, open, begin, permit, scope, challenge, purpose, tickets };
}

it("uses the authenticated selection and exact challenge, then confines the grant to this module, run, device, operation and reference", () => {
  const f = fixture();
  const select = f.begin.action("rooms");
  expect(() => select.finish(wire([{ session }]))).toThrow();
  expect(() => f.begin.action("begin", { purpose: f.purpose })).toThrow();
  select.finish(wire([{ session }]), true);
  expect(() => f.begin.action("begin", { session: uuid(), purpose: f.purpose })).toThrow();
  expect(() => f.begin.action("begin", { purpose: "another use" })).toThrow();
  f.begin.action("begin", { purpose: f.purpose }).finish(wire(f.challenge), true);
  expect(() => f.permit({ ...f.scope, device: uuid() })).toThrow();
  expect(() => f.begin.action("confirm", { signature: "unapproved" })).toThrow();
  f.permit(f.scope);
  const confirm = f.begin.action("confirm", { signature: "device signature" });
  const result = { ticket: f.grant.ticket, expires: Math.floor(Date.now() / 1000) + 300 };
  expect(() => confirm.finish({ ...wire(result), epoch: 4 }, true)).toThrow();
  const watch = f.issue("sessions.watch", { ref });
  expect(() => watch.status()).toThrow();
  confirm.finish(wire(result), true);
  for (const key of ["ref", "session", "device", "ticket", "permission"]) {
    expect(() => watch.action("status", { [key]: uuid() })).toThrow();
  }
  expect(() =>
    watch.send("sealed", { source: "main", sealed: { ...f.grant, action: "status" } }),
  ).toThrow();
  expect(() => f.issue("messages.read", { ref, id: message }).status()).toThrow();
  watch.status();
  const invite = f.issue("members.invite", { ref, member: user });
  expect(() => invite.action("invite", { member: user })).toThrow();
  invite.status();
  invite.group();
  expect(() => invite.action("remove", { member: user })).toThrow();
  expect(() => invite.action("invite", { member: uuid() })).toThrow();
  invite.action("invite", { member: user });
  const close = f.issue("sessions.close", { ref });
  close.action("close").finish(wire({ closed: true }), true);
  expect(() => watch.status()).toThrow();
  f.tickets.clear();
  expect(() => watch.status()).toThrow();
});

it("expires a verified grant independently of a new business ticket", () => {
  vi.useFakeTimers();
  const f = fixture();
  f.open();
  vi.setSystemTime(Date.now() + 301000);
  expect(() => f.issue("sessions.watch", { ref }).status()).toThrow();
});

it("retries only the original message, permits an earlier epoch and settles exactly the acknowledged ciphertext once", () => {
  const f = fixture();
  f.open();
  const t = f.issue("messages.retry", { ref, id: message });
  t.status();
  const pending = { id: message, delivery: { ...packet, epoch: 5 } };
  expect(() => t.call("mlsPendingDelivery", pending)).toThrow();
  t.group();
  expect(() => t.call("mlsPendingDelivery", { ...pending, id: uuid() })).toThrow();
  expect(() => t.call("mlsPendingDelivery", { ...pending, groupIdB64: btoa("wrong") })).toThrow();
  expect(() => t.call("mlsQueueDelivery", pending)).toThrow();
  t.call("mlsPendingDelivery", pending);
  const send = (change: Dict) =>
    t.action("send", { roster: "approved", delivery: { ...delivery, epoch: 5, ...change } });
  for (const change of [
    { route: "history" },
    { transportGroup: uuid() },
    { groupId: uuid() },
    { id: uuid() },
    { fileId: uuid() },
    { ciphertextB64: "other" },
    { epoch: 6 },
    { targetDeviceId: uuid() },
  ])
    expect(() => send(change)).toThrow();
  const receipt = send({});
  const stored = {
    stored: true,
    id: message,
    groupId: session,
    transportGroup: session,
    route: "room",
    epoch: 5,
    seq: 8,
  };
  const settle = (ciphertextB64 = packet.ciphertextB64) =>
    t.call("mlsSettleDelivery", { id: message, ciphertextB64 });
  expect(() => settle()).toThrow();
  expect(() => receipt.finish(wire(stored))).toThrow();
  expect(() => receipt.finish(wire({ ...stored, transportGroup: uuid() }), true)).toThrow();
  expect(() => settle()).toThrow();
  receipt.finish(wire(stored), true);
  expect(() => settle("wrong ciphertext")).toThrow();
  settle();
  expect(() => settle()).toThrow();
  expect(() => send({})).toThrow();
  expect(t.reply({ id: message, sequence: "8" })).toEqual({ id: message, sequence: "8" });
});

it("binds the authorized text hash, id, canonical AAD and exact queued delivery before first send", async () => {
  const handles = new RoomGrants();
  const g = {
    session,
    permission: "e2eeSend",
    ticket: "grant",
    device,
    module: source,
    expires: Math.floor(Date.now() / 1000) + 300,
  };
  handles.remember(ref, g);
  const text = "确认后发送";
  const tx = request("messages.send", { ref, text, id: message });
  const authority = new RoomAuthority(handles, await hash(utf8.encode(text)));
  const sealed = (action: string, extra: Dict = {}) => ({
    ...index,
    sealed: { ...g, ref, action, ...extra },
  });
  const status = sealed("status");
  authority.command(tx, status);
  authority.accepted(tx, status, wire(state));
  const group = sealed("mls", {
    command: "mlsGroupStatus",
    mls: { groupId: session, deviceId: device },
  });
  authority.command(tx, group);
  authority.accepted(
    tx,
    group,
    wire({ groupId: session, epoch: 6, treeHash: "tree", revokedDeviceIds: [] }),
  );
  const args = {
    groupIdB64,
    id: message,
    plaintextHash: await hash(utf8.encode(text)),
    delivery: packet,
    aadB64: btoa(JSON.stringify(["daydream.delivery/1", session, "room", message, null, null])),
  };
  const queue = (extra: Dict) => {
    const { module, expires, ...auth } = g;
    return authority.device(tx, {
      ...index,
      ...auth,
      ref,
      op: "mlsQueueDelivery",
      nonce: uuid(),
      args: { ...args, ...extra },
    });
  };
  for (const wrong of [
    { id: uuid() },
    { fileId: uuid() },
    { plaintextHash: "altered" },
    { aadB64: "wrong" },
    { plaintextB64: btoa("forbidden") },
  ])
    expect(() => queue(wrong)).toThrow();
  queue({});
  const sending = sealed("send", { roster: "approved", delivery });
  const shown = { id: message, sequence: "17" };
  const check = (value: unknown = shown) => authority.presentation(tx, value);
  expect(() => check()).toThrow();
  authority.command(tx, sending);
  expect(() => check()).toThrow();
  authority.accepted(
    tx,
    sending,
    wire({
      stored: true,
      seq: 17,
      id: message,
      epoch: 6,
      groupId: session,
      transportGroup: session,
      route: "room",
    }),
  );
  expect(() => check()).toThrow();
  const { module, expires, ...auth } = g;
  authority.device(tx, {
    ...index,
    ...auth,
    ref,
    op: "mlsSettleDelivery",
    nonce: uuid(),
    args: { groupIdB64, id: message, ciphertextB64: packet.ciphertextB64 },
  });
  for (const wrong of [
    { id: uuid() },
    { sequence: "18" },
    { sequence: 17 },
    { sequence: "017" },
    { debug: "no" },
  ])
    expect(() => check({ ...shown, ...wrong })).toThrow();
  expect(check()).toEqual(shown);
});

it("projects a pending id only for the matching service call after real loss and fresh approval", async () => {
  const f = fixture();
  f.open();
  const input = { ref, id: message, text: "待确认" };
  const digest = await messageTextHash(request("messages.send", input));
  const queued = { error: "DELIVERY_UNCONFIRMED", retryId: message };
  const prepare = (stage: string) => {
    const t = f.issue("messages.send", input, digest);
    t.status();
    t.group();
    if (stage === "ready") return { t };
    t.call("mlsQueueDelivery", {
      id: message,
      delivery: packet,
      plaintextHash: digest,
      aadB64: btoa(JSON.stringify(["daydream.delivery/1", session, "room", message, null, null])),
    });
    if (stage === "queued") return { t };
    const sending = t.action("send", { delivery, roster: state.context.roster });
    if (stage === "sent") return { t, sending };
    sending.lostReceipt();
    if (stage !== "lost") t.status();
    return { t, sending };
  };
  for (const stage of ["ready", "queued", "sent", "lost"]) {
    const { t } = prepare(stage);
    expect(() => t.reply(queued)).toThrow();
  }
  for (const invalid of [
    { ...queued, retryId: uuid() },
    { ...queued, ciphertextB64: packet.ciphertextB64 },
  ]) {
    const { t } = prepare("verified");
    expect(() => t.reply(invalid)).toThrow();
  }
  const { t, sending } = prepare("verified");
  expect(() => f.tickets.serviceReply(t.task, request("messages.retry", input), queued)).toThrow();
  const shown = t.reply(queued);
  expect(shown).toEqual(queued);
  expect(projectFields(["retryId"], shown)).toEqual(queued);
  expect(projectFields([], shown)).toEqual({ error: "DELIVERY_UNCONFIRMED" });
  expect(() => t.reply(queued)).toThrow();
  expect(() => sending!.lostReceipt()).toThrow();
});

it("rejects stale retry ids and false recovery claims in a service reply", () => {
  const f = fixture();
  f.open();
  const changed = () => {
    const t = f.issue("messages.retry", { ref, id: message });
    t.status();
    t.group();
    t.call("mlsPendingDelivery", { id: message, delivery: packet });
    t.action("send", { delivery, roster: state.context.roster }).lostReceipt();
    t.status({ context: { ...state.context, roster: "changed" } });
    return t;
  };
  expect(() => changed().reply({ error: "DELIVERY_UNCONFIRMED", retryId: message })).toThrow();
  expect(changed().reply({ error: "ROSTER_CHANGED" })).toEqual({ error: "ROSTER_CHANGED" });
  expect(() => f.issue("history.requestRecovery").reply({ completed: true })).toThrow();
  expect(f.issue("history.requestRecovery").reply({ completed: false })).toEqual({
    completed: false,
  });
});

it("requires the new manager device to finish its own welcome before managing the room", () => {
  const f = fixture();
  f.open();
  const t = f.issue("members.remove", { ref, member: user });
  t.status({ owner: false, manager: true });
  t.group();
  const remove = () => t.action("remove", { member: user });
  expect(remove).toThrow();
  const welcome = { groupId: session, id: uuid(), epoch: 6, welcomeB64: "welcome" };
  t.control("mlsFetchWelcomes").finish(wire({ welcomes: [welcome] }), true);
  expect(remove).toThrow();
  t.call("mlsJoinFromWelcome", { epoch: 6, welcomeB64: "welcome" });
  t.control("mlsAckWelcome", { welcomeId: welcome.id }).finish(wire({ completed: true }), true);
  t.group();
  remove();
  const next = f.issue("members.invite", { ref, member: user });
  next.status({ owner: false, manager: true });
  next.control("mlsFetchWelcomes").finish(wire({ welcomes: [] }), true);
  next.group();
  next.action("invite", { member: user });
});

it("only an owner with a current roster can remove stale devices or resume a pending admission", () => {
  const f = fixture();
  f.open();
  const t = f.issue("messages.send", { ref, id: message, text: "test" });
  const target = uuid();
  const travelerId = uuid();
  const devices = [...state.devices, { deviceId: target, userId: travelerId }];
  t.status({ devices, owner: false, manager: false });
  t.group([target]);
  const remove = () =>
    t.call("mlsPrepareRemoveMember", {
      target: { deviceId: target, userId: travelerId, instanceId: uuid() },
    });
  expect(remove).toThrow();
  t.status({ devices });
  t.group([target]);
  expect(() => t.control("mlsClaimKeyPackage", { targetDevice: target })).toThrow();
  expect(() =>
    t.control("mlsSubmitCommit", {
      addedDevices: [],
      removedDevices: [target],
      expectedEpoch: 6,
      nextTreeHash: "new",
      commitB64: "commit",
    }),
  ).toThrow();
  remove();
  const submitted = t.control("mlsSubmitCommit", {
    addedDevices: [],
    removedDevices: [target],
    expectedEpoch: 6,
    nextTreeHash: "new",
    commitB64: "commit",
  });
  const confirm = () =>
    t.call("mlsConfirmPendingCommit", { commitB64: "commit", epoch: 7, treeHash: "new" });
  expect(confirm).toThrow();
  expect(() => t.call("mlsDiscardPendingCommit", { commitB64: "commit" })).toThrow();
  submitted.finish(wire({ epoch: 7, treeHash: "new" }), true);
  confirm();
  const add = {
    commitB64: "pending",
    nextTreeHash: "updated",
    welcomeB64: "welcome",
    addedDevices: [{ deviceId: target, travelerId, historyMode: "after_join" }],
    removedDevices: [],
  };
  const pending = (change: Dict) =>
    t.call("mlsPendingMembership", { epoch: 7, treeHash: "new", pending: { ...add, ...change } });
  expect(() =>
    pending({ addedDevices: [{ ...add.addedDevices[0], historyMode: "approved_history" }] }),
  ).toThrow();
  expect(() =>
    pending({ addedDevices: [{ ...add.addedDevices[0], travelerId: uuid() }] }),
  ).toThrow();
  pending({});
  expect(() =>
    t.control("mlsSubmitCommit", { ...add, expectedEpoch: 7, commitB64: "replaced" }),
  ).toThrow();
  t.control("mlsSubmitCommit", { ...add, expectedEpoch: 7 }).finish(
    wire({ epoch: 8, treeHash: "updated" }),
    true,
  );
  t.call("mlsConfirmPendingCommit", { commitB64: "pending", epoch: 8, treeHash: "updated" });
  expect(() => t.control("mlsPostMessage")).toThrow();
  expect(() => t.control("mlsPrepareHistory")).toThrow();
});

it("permits conflict recovery only after the genuine response and only for its exact commits", () => {
  const f = fixture();
  f.open();
  const t = f.issue("sessions.watch", { ref });
  const target = uuid();
  t.status();
  t.group([target]);
  t.call("mlsPrepareRemoveMember", {
    target: { deviceId: target, userId: uuid(), instanceId: uuid() },
  });
  const submission = t.control("mlsSubmitCommit", {
    expectedEpoch: 6,
    commitB64: "pending",
    nextTreeHash: "next",
    addedDevices: [],
    removedDevices: [target],
  });
  const missing = { commitB64: "other", treeHash: "other-tree" };
  const conflict = {
    error: "MLS_EPOCH_CONFLICT",
    currentEpoch: 7,
    missingCommits: [missing],
    hasMore: false,
  };
  submission.finish(wire(conflict), true);
  expect(() =>
    t.call("mlsConfirmPendingCommit", { commitB64: "pending", epoch: 7, treeHash: "next" }),
  ).toThrow();
  expect(() => t.call("mlsDiscardPendingCommit", { commitB64: "other" })).toThrow();
  t.call("mlsDiscardPendingCommit", { commitB64: "pending" });
  expect(() => t.call("mlsProcessCommit", { ...missing, treeHash: "wrong" })).toThrow();
  t.call("mlsProcessCommit", missing);
  expect(() => t.call("mlsProcessCommit", missing)).toThrow();
});

it("checks the staged attachment request and the file bound to the queued message", () => {
  const f = fixture();
  f.open();
  const t = f.issue("attachments.prepare", { ref });
  t.status();
  const request = uuid();
  const id = uuid();
  t.action("fileBegin", { request, kind: "application/ciphertext", name: "sealed.bin" }).finish(
    wire({ id, committed: false }),
    true,
  );
  expect(() => t.action("filePart", { request: uuid(), id, part: 0 })).toThrow();
  t.action("filePart", { request, id, part: 0 });
  expect(() => t.action("fileCommit", { id: uuid(), request })).toThrow();
  const commit = t.action("fileCommit", { id, request });
  t.group();
  const queue = (fileId: string) =>
    t.call("mlsQueueDelivery", {
      id: message,
      fileId,
      plaintextHash: "digest",
      delivery: { ...packet, fileId },
      aadB64: btoa(
        JSON.stringify(["daydream.delivery/1", session, "room", message, null, null, fileId]),
      ),
    });
  expect(() => queue(id)).toThrow();
  commit.finish(wire({ staged: true }), true);
  expect(() => queue(uuid())).toThrow();
  queue(id);
  expect(() => t.action("send", { delivery, roster: "approved" })).toThrow();
  t.action("send", { delivery: { ...delivery, fileId: id }, roster: "approved" }).finish(
    wire({
      stored: true,
      id: message,
      seq: 13,
      epoch: 6,
      groupId: session,
      transportGroup: session,
      route: "room",
    }),
    true,
  );
  t.call("mlsSettleDelivery", { id: message, ciphertextB64: packet.ciphertextB64 });
  expect(t.reply({ id: message, sequence: "13" })).toEqual({ id: message, sequence: "13" });
});

it("rejects successful service replies before settlement and preserves ordinary errors", () => {
  const f = fixture();
  f.open();
  const attempt = (stage: string) => {
    const tx = f.issue("messages.retry", { ref, id: message });
    tx.status();
    tx.group();
    tx.call("mlsPendingDelivery", {
      id: message,
      ...(stage === "missing" ? {} : { delivery: packet }),
    });
    if (stage === "missing" || stage === "pending") return tx;
    const send = tx.action("send", { delivery, roster: "approved" });
    if (stage === "sent") return tx;
    send.finish(
      wire({
        stored: true,
        seq: 5,
        id: message,
        epoch: 6,
        groupId: session,
        transportGroup: session,
        route: "room",
      }),
      true,
    );
    if (stage === "stored") return tx;
    tx.call("mlsSettleDelivery", { id: message, ciphertextB64: packet.ciphertextB64 });
    return tx;
  };
  for (const stage of ["missing", "pending", "sent", "stored"]) {
    const t = attempt(stage);
    expect(() => t.reply({ id: message, sequence: "5" })).toThrow();
  }
  for (const invalid of [
    { id: uuid(), sequence: "5" },
    { id: message, sequence: 5 },
    { id: message, sequence: "05" },
    { id: message, sequence: "6" },
    { id: message, sequence: "5", error: "CANCELLED" },
  ]) {
    const t = attempt("settled");
    expect(() => t.reply(invalid)).toThrow();
  }
  expect(attempt("missing").reply({ error: "MISSING_KEY" })).toEqual({ error: "MISSING_KEY" });
  expect(attempt("sent").reply({ error: "DELIVERY_STATUS_UNKNOWN" })).toEqual({
    error: "DELIVERY_STATUS_UNKNOWN",
  });
  expect(f.issue("attachments.prepare", { ref }).reply({ error: "CANCELLED" })).toEqual({
    error: "CANCELLED",
  });
});

it("lists only this device's approved room outbox with stable bounded metadata", () => {
  const f = fixture();
  f.open();
  const view = () => {
    const t = f.issue("messages.pending", { ref });
    t.status({ managerAvailable: false, manager: false, owner: false });
    t.call("mlsListPendingDeliveries", {});
    return t;
  };
  const pending = [{ id: message, attachment: true }];
  const t = f.issue("messages.pending", { ref });
  expect(() => t.call("mlsListPendingDeliveries", {})).toThrow();
  t.status({ managerAvailable: false });
  expect(() => t.call("mlsListPendingDeliveries", { groupIdB64: btoa("other") })).toThrow();
  expect(() => t.call("mlsListPendingDeliveries", { pending })).toThrow();
  expect(() => t.call("mlsPendingDelivery", { id: message, delivery: packet })).toThrow();
  expect(() => t.action("send", { delivery, roster: "approved" })).toThrow();
  expect(() => t.control("mlsGroupStatus")).toThrow();
  t.call("mlsListPendingDeliveries", {});
  expect(() => t.call("mlsListPendingDeliveries", {})).toThrow();
  expect(t.reply({ pending })).toEqual({ pending });
  expect(view().reply({ pending: [] })).toEqual({ pending: [] });
  const max = Array.from({ length: 33 }, () => uuid())
    .sort()
    .map((id) => ({ id, attachment: false }));
  expect(view().reply({ pending: max.slice(0, 32) })).toEqual({ pending: max.slice(0, 32) });
  for (const invalid of [
    { pending: max },
    { pending: max.slice(0, 2).reverse() },
    { pending: [...pending, ...pending] },
    { pending: [{ id: message, attachment: "true" }] },
    { pending: [{ id: message, attachment: true, ciphertextB64: "no" }] },
    { pending, sequence: "1" },
    { completed: true },
  ]) {
    const tx = view();
    expect(() => tx.reply(invalid)).toThrow();
  }
});

it("discard needs an approved lookup of that exact pending id and ciphertext, never a network send", () => {
  const f = fixture();
  f.open();
  const issue = () => f.issue("messages.discard", { ref, id: message });
  const args = { id: message, ciphertextB64: packet.ciphertextB64 };
  const get = { id: message, delivery: packet };
  const cancel = issue();
  expect(cancel.reply({ completed: false })).toEqual({ completed: false });
  const missing = issue();
  missing.status();
  missing.call("mlsPendingDelivery", { id: message });
  expect(() => missing.call("mlsDiscardDelivery", args)).toThrow();
  expect(missing.reply({ error: "MISSING_KEY" })).toEqual({ error: "MISSING_KEY" });
  const early = issue();
  early.status();
  early.call("mlsPendingDelivery", get);
  expect(() => early.reply({ completed: true })).toThrow();
  const t = issue();
  expect(() => t.call("mlsPendingDelivery", get)).toThrow();
  t.status({ managerAvailable: false, owner: false, manager: false });
  expect(() => t.call("mlsDiscardDelivery", args)).toThrow();
  expect(() => t.call("mlsPendingDelivery", { ...get, id: uuid() })).toThrow();
  expect(() => t.call("mlsListPendingDeliveries", {})).toThrow();
  t.call("mlsPendingDelivery", get);
  expect(() => t.call("mlsPendingDelivery", get)).toThrow();
  expect(() => t.call("mlsSettleDelivery", args)).toThrow();
  expect(() => t.action("send", { delivery, roster: "approved" })).toThrow();
  for (const change of [{ id: uuid() }, { groupIdB64: btoa("other") }, { ciphertextB64: "wrong" }])
    expect(() => t.call("mlsDiscardDelivery", { ...args, ...change })).toThrow();
  t.call("mlsDiscardDelivery", args);
  expect(() => t.call("mlsDiscardDelivery", args)).toThrow();
  expect(t.reply({ completed: true })).toEqual({ completed: true });
});

it("requires a live send grant, joined status and the current device for both outbox operations", () => {
  const read = fixture("read");
  read.open();
  const f = fixture();
  f.open();
  for (const [name, input, cmd, args] of [
    ["messages.pending", { ref }, "mlsListPendingDeliveries", {}],
    [
      "messages.discard",
      { ref, id: message },
      "mlsPendingDelivery",
      { id: message, delivery: packet },
    ],
  ] as const) {
    expect(() => read.issue(name, input).status()).toThrow();
    for (const patch of [{ joined: false }, { devices: [] }]) {
      const t = f.issue(name, input);
      t.status(patch);
      expect(() => t.call(cmd, args)).toThrow();
    }
    const t = f.issue(name, input);
    t.status();
    expect(() => t.call(cmd, args, { ref: uuid() })).toThrow();
    expect(() => t.call(cmd, args, { device: uuid() })).toThrow();
    expect(() => t.reply({ error: "MISSING_KEY", id: message })).toThrow();
  }
});

it("restricts readable ciphertext and file export to the real latest list and the exact operation", () => {
  const f = fixture("read");
  f.open();
  const file = uuid();
  for (const action of ["preview", "export"]) {
    const t = f.issue("attachments.open", { ref, id: message, action });
    t.status();
    const item = {
      message,
      state: "SEALED",
      attachment: true,
      delivery: { ...delivery, fileId: file },
    };
    const list = t.action("list", { after: "0" });
    const open = () => t.call("mlsOpenDelivery", { ciphertextB64: packet.ciphertextB64 });
    expect(open).toThrow();
    list.finish(wire({ items: [item] }), true);
    expect(() => t.call("mlsOpenDelivery", { ciphertextB64: "other" })).toThrow();
    open();
    const params = { message, id: file, part: 0 };
    expect(() => t.action("fileRead", { ...params, id: uuid() })).toThrow();
    expect(() => t.action("fileRead", { ...params, message: uuid() })).toThrow();
    t.action("fileRead", params);
    if (action === "export") t.action("fileExport", params);
    expect(() => t.action("fileExport", params)).toThrow();
    t.action("list", { after: "0" }).finish(
      wire({ items: [{ message, state: "RETRACTED" }] }),
      true,
    );
    expect(open).toThrow();
    expect(() => t.action("fileRead", params)).toThrow();
  }
});

it("separates managed control and explicit MLS even when both have a room route", () => {
  const f = fixture("read");
  const managed = f.open();
  managed.status();
  const t = f.issue("mls.syncWelcomes");
  const raw = (command: string, m: Dict) => t.send(command, { mls: { deviceId: device, ...m } });
  expect(() => raw("mlsGroupStatus", { groupId: session })).toThrow();
  expect(() => t.action("status")).toThrow();
  expect(() =>
    managed.send("mlsGroupStatus", { mls: { deviceId: device, groupId: session } }),
  ).toThrow();
  expect(() => managed.control("mlsGroupStatus", { groupId: uuid() })).toThrow();
  expect(() => managed.control("mlsPostMessage")).toThrow();
  const groupId = uuid();
  const welcome = { id: uuid(), epoch: 1, groupId, welcomeB64: "welcome" };
  const encoded = btoa(
    String.fromCharCode(
      ...groupId
        .replaceAll("-", "")
        .match(/../g)!
        .map((x) => Number.parseInt(x, 16)),
    ),
  );
  const join = (value = encoded) =>
    t.send("roomDevice", {
      op: "mlsJoinFromWelcome",
      nonce: uuid(),
      device,
      args: { groupIdB64: value, epoch: 1, welcomeB64: "welcome" },
    });
  expect(() => join()).toThrow();
  raw("mlsFetchWelcomes", {}).finish(wire({ welcomes: [welcome] }), true);
  expect(() => join(groupIdB64)).toThrow();
  join();
  expect(() => join()).toThrow();
  const create = f.issue("mls.createGroup", { groupId });
  const createGroup = (key: string) =>
    create.send("roomDevice", {
      op: "mlsCreateGroup",
      nonce: uuid(),
      device,
      args: { groupIdB64: key },
    });
  expect(() => createGroup(groupIdB64)).toThrow();
  createGroup(encoded);
});

it("keeps the actual browser ticket and plaintext hash inside the browser workers", async () => {
  vi.stubGlobal("location", { href: "https://example.invalid/worker/backend.js" });
  const { Hotel } = await import("./transport");
  const hotel = new Hotel("a".repeat(43), () => {});
  const context = uuid();
  const args = { groupIdB64, plaintextHash: "local hash", delivery: packet };
  const nonce = uuid();
  const op = "mlsQueueDelivery";
  const data = { ...index, dreamCall: uuid(), ticket: "room token", device, ref, nonce, op, args };
  const signed = await hotel.roomAuthorization({ context, route: "b".repeat(43) } as Profile, data);
  expect(JSON.parse(signed.body)).toEqual({
    command: "roomDevice",
    data: {
      op,
      nonce,
      device,
      args: { groupIdB64 },
      ref: true,
      requestDigest: await hash(utf8.encode(JSON.stringify(data))),
    },
  });
  expect(signed.headers["X-Daydream-Context"]).toBe(context);
  expect(signed.headers["X-Daydream-Worker"]).toBeTruthy();
});
