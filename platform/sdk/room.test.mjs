import assert from "node:assert/strict";
import { test } from "node:test";
import { checkCommand } from "./dist/business-commands.js";
import { RoomAuthority, RoomGrants } from "./dist/business-room.js";
import { encryption } from "./dist/e2ee.js";
import { bindHost } from "./dist/host.js";
import { localPolicySource, presentBusiness, resolveBusiness } from "./dist/local-business.js";
import { validModuleServices } from "./dist/module-services.js";

const key = () => crypto.randomUUID();
const recovery = "secure.history.requestRecovery";
const intent = { name: "room.help", version: 1, input: {} };
const program = (secure, input = {}) => {
  const pkg = {
    requirements: {},
    actions: [],
    resources: [],
    layers: {
      main: { role: "frontend", requires: { bridge: 1 } },
      bridge: { role: "local", interface: 1, kind: "js", requires: {}, secure },
    },
  };
  const route = { intent: intent.name, operation: recovery, input, display: ["completed"] };
  pkg.layers.bridge.body = Buffer.from(localPolicySource({ routes: [route] }, pkg)).toString(
    "base64url",
  );
  return pkg;
};

test("history help dispatches only an empty read-authorized local request and cannot assert recovery", async () => {
  const pkg = program(["read"]);
  const execute = () => assert.fail("declarative module must own the request");
  const tx = await resolveBusiness(pkg, "main", intent, execute);
  assert.deepEqual(tx, { module: "bridge", call: { name: recovery, version: 1, input: {} } });
  for (const invalid of [
    program(["send"]),
    program(["members", "media"]),
    program(["read"], { device: key() }),
  ]) {
    await assert.rejects(resolveBusiness(invalid, "main", intent, execute), /MODULE_UNDECLARED/);
  }
  const room = new RoomAuthority(new RoomGrants());
  const data = { source: "bridge", sealed: { action: "status", device: key() } };
  assert.throws(
    () => checkCommand(pkg, "main", tx, "sealed", data, new Map(), undefined, room),
    /OPERATION_DENIED/,
  );
  assert.throws(() => room.presentation(tx, { completed: true }), /OPERATION_DENIED/);
  const result = room.presentation(tx, { completed: false });
  assert.deepEqual(await presentBusiness(pkg, "main", intent, tx, result, execute), {
    completed: false,
  });
  const calls = [];
  const host = bindHost(
    { dream: key(), sdk: 5 },
    {},
    () => {},
    () => {},
    () => {},
    () => {},
    {
      async request(name, input) {
        calls.push([name, input]);
        return { completed: true, unauthorized: "content" };
      },
      dispose() {},
    },
  );
  try {
    const sdk = encryption(host.bridge);
    await sdk.messages.read(key(), key());
    assert.deepEqual(await sdk.history.requestRecovery(), { completed: false });
    assert.deepEqual(calls.at(-1), ["history.requestRecovery", {}]);
    await assert.rejects(
      host.bridge.secure("history.requestRecovery", { device: key() }),
      /OPERATION_DENIED/,
    );
    await assert.rejects(sdk.messages.send(key(), "private"), /PRIVATE_SESSION/);
  } finally {
    host.close();
  }
});

test("WASM help declaration requires a matching read-capable local service without scope", () => {
  const pkg = program(["read"]);
  const action = {
    name: "room.verify",
    layer: "bridge",
    audience: ["ui"],
    risk: "low",
    permission: "compute",
  };
  pkg.actions = [action];
  pkg.layers.main.allow = [action.name];
  const service = {
    operation: recovery,
    source: "main",
    action: action.name,
    scope: "",
    purpose: "查看历史恢复条件",
  };
  Object.assign(pkg.layers.bridge, { kind: "wasm", services: [service] });
  assert.equal(validModuleServices(pkg), true);
  service.scope = "other";
  assert.equal(validModuleServices(pkg), false);
  service.scope = "";
  pkg.layers.bridge.secure = ["send"];
  assert.equal(validModuleServices(pkg), false);
});

function sendFixture({ rejoin = false } = {}) {
  const handles = new RoomGrants();
  const room = new RoomAuthority(handles);
  const ref = key();
  const session = key();
  const device = key();
  const id = key();
  const module = "bridge";
  const base = { dream: key(), digest: "package", epoch: 2, source: module };
  const grant = { session, device, permission: "e2eeSend", ticket: "send-grant" };
  const req = { module, call: { name: "secure.messages.retry", version: 1, input: { ref, id } } };
  handles.remember(ref, { ...grant, module, expires: Math.floor(Date.now() / 1000) + 300 });
  const sealed = (action, other = {}) => ({ ...base, sealed: { ...grant, ref, action, ...other } });
  const call = (data, result) => {
    room.command(req, data);
    room.accepted(req, data, { state: "CURRENT", epoch: 2, result });
  };
  const state = {
    context: { app: base.dream, session, epoch: "2", roster: "approved" },
    devices: [{ deviceId: device, userId: key() }],
    joined: true,
    owner: false,
    manager: false,
    managerAvailable: true,
    initialized: true,
  };
  const status = (overrides = {}) => call(sealed("status"), { ...state, ...overrides });
  status();
  call(sealed("mls", { command: "mlsGroupStatus", mls: { groupId: session, deviceId: device } }), {
    groupId: session,
    epoch: 4,
    treeHash: "valid",
    revokedDeviceIds: [],
  });
  const delivery = { epoch: 4, ciphertextB64: "stored" };
  const groupIdB64 = Buffer.from(session.replaceAll("-", ""), "hex").toString("base64");
  if (rejoin) {
    call(
      sealed("mls", { command: "mlsFetchWelcomes", mls: { groupId: session, deviceId: device } }),
      {
        welcomes: [{ id: key(), groupId: session, epoch: 4, welcomeB64: "next" }],
      },
    );
    const step = (op, params) =>
      room.device(req, {
        ...base,
        ...grant,
        ref,
        nonce: key(),
        op,
        args: { groupIdB64, ...params },
      });
    assert.throws(() => step("mlsLeaveLocal", {}), /OPERATION_DENIED/);
    step("mlsJoinFromWelcome", { epoch: 4, welcomeB64: "next" });
    return;
  }
  room.device(req, {
    ...base,
    ...grant,
    ref,
    nonce: key(),
    op: "mlsPendingDelivery",
    args: { groupIdB64, id, delivery },
  });
  const send = sealed("send", {
    roster: "approved",
    delivery: { ...delivery, id, groupId: session, route: "room", transportGroup: session },
  });
  const answer = { error: "DELIVERY_UNCONFIRMED", retryId: id };
  const save = (extra = {}) =>
    room.accepted(req, send, {
      state: "CURRENT",
      epoch: 2,
      result: {
        stored: true,
        seq: 42,
        id,
        groupId: session,
        transportGroup: session,
        route: "room",
        epoch: 4,
        ...extra,
      },
    });
  const settle = (extra = {}) =>
    room.device(req, {
      ...base,
      ...grant,
      ref,
      nonce: key(),
      op: "mlsSettleDelivery",
      args: { groupIdB64, id, ciphertextB64: delivery.ciphertextB64, ...extra },
    });
  return { room, req, send, answer, status, handles, save, settle, id };
}

test("a managed invitation authorizes the atomic join without first deleting the local group", () => {
  sendFixture({ rejoin: true });
});

test("delivery failure needs a transport callback, a current grant and a new unchanged roster; the module controls projection", async () => {
  const { room, req, send, answer, status, handles } = sendFixture();
  const check = (v = answer) => room.presentation(req, v);
  assert.throws(() => check(), /OPERATION_DENIED/);
  room.command(req, send);
  assert.throws(() => status(), /OPERATION_DENIED/);
  assert.throws(() => check(), /OPERATION_DENIED/);
  room.lostReceipt(req, send);
  assert.throws(() => room.lostReceipt(req, send), /OPERATION_DENIED/);
  assert.throws(() => check(), /OPERATION_DENIED/);
  status();
  assert.throws(() => check({ ...answer, retryId: key() }), /OPERATION_DENIED/);
  assert.throws(() => check({ ...answer, other: "forbidden" }), /OPERATION_DENIED/);
  assert.throws(() => check({ ...answer, error: "OFFLINE" }), /OPERATION_DENIED/);
  assert.throws(
    () =>
      room.presentation({ ...req, call: { ...req.call, name: "secure.messages.read" } }, answer),
    /OPERATION_DENIED/,
  );
  assert.deepEqual(check(), answer);
  for (const display of [[], ["retryId"]]) {
    const pkg = program(["send"]);
    const route = { intent: intent.name, operation: req.call.name, input: req.call.input, display };
    pkg.layers.bridge.body = Buffer.from(localPolicySource({ routes: [route] }, pkg)).toString(
      "base64url",
    );
    assert.deepEqual(
      await presentBusiness(pkg, "main", intent, req, check(), () => {}),
      display.length ? answer : { error: answer.error },
    );
  }
  handles.clear();
  assert.throws(() => check(), /OPERATION_DENIED/);
});

test("a changed roster, revoked device or disabled manager leaves no retry identifier", () => {
  for (const change of [
    { joined: false },
    { devices: [] },
    { managerAvailable: false },
    { changed: true },
  ]) {
    const { room, req, send, answer, status } = sendFixture();
    room.command(req, send);
    room.lostReceipt(req, send);
    if (change.changed)
      change.context = { app: send.dream, session: send.sealed.session, epoch: "2", roster: "new" };
    status(change);
    assert.throws(() => room.presentation(req, answer), /OPERATION_DENIED/);
  }
});

test("successful delivery needs the exact hotel receipt, matching device settlement, and a live grant", () => {
  const { room, req, send, save, settle, id, handles } = sendFixture();
  const shown = { id, sequence: "42" };
  const check = (value = shown) => room.presentation(req, value);
  assert.throws(() => check(), /OPERATION_DENIED/);
  room.command(req, send);
  assert.throws(() => check(), /OPERATION_DENIED/);
  for (const wrong of [{ stored: false }, { seq: 0 }, { seq: "42" }, { seq: 1.5 }, { id: key() }]) {
    assert.throws(() => save(wrong), /OPERATION_DENIED/);
  }
  save();
  assert.throws(() => check(), /OPERATION_DENIED/);
  assert.throws(() => settle({ id: key() }), /OPERATION_DENIED/);
  assert.throws(() => settle({ ciphertextB64: "replacement" }), /OPERATION_DENIED/);
  assert.throws(() => check(), /OPERATION_DENIED/);
  settle();
  assert.throws(() => save({ seq: 43 }), /OPERATION_DENIED/);
  assert.throws(() => settle(), /OPERATION_DENIED/);
  for (const wrong of [
    { id: key() },
    { sequence: 42 },
    { sequence: "042" },
    { sequence: "43" },
    { sequence: "4.2e1" },
    { error: "CANCELLED" },
    { retryId: id },
    { seq: 42 },
    { ciphertextB64: "stored" },
  ])
    assert.throws(() => check({ ...shown, ...wrong }), /OPERATION_DENIED/);
  assert.deepEqual(check(), shown);
  handles.clear();
  assert.throws(() => check(), /OPERATION_DENIED/);
});

test("errors and picker cancellation cannot stand in for delivery success", () => {
  const { room, req, id } = sendFixture();
  for (const error of [
    "CANCELLED",
    "ROOM_ACCESS_DENIED",
    "DELIVERY_STATUS_UNKNOWN",
    "MISSING_KEY",
  ]) {
    assert.deepEqual(room.presentation(req, { error }), { error });
    assert.throws(() => room.presentation(req, { error, id }), /OPERATION_DENIED/);
  }
  for (const fake of [
    null,
    {},
    [],
    { completed: true },
    { id },
    { sequence: "1" },
    { error: "DELIVERY_UNCONFIRMED" },
  ])
    assert.throws(() => room.presentation(req, fake), /OPERATION_DENIED/);
  const file = { ...req, call: { ...req.call, name: "secure.attachments.prepare" } };
  assert.equal(new RoomAuthority(new RoomGrants()).presentation(file, null), null);
});
