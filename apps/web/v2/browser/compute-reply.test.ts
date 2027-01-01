import { afterEach, expect, it, vi } from "vitest";
import type { Program } from "../../../../platform/sdk/src/program";
import { Engine } from "./engine";
import type { ReadPermissions } from "./objects";
import { Run } from "./run";
import { type Dict, type Profile, dict, uuid } from "./shared";
import type { Vault } from "./vault";

const source = "main";
const moduleId = "bridge";
const action = "review";
const history = "secure.history.requestRecovery";
const member = "secure.members.self";
const send = "secure.messages.send";
const identity = "members.me";
const program = {
  version: "1.0.0",
  requirements: { memoryMiB: 1 },
  resources: [],
  layers: {
    main: { role: "frontend", requires: { bridge: 1 }, allow: [action] },
    bridge: {
      role: "local",
      kind: "wasm",
      interface: 1,
      sha256: "b".repeat(64),
      secure: ["read", "send", "members"],
      services: [history, member, send, identity].map((operation) => ({
        source,
        action,
        operation,
        scope: "",
        purpose: "检查本次服务结果",
      })),
    },
  },
  actions: [
    {
      name: action,
      layer: moduleId,
      version: 1,
      audience: ["ui"],
      risk: "low",
      permission: "compute",
      sideEffect: "none",
      input: {},
      output: { accepted: "boolean" },
      timeoutMs: 1000,
      maxCalls: 100,
    },
  ],
} as unknown as Program;

const runs = new Set<Run>();
afterEach(() => {
  for (const run of runs) run.close();
  runs.clear();
  vi.useRealTimers();
});

async function fixture(operation = history) {
  const engine = new Engine(program, "compute-reply");
  const received: unknown[] = [];
  // Replace only guest execution. Keep the real run, task, service authority
  // and presentation code on both sides of the challenge.
  engine.invoke = async (layer, input) => {
    expect(layer).toBe(moduleId);
    const data = dict(input);
    if (!Object.hasOwn(data, "serviceResult"))
      return { output: { service: { name: operation, input: {} } }, used: 1 };
    received.push(data.serviceResult);
    return { output: { value: { accepted: true } }, used: 1 };
  };
  const profile = {
    id: crypto.randomUUID(),
    instance: crypto.randomUUID(),
    product: "traveler",
    webCapabilities: ["localCompute", "dreams"],
  } as Profile;
  const run = new Run(
    engine,
    profile,
    {} as Vault,
    { end: (_channel: string) => {} } as ReadPermissions,
    { dream: crypto.randomUUID(), digest: "a".repeat(64), hostSdkVersion: "0.7.0" },
    { epoch: 1 },
    { release: () => {} },
  );
  runs.add(run);
  const signal = new AbortController().signal;
  const local = async (data: Dict) =>
    dict(
      await run.local(
        { ...run.identity(), session: run.session, channel: run.channel, ...data },
        signal,
        async () => ({ epoch: 1 }),
      ),
    );
  await local({ method: "attach", owner: run.owner, frontend: source });
  const compute = (verb: string, input: Dict, extra: Dict = {}) =>
    local({ method: "compute", operation: `compute.${verb}`, input, ...extra });
  const load = async (mode = "session") => uuid((await compute("load", { mode })).id);
  async function challenge(id: string, step = 0) {
    const access = dict(
      (await compute("step", { id, name: action, version: 1, input: {}, step })).access,
    );
    expect(access).toMatchObject({ id, module: moduleId, call: { name: operation } });
    return { id, ticket: uuid(access.ticket) };
  }
  async function approve(q: { id: string; ticket: string }) {
    const result = await compute("authorize", q);
    const ticket = uuid(result.ticket);
    const dreamCall = uuid(result.dreamCall);
    expect(ticket === q.ticket || ticket === dreamCall).toBe(false);
    return { id: q.id, ticket, dreamCall };
  }
  const permit = (dreamCall: string) =>
    run.authorize(
      "sealed",
      {
        ...run.identity(),
        source: moduleId,
        dreamCall,
        sealed: { action: "member", device: crypto.randomUUID() },
      },
      signal,
    );
  const reply = (q: { id: string; ticket: string }, response: unknown) =>
    compute("reply", { id: q.id, ticket: q.ticket, response });
  return { received, load, challenge, compute, approve, permit, reply, run };
}

it("keeps a current grant when an identical earlier reply arrives late", async () => {
  const f = await fixture(member);
  const id = await f.load();
  const first = await f.approve(await f.challenge(id));
  const a = f.permit(first.dreamCall);
  const response = { id: crypto.randomUUID() };
  a.finish({ state: "CURRENT", epoch: 1, result: response }, true);
  expect(await f.reply(first, response)).toMatchObject({ task: { steps: 1 } });
  expect(() => a.guard()).toThrow("CALL_EXPIRED");
  const next = await f.challenge(id, 1);
  await expect(f.reply(first, response)).rejects.toThrow();
  await expect(f.approve({ id, ticket: first.ticket })).rejects.toThrow("OPERATION_DENIED");
  const current = await f.approve(next);
  const b = f.permit(current.dreamCall);
  b.finish({ state: "CURRENT", epoch: 1, result: response }, true);
  await expect(f.approve(next)).rejects.toThrow("OPERATION_DENIED");
  await expect(f.reply(first, response)).rejects.toThrow("OPERATION_DENIED");
  b.guard();
  await expect(f.reply(next, response)).rejects.toThrow("OPERATION_DENIED");
  await expect(
    f.compute("reply", { id, ticket: current.ticket, response }, { processing: {} }),
  ).rejects.toThrow("OPERATION_DENIED");
  b.guard();
  expect(f.received).toEqual([response]);
  expect(await f.reply(current, response)).toMatchObject({ task: { steps: 2 } });
  expect(() => b.guard()).toThrow("CALL_EXPIRED");
  await expect(f.reply(current, response)).rejects.toThrow("OPERATION_DENIED");
  expect(f.received).toEqual([response, response]);
});

it("ends a matched challenge on missing, rejected or oversized guest input", async () => {
  const f = await fixture();
  const id = await f.load();
  const valid = { completed: false };
  for (const [body, error] of [
    [{}, "INVALID_INPUT"],
    [{ response: undefined }, "INVALID_INPUT"],
    [{ response: { completed: true } }, "OPERATION_DENIED"],
    [{ response: { error: "x".repeat(16500) } }, "INPUT_LIMIT"],
  ] as const) {
    const grant = await f.approve(await f.challenge(id));
    await expect(f.compute("reply", { id, ticket: grant.ticket, ...body })).rejects.toThrow(error);
    await expect(f.reply(grant, valid)).rejects.toThrow("OPERATION_DENIED");
    expect(f.received).toEqual([]);
  }
  const fresh = await f.approve(await f.challenge(id));
  expect(await f.reply(fresh, valid)).toMatchObject({ task: { steps: 1 } });
  expect(f.received).toEqual([valid]);
});

it("does not retain a business permit after the matching reply fails projection", async () => {
  const f = await fixture(member);
  const id = await f.load();
  const grant = await f.approve(await f.challenge(id));
  const permit = f.permit(grant.dreamCall);
  const value = { error: "DELIVERY_UNCONFIRMED", retryId: crypto.randomUUID() };
  await expect(f.reply(grant, value)).rejects.toThrow("OPERATION_DENIED");
  expect(() => permit.guard()).toThrow("CALL_EXPIRED");
  expect(() => f.permit(grant.dreamCall)).toThrow();
  const fresh = await f.approve(await f.challenge(id));
  await expect(f.reply(grant, value)).rejects.toThrow("OPERATION_DENIED");
  expect(await f.reply(fresh, { error: "CANCELLED" })).toMatchObject({ task: { steps: 1 } });
  expect(f.received).toEqual([{ error: "CANCELLED" }]);
});

it("cancels or releases only the selected task and keeps another stream readable", async () => {
  const f = await fixture(member);
  const stream = await f.load("stream");
  const live = await f.approve(await f.challenge(stream));
  const active = f.permit(live.dreamCall);
  for (const verb of ["cancel", "release"]) {
    const id = await f.load();
    const target = await f.approve(await f.challenge(id));
    const permit = f.permit(target.dreamCall);
    await expect(f.reply({ ...target, ticket: live.ticket }, {})).rejects.toThrow(
      "OPERATION_DENIED",
    );
    await expect(f.compute(verb, { id: crypto.randomUUID() })).rejects.toThrow("TASK_CLOSED");
    await expect(f.compute(verb, { id, padding: "x".repeat(18500) })).rejects.toThrow(
      "INPUT_LIMIT",
    );
    permit.guard();
    expect(await f.compute(verb, { id })).toEqual({ closed: true });
    expect(() => permit.guard()).toThrow("CALL_EXPIRED");
    await expect(f.reply(target, {})).rejects.toThrow("TASK_CLOSED");
    active.guard();
  }
  expect(await f.reply(live, { error: "CANCELLED" })).toMatchObject({ ready: true, steps: 1 });
  expect(await f.compute("read", { id: stream, step: 1 })).toMatchObject({
    value: { accepted: true },
  });
  expect(f.received).toEqual([{ error: "CANCELLED" }]);
});

it("releases a challenge when registration fails after the user's approval", async () => {
  // An invalid send service lacks the text required for registering its digest.
  const f = await fixture(send);
  const id = await f.load();
  const first = await f.challenge(id);
  await expect(f.approve(first)).rejects.toThrow("OPERATION_DENIED");
  await expect(f.approve(first)).rejects.toThrow("OPERATION_DENIED");
  const fresh = await f.challenge(id);
  expect(fresh.ticket === first.ticket).toBe(false);
  expect(f.received).toEqual([]);
});

it("ends an expired service grant without blocking a new challenge on a live task", async () => {
  vi.useFakeTimers({ toFake: ["performance", "setTimeout", "clearTimeout"] });
  const f = await fixture();
  const id = await f.load();
  const old = await f.approve(await f.challenge(id));
  vi.advanceTimersByTime(90001);
  await expect(f.reply(old, { completed: false })).rejects.toThrow("CALL_EXPIRED");
  const fresh = await f.approve(await f.challenge(id));
  expect(await f.reply(fresh, { completed: false })).toMatchObject({ task: { steps: 1 } });
  expect(f.received).toEqual([{ completed: false }]);
});

it("invalidates permits and challenges on a limits reset or run closure", async () => {
  const f = await fixture(member);
  const first = await f.approve(await f.challenge(await f.load()));
  const permit = f.permit(first.dreamCall);
  f.run.update({ epoch: 1, computeLimits: {} });
  f.run.update({ epoch: 1, computeLimits: null });
  expect(() => permit.guard()).toThrow("CALL_EXPIRED");
  await expect(f.reply(first, {})).rejects.toThrow("TASK_CLOSED");
  const second = await f.approve(await f.challenge(await f.load()));
  const next = f.permit(second.dreamCall);
  f.run.close();
  expect(() => next.guard()).toThrow("SESSION_CLOSED");
  await expect(f.reply(second, {})).rejects.toThrow("SESSION_CLOSED");
  expect(f.received).toEqual([]);
});

it("keeps an explicit null result distinct from a missing ordinary service response", async () => {
  const f = await fixture(identity);
  const grant = await f.approve(await f.challenge(await f.load()));
  expect(await f.reply(grant, null)).toMatchObject({ task: { steps: 1 } });
  expect(f.received).toEqual([null]);
  await expect(f.reply(grant, null)).rejects.toThrow("OPERATION_DENIED");
});
