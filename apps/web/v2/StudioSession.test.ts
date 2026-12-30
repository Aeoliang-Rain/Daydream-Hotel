// @vitest-environment node
import { afterEach, expect, it, vi } from "vitest";
import relay from "../../../platform/fixtures/programs/relay/dream.json";
import { uiActions } from "../../../platform/sdk/src/action-dependencies";
import type { Program, Snapshot } from "../../../platform/sdk/src/index";
import points from "../../../platform/templates/points/dream.json";
import { StudioSession, isolated } from "./StudioSession";

// Substitute the browser channel in the Node test only. Execute the bundled
// template frontend and actual WASM worker, with no hotel or test account.
vi.mock("./ProgramView", async () => {
  const { runInNewContext } = await import("node:vm");
  return {
    view: (model: unknown) => model,
    ModuleChannel: class {
      private module!: Record<string, (...args: unknown[]) => unknown>;
      load(layer: { body: string }) {
        const source = Buffer.from(layer.body, "base64url").toString("utf8");
        this.module = runInNewContext(`${source}\nDream`, {}, { timeout: 2000 });
      }
      run(name: string, args: unknown[]) {
        return structuredClone(this.module[name]!(...structuredClone(args)));
      }
      close() {}
    },
  };
});
vi.mock("./StudioWasm", async () => {
  await import("./StudioWorker");
  const worker = globalThis as unknown as {
    onmessage: (event: { data: unknown }) => Promise<void>;
    postMessage: (v: { value?: unknown; error?: boolean }) => void;
  };
  return {
    async invokeWorker(code: Uint8Array, input: unknown, mib: number) {
      const messages: { value?: unknown; error?: boolean }[] = [];
      const previous = worker.postMessage;
      try {
        worker.postMessage = (message) => messages.push(message);
        await worker.onmessage({ data: { code, input, mib } });
      } finally {
        worker.postMessage = previous;
      }
      if (messages.length !== 1 || messages[0]?.error) throw Error("BAD_MODULE");
      return messages[0]?.value;
    },
  };
});

const env = {} as Snapshot;
const options = { deny: false, offline: false, mib: 16, timeout: 2000 };
const visit = { id: "visit", input: "" };
const sample = () => structuredClone(points) as unknown as Program;
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});
it("runs the shipped UI, local policy and actual points WASM once per simulated day", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-01-05T08:00:00Z"));
  const test = isolated();
  const log: string[] = [];
  const program = sample();
  expect(uiActions(program, "main").map((a) => a.name)).toEqual(["points.claim"]);
  const open = () => new StudioSession(program, "main", test, (e) => log.push(e.stage));
  const first = open();
  await first.render(env, options, "init");
  expect((await first.render(env, options, visit)).text).toContain("签到成功，共 10 分");
  first.close();
  const second = open();
  await second.render(env, options, "init");
  expect((await second.render(env, options, visit)).text).toContain("今天已签到，共 10 分");
  expect(test.state.get("daily/ledger")).toEqual({ balance: 10, day: "2026-01-05" });
  expect(log.filter((s) => s === "本地 · 处理意图")).toHaveLength(2);
  expect(log.filter((s) => s === "本地 · 交付展示内容")).toHaveLength(2);
  vi.setSystemTime(new Date("2026-01-06T08:00:00Z"));
  expect((await second.render(env, options, visit)).text).toContain("签到成功，共 20 分");
  second.close();
  expect(() => new StudioSession(sample(), "main", test, vi.fn())).toThrow("INVALID_PACKAGE");
  expect(isolated().state.size).toBe(0);
  expect(fetch).not.toHaveBeenCalled();
}, 15000);

it.each([
  ["OFFLINE", { offline: true }],
  ["DENIED", { deny: true }],
  ["QUOTA", { mib: 0 }],
] as const)("keeps the ledger intact on %s", async (reason, patch) => {
  const test = isolated();
  const session = new StudioSession(sample(), "main", test, vi.fn());
  await session.render(env, options, "init");
  await expect(session.render(env, { ...options, ...patch }, visit)).rejects.toThrow(reason);
  expect(test.state.size).toBe(0);
  session.close();
});

it("a page declaration cannot replace a concrete local route or enable payment", async () => {
  const missing = sample();
  missing.layers.main!.requires = { issuer: 1 };
  expect(uiActions(missing, "main")).toEqual([]);
  const mismatch = sample();
  mismatch.layers.bridge!.requires.issuer = 2;
  expect(uiActions(mismatch, "main")).toEqual([]);
  const payment = sample();
  payment.actions[0]!.sideEffect = "payment";
  for (const [program, reason] of [
    [missing, "LOCAL_BACKEND_REQUIRED"],
    [mismatch, "MODULE_UNDECLARED"],
    [payment, "PAYMENT"],
  ] as const) {
    const test = isolated();
    const session = new StudioSession(program, "main", test, vi.fn());
    await session.render(env, options, "init");
    await expect(session.render(env, options, visit)).rejects.toThrow(reason);
    expect(test.state.size).toBe(0);
    session.close();
  }
});

it("dispatches and presents a cloud result through the actual local WASM in both layouts", async () => {
  const program = structuredClone(relay) as unknown as Program;
  const test = isolated();
  const events: string[] = [];
  const open = (layout: string) =>
    new StudioSession(program, layout, test, (e) => events.push(e.stage));
  const main = open("main");
  await main.render(env, options, "init");
  await main.render(env, options, { id: "save", input: "本机试验记录" });
  const claim = { id: "claim", input: "" };
  const first = await main.render(env, options, claim);
  expect(first.text).toContain("收到 10 积分");
  expect(first.text).toContain("本机试验记录");
  main.close();
  const brief = open("brief");
  await brief.render(env, options, "init");
  const repeated = await brief.render(env, options, claim);
  expect(repeated.text).toContain("今天已打卡");
  expect(events.filter((event) => event === "本地 · 交付展示内容")).toHaveLength(2);
  expect(test.state.get("daily/ledger")).toMatchObject({ balance: 10 });
  expect(JSON.stringify(test.state.get("daily/ledger"))).not.toContain("本机试验记录");
  brief.close();
}, 15000);

it("consults the local WASM without opening an undeclared private state resource", async () => {
  const program = structuredClone(relay) as unknown as Program;
  const resource = program.resources.find((r) => r.id === program.requirements.localState)!;
  resource.classification = "private";
  resource.id = "unrelated";
  program.requirements.localState = resource.id;
  const test = isolated();
  const read = vi.spyOn(test.state, "get");
  const log: string[] = [];
  const session = new StudioSession(program, "main", test, (event) => log.push(event.stage));
  await expect(session.render(env, options, "init")).rejects.toThrow("OPERATION_DENIED");
  expect(log).toContain("本地 · 核对私密状态");
  expect(read).not.toHaveBeenCalled();
  session.close();
});

it.each(["record", "merge"] as const)(
  "does not assume live row permissions for %s",
  async (operation) => {
    const program = sample();
    program.actions[0]!.cloud =
      operation === "record"
        ? { operation, resource: "ledger", table: "posts", verb: "create", elevate: ["create"] }
        : { operation, resource: "ledger", table: "posts", fields: ["body"] };
    const test = isolated();
    const session = new StudioSession(program, "main", test, vi.fn());
    await session.render(env, options, "init");
    await expect(session.render(env, options, visit)).rejects.toThrow("DENIED");
    expect(test.state.size).toBe(0);
    session.close();
  },
);
