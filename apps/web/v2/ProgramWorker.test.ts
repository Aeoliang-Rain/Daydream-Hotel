// @vitest-environment node
import { afterEach, expect, it, vi } from "vitest";

// The installed Node variant resolves its own WASM asset. Exercise the same
// engine and message handler as the browser, with only URL resolution changed.
vi.mock("quickjs-emscripten-core", async (original) => ({
  ...(await original<typeof import("quickjs-emscripten-core")>()),
  newVariant: (variant: unknown) => variant,
}));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetModules();
});

async function worker() {
  const postMessage = vi.fn();
  vi.stubGlobal("location", new URL("file:///"));
  vi.stubGlobal("postMessage", postMessage);
  vi.stubGlobal("onmessage", null);
  await import("./program.worker");
  const dispatch: (event: MessageEvent) => unknown = globalThis.onmessage!;
  let id = 0;
  return async (method: string, ...args: unknown[]) => {
    postMessage.mockClear();
    await dispatch(new MessageEvent("message", { data: { id: ++id, method, args } }));
    expect(postMessage).toHaveBeenCalledTimes(1);
    expect(postMessage.mock.calls[0]?.[0].id).toBe(id);
    return postMessage.mock.calls[0]?.[0];
  };
}

it("starts a fresh guest exactly once and reads its state across views", async () => {
  const send = await worker();
  const app = "let counter = 0; const Dream = { view: text => ({ text, count: ++counter }) };";
  expect(await send("init", app)).toEqual({ id: 1, result: true });
  expect(await send("view", "首字")).toEqual({ id: 2, result: { text: "首字", count: 1 } });
  expect(await send("view", "保存")).toEqual({ id: 3, result: { text: "保存", count: 2 } });
});

it("keeps separate visits independent of the initial view runtime", async () => {
  const send = await worker();
  const app = "let counter = 0; const Dream = { visit: () => ++counter };";
  expect(await send("runIsolated", app, "visit", [])).toEqual({ id: 1, result: 1 });
  expect(await send("runIsolated", app, "visit", [])).toEqual({ id: 2, result: 1 });
});

it("treats only an absent connect hook as optional", async () => {
  const send = await worker();
  await send("init", "const Dream = { view: () => ({ text: 'ready' }) };");
  expect(await send("connect", [], {})).toEqual({ id: 2, result: {} });
  expect((await send("view")).result).toEqual({ text: "ready" });
  expect((await send("receive")).error).toBeTruthy();
});

it("does not hide errors from an installed connect hook", async () => {
  const send = await worker();
  await send("init", "const Dream = { connect() { throw Error('failed'); } };");
  expect((await send("connect", [], {})).error).toBe("SCRIPT_ERROR");
});
