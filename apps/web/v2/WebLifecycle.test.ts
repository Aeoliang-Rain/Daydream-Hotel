import { afterEach, expect, it, vi } from "vitest";
import multiModule from "../../../platform/fixtures/multi-module-program.json";
import type { Invocation, Program } from "../../../platform/sdk/src/program";
import { resolveLocalProxyCall } from "./LocalProxy";
import { invokeWorker } from "./StudioWasm";
import { createStyleSync } from "./Surface";

afterEach(() => vi.unstubAllGlobals());

it("mirrors mid-head insertions, moves and separate media links in cascade order", () => {
  const source = document.implementation.createHTMLDocument("source");
  const popup = document.implementation.createHTMLDocument("popup");
  const a = source.createElement("style");
  const b = source.createElement("style");
  const c = source.createElement("style");
  a.textContent = ".sample { color: var(--colorNeutralForeground1); }";
  b.textContent = ".sample { color: var(--colorNeutralForeground2); }";
  c.textContent = ".sample { color: var(--colorBrandForegroundLink); }";
  const screen = source.createElement("link");
  screen.rel = "stylesheet";
  screen.href = "https://app.example.test/colors.css";
  screen.media = "screen";
  const print = screen.cloneNode(false) as HTMLLinkElement;
  print.media = "print";
  source.head.append(a, screen, c);
  const sync = createStyleSync(source.head, popup);
  sync();
  const styles = (doc: Document) =>
    Array.from(doc.head.querySelectorAll<HTMLStyleElement | HTMLLinkElement>("style,link"));
  const originals = styles(popup);
  source.head.insertBefore(b, screen);
  source.head.insertBefore(print, c);
  sync();
  const labels = (doc: Document) => styles(doc).map((item) => item.media || item.textContent);
  expect(labels(popup)).toEqual(labels(source));
  expect(styles(popup)[2]).toBe(originals[1]);
  expect(styles(popup)[4]).toBe(originals[2]);
  source.head.prepend(c);
  screen.remove();
  sync();
  expect(labels(popup)).toEqual(labels(source));
  expect(styles(popup)[0]).toBe(originals[2]);
  const observer = new MutationObserver(() => {});
  observer.observe(popup.head, { childList: true, subtree: true });
  sync();
  expect(observer.takeRecords()).toEqual([]);
  observer.disconnect();
});

it("transfers only the worker's byte range and reuses shared input across compilations", async () => {
  const seen: Uint8Array[] = [];
  class TestWorker {
    onmessage?: (event: { data: { value: { value: boolean } } }) => void;
    terminate() {}
    postMessage(message: { code: Uint8Array }, transfer: ArrayBuffer[]) {
      const received = structuredClone(message, { transfer });
      seen.push(received.code);
      this.onmessage?.({ data: { value: { value: true } } });
    }
  }
  vi.stubGlobal("Worker", TestWorker);
  const shared = new Uint8Array([11, 22, 33, 44]);
  const module = shared.subarray(1, 3);
  for (let run = 0; run < 2; run++) {
    await expect(
      invokeWorker(module, undefined, 16, 500, new AbortController().signal),
    ).resolves.toEqual({ value: true });
    expect([...shared]).toEqual([11, 22, 33, 44]);
    expect(seen[run]?.buffer.byteLength).toBe(2);
    expect([...seen[run]!]).toEqual([22, 33]);
  }
});

it("routes declared WASM modules and leaves task-ID controls with the host", async () => {
  const program = structuredClone(multiModule) as unknown as Program;
  const run = (name: string, input: Invocation["input"]) =>
    resolveLocalProxyCall(program, "ui", { name, version: 1, input }, []);
  for (const module of ["other", "first", "other"]) {
    const target = { allowed: true };
    expect(await run("compute.load", { module, mode: "session" })).toMatchObject(target);
    expect(await run("compute.run", { name: `${module}.run`, version: 1 })).toMatchObject(target);
    expect(
      await run("background.start", {
        module,
        action: `${module}.run`,
        mode: "session",
        version: 1,
      }),
    ).toMatchObject({ allowed: false, error: "OPERATION_DENIED" });
    expect(
      await run("capture.process", {
        device: module === "first" ? "camera" : "microphone",
      }),
    ).toMatchObject({ allowed: false, error: "OPERATION_DENIED" });
  }
  const action = {
    layer: "cloud",
    name: "report.get",
    version: 1,
    audience: ["ui"],
  } as Program["actions"][number];
  program.layers.cloud = { role: "cloud", interface: 4 } as Program["layers"][string];
  program.layers.other = { ...program.layers.other!, requires: { cloud: 4 } };
  program.layers.ui!.allow!.push(action.name);
  const cloudCall = () =>
    resolveLocalProxyCall(program, "ui", { name: action.name, version: 1, input: {} }, [action]);
  expect(await cloudCall()).toMatchObject({ allowed: false });
  program.layers.first = { ...program.layers.first!, requires: { cloud: 4 } };
  expect(await cloudCall()).toMatchObject({ allowed: false });
  expect(await run("compute.load", { mode: "session" })).toMatchObject({ allowed: false });
  expect(await run("compute.load", { module: "absent" })).toMatchObject({ allowed: false });
  program.layers.ui!.allow = ["other.run"];
  expect(await run("compute.load", { mode: "session" })).toMatchObject({
    allowed: true,
    call: { name: "compute.load" },
  });
  expect(await run("compute.load", { module: "first" })).toMatchObject({ allowed: false });
  expect(await run("compute.pause", { id: "active" })).toMatchObject({ allowed: true });
  expect(await run("capture.stop", { session: "active" })).toMatchObject({ allowed: false });
});
