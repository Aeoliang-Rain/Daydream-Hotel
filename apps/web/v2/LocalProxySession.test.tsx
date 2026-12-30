// @vitest-environment jsdom
import { FluentProvider, webLightTheme } from "@fluentui/react-components";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { checkCommand } from "../../../platform/sdk/src/business-commands";
import type { Account, Listing } from "../../../platform/sdk/src/client";
import {
  type BusinessRequest,
  type BusinessRoute,
  localPolicySource,
  presentBusiness,
  resolveBusiness,
} from "../../../platform/sdk/src/local-business";
import type { Invocation, Program } from "../../../platform/sdk/src/program";
import { ProgramView } from "./ProgramView";

const rpc = vi.hoisted(() => vi.fn());
vi.mock("./connection", () => ({
  native: true,
  hostPlatform: "windows",
  windowsClient: false,
  hotelReachable: () => true,
  rpc,
  post: vi.fn(),
}));
vi.mock("./EditionStream", () => ({ watchEdition: () => () => {} }));
// Supply the host's gesture signal at the renderer boundary. No system device
// or guest worker is opened. The actual view, SDK policies and bridges run.
vi.mock("./ProgramSurface", () => ({
  ProgramSurface: ({ onAction }: { onAction: (id: string, trusted: boolean) => void }) => (
    <button type="button" onClick={() => onAction("request", true)}>
      执行
    </button>
  ),
}));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  rpc.mockReset();
});

type Fields = Record<string, unknown>;
const journal = {
  resource: "diary",
  operation: { kind: "get", object: "10000000-0000-4000-8000-000000000001" },
};
const record = { revision: "version", value: "日记原文" };

async function open(route: BusinessRoute, intentName = route.intent) {
  const layer = { kind: "js" as const, interface: 1, version: "1", sha256: "a".repeat(64) };
  const program: Program = {
    protocolVersion: 5,
    manifestVersion: 1,
    format: "daydream.dream/1",
    sdk: 5,
    sdkVersion: "0.5.1",
    version: "0.1.0",
    actions: [],
    defaultFrontend: "main",
    layers: {
      main: { ...layer, body: "e30", role: "frontend", requires: { bridge: 1 } },
      bridge: { ...layer, role: "local", requires: {} },
    },
    resources: [
      {
        id: "diary",
        kind: "database",
        location: "local",
        label: "日记",
        access: "owner",
        classification: "private",
        encrypted: false,
        privacy: { purpose: "展示指定日期的日记", contents: ["日记正文"], revision: 1 },
      },
    ],
    capture: [{ layer: "main", device: "microphone", background: false, purpose: "音量显示" }],
    clipboard: [{ layer: "main", read: [], write: ["text"] }],
    location: [{ layer: "main", modes: ["once"], precision: ["coarse"], purpose: "定位城市" }],
    requirements: {
      platforms: ["windows"],
      devices: ["desktop"],
      windows: ["split", "fullscreen"],
      inputAny: ["pointer"],
      orientation: ["landscape"],
      minWidth: 320,
      minHeight: 200,
      preferredWidth: 640,
      preferredHeight: 400,
      memoryMiB: 8,
      required: [],
      optional: [],
    },
  };
  const source = localPolicySource({ routes: [route] }, program);
  program.layers.bridge!.body = btoa(source)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
  const received: unknown[] = [];
  const intent: Invocation = { name: intentName, version: 1, input: {} };
  const ticket = crypto.randomUUID();
  let request: BusinessRequest | undefined;
  const execute = async (): Promise<never> => {
    throw Error("UNEXPECTED_WASM");
  };
  const probes: Fields[] = [];
  const steps = new Map<string, string>();
  rpc.mockImplementation(async (command: string, data: Fields) => {
    if (command === "local" && data.method === "attach") return { channel: "channel", actions: [] };
    if (command === "local" && data.method === "detach") return {};
    if (command === "local" && data.method === "dispatch") {
      request = await resolveBusiness(program, "main", data.intent as Invocation, execute);
      return { ...request, ticket };
    }
    if (!request) throw Error("LOCAL_BACKEND_REQUIRED");
    if (command === "check") {
      probes.push(data);
      if (data.deviceSession) {
        if (data.dreamCall) throw Error("OPERATION_DENIED");
      } else {
        if (data.dreamCall !== ticket) throw Error("OPERATION_DENIED");
        checkCommand(program, "main", request, command, data, steps);
      }
      return {
        epoch: 1,
        result: {
          allowed: true,
          revision: "1",
          automaticDevice: true,
          locationIntervalMs: 1000,
          clipboardBytes: 512,
        },
      };
    }
    if (command === "local" && data.method === "resource" && data.dreamCall === ticket) {
      checkCommand(program, "main", request, command, data, steps);
      return record;
    }
    if (command === "local" && data.method === "present" && data.ticket === ticket) {
      const value = await presentBusiness(program, "main", intent, request, data.value, execute);
      return { value };
    }
    throw Error("UNEXPECTED_REQUEST");
  });
  vi.stubGlobal(
    "Worker",
    class {
      onmessage?: (event: { data: { id: number; result: unknown } }) => void;
      terminate() {}
      postMessage({ id, method, args }: { id: number; method: string; args: unknown[] }) {
        if (method === "receive") received.push(args[0]);
        const result =
          method === "view"
            ? { title: "测试", text: "", actions: [] }
            : method === "interact"
              ? { call: intent }
              : {};
        this.onmessage?.({ data: { id, result } });
      }
    },
  );
  vi.stubGlobal("matchMedia", () => Object.assign(new EventTarget(), { matches: false }));
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  vi.spyOn(document, "hasFocus").mockReturnValue(true);
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockReturnValue(
    new DOMRect(0, 0, 800, 600),
  );
  const identity = {
    dream: "demo",
    digest: "pkg",
    epoch: 1,
    version: program.version,
    hostSdkVersion: "0.5.1",
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
  };
  const mounted = render(
    <FluentProvider theme={webLightTheme}>
      <ProgramView
        account={{ id: "member", instance: "hotel", product: "traveler" } as Account}
        entry={{ id: "demo", digest: "pkg", title: "示例" } as Listing}
        identity={identity}
        local={{ session: "session", owner: "owner" }}
        program={program}
        backHandlers={new Map()}
        closers={new Map()}
        peerOpen={vi.fn()}
        quit={vi.fn()}
        renew={vi.fn()}
      />
    </FluentProvider>,
  );
  const run = await screen.findByText("执行");
  await act(async () => {
    fireEvent.click(run);
  });
  return { received, probes, ticket, unmount: mounted.unmount };
}

it.each([
  [
    "copy.note",
    "clipboard.write",
    { format: "text", text: "sample" },
    ["written"],
    { written: true },
  ],
  [
    "find.city",
    "location.once",
    { mode: "once", precision: "coarse" },
    ["precision"],
    { precision: "coarse" },
  ],
  [
    "show.meter",
    "capture.start",
    { device: "microphone", background: false },
    ["device"],
    { device: "microphone" },
  ],
] as const)(
  "uses only the rotating device session after %s starts",
  async (intent, operation, input, display, value) => {
    const stop = vi.fn();
    const track = Object.assign(new EventTarget(), { stop, kind: "audio", readyState: "live" });
    const writeText = vi.fn();
    const clearWatch = vi.fn();
    vi.stubGlobal("isSecureContext", true);
    vi.stubGlobal("navigator", {
      onLine: true,
      clipboard: { writeText },
      mediaDevices: { getUserMedia: async () => ({ getTracks: () => [track] }) },
      geolocation: {
        watchPosition: (callback: PositionCallback) => {
          queueMicrotask(() =>
            callback({
              coords: { latitude: 10, longitude: 10, accuracy: 1 },
            } as GeolocationPosition),
          );
          return 1;
        },
        clearWatch,
      },
    });
    vi.stubGlobal(
      "MediaRecorder",
      class {
        mimeType = "audio/webm";
        start() {}
        stop() {}
      },
    );
    const run = await open({ intent, operation, input, display: [...display] });
    expect(run.received).toEqual([{ name: intent, value }]);
    run.unmount();
    expect(run.probes[0]).toMatchObject({ dreamCall: run.ticket, startDevice: expect.any(String) });
    expect(run.probes.length).toBeGreaterThanOrEqual(3);
    for (const [index, probe] of run.probes.slice(1).entries()) {
      const prior = run.probes[index]!;
      expect(probe.deviceSession).toBe(prior.nextDevice ?? prior.startDevice);
      expect(probe).not.toHaveProperty("dreamCall");
    }
    expect(run.probes.at(-1)?.endDevice).toBe(true);
    if (operation === "clipboard.write")
      expect(writeText).toHaveBeenCalledExactlyOnceWith("sample");
    if (operation === "location.once") expect(clearWatch).toHaveBeenCalledExactlyOnceWith(1);
    if (operation === "capture.start") expect(stop).toHaveBeenCalledOnce();
  },
);

it.each([{ display: "all" }, { display: ["revision"] }] as const)(
  "delivers the local module's $display journal view",
  async ({ display }) => {
    const { received } = await open({
      intent: "open.diary",
      operation: "records.request",
      input: journal,
      display: display === "all" ? "all" : [...display],
    });
    const calls = rpc.mock.calls.map(([, data]) => data.method);
    expect(calls).toEqual(["attach", "dispatch", "resource", "present"]);
    expect(received).toEqual([
      { name: "open.diary", value: display === "all" ? record : { revision: "version" } },
    ]);
  },
);

it("cannot turn a page dependency into a local record read", async () => {
  const { received } = await open(
    {
      intent: "open.diary",
      operation: "records.request",
      input: journal,
      display: "all",
    },
    "records.request",
  );
  expect(rpc.mock.calls.map(([, data]) => data.method)).toEqual(["attach"]);
  expect(received).toEqual([{ name: "records.request", value: { error: "OPERATION_DENIED" } }]);
});
