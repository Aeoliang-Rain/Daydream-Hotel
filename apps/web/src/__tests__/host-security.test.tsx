import {
  type CurrentUserDto,
  type MiniAppPermissions,
  type NetEndpointDeclaration,
  type PluginBundleDto,
  type PluginRegistryItem,
  type SandboxPartitionDto,
  computeNetPolicyHash,
  describePlugin,
} from "@daydream/contracts";
import {
  DaydreamHostProvider,
  type NativeAdapter,
  clearLocalSession,
  configureDaydreamSdk,
} from "@daydream/sdk/host";
import { ThemeProvider, guestTheme } from "@daydream/ui";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { ConsentDialog } from "../shell/ConsentDialog.js";
import { MiniAppHostContainer } from "../shell/MiniAppHostContainer.js";
import {
  appendAudit,
  applyPermissionDecision,
  resetAppPermissions,
} from "../shell/PermissionLedger.js";
import {
  type ConsentDialogModel,
  type PermissionSnapshot,
  PluginFrame,
  type PluginFrameProps,
} from "../shell/PluginFrame.js";
import { loadCatalog, loadSignedBundle } from "../shell/catalog.js";
import { useLocal } from "../shell/registry.js";

const catalogMocks = vi.hoisted(() => ({
  loadCatalog: vi.fn(),
  loadSignedBundle: vi.fn(),
}));

vi.mock("../shell/limitPolicy", () => ({
  loadLimitPolicy: async () => (await import("@daydream/contracts")).defaultLimits,
}));
vi.mock("../shell/catalog.js", () => ({
  loadCatalog: catalogMocks.loadCatalog,
  loadSignedBundle: catalogMocks.loadSignedBundle,
}));

const currentUser: CurrentUserDto = {
  id: "11111111-1111-4111-8111-111111111111",
  username: "tester",
  displayName: "Tester",
  avatarUrl: null,
  role: "member",
  avatarFileId: null,
  createdAt: "2026-01-01T00:00:00.000Z",
  passkeys: [],
};

const providerValue = {
  user: currentUser,
  requestShareCard: async () => ({ ok: false as const, code: "CHAT_UNAVAILABLE" as const }),
};

class FakePort {
  onmessage: ((event: MessageEvent) => void) | null = null;
  onmessageerror: (() => void) | null = null;
  peer: FakePort | null = null;

  postMessage(data: unknown) {
    const peer = this.peer;
    if (!peer) return;
    queueMicrotask(() => {
      peer.onmessage?.({ data, ports: [] } as unknown as MessageEvent);
    });
  }

  close() {}
}

class FakeMessageChannel {
  port1 = new FakePort();
  port2 = new FakePort();

  constructor() {
    this.port1.peer = this.port2;
    this.port2.peer = this.port1;
  }
}

interface GuestClient {
  port: FakePort;
  messages: Array<Record<string, unknown>>;
  send(message: unknown): void;
  next(
    predicate: (message: Record<string, unknown>) => boolean,
    timeoutMs?: number,
  ): Promise<Record<string, unknown>>;
}

function createGuest(port: FakePort): GuestClient {
  const messages: Array<Record<string, unknown>> = [];
  const waiters = new Set<{
    predicate: (message: Record<string, unknown>) => boolean;
    resolve: (message: Record<string, unknown>) => void;
    timer: number;
  }>();
  port.onmessage = (event) => {
    const data = event.data;
    if (!data || typeof data !== "object" || Array.isArray(data)) return;
    const message = data as Record<string, unknown>;
    messages.push(message);
    for (const waiter of Array.from(waiters)) {
      if (!waiter.predicate(message)) continue;
      waiters.delete(waiter);
      window.clearTimeout(waiter.timer);
      waiter.resolve(message);
    }
  };
  const next = (
    predicate: (message: Record<string, unknown>) => boolean,
    timeoutMs = 4000,
  ): Promise<Record<string, unknown>> => {
    const existing = messages.find(predicate);
    if (existing) return Promise.resolve(existing);
    return new Promise((resolve, reject) => {
      const waiter = {
        predicate,
        resolve,
        timer: 0,
      };
      waiter.timer = window.setTimeout(() => {
        waiters.delete(waiter);
        reject(new Error("guest message timeout"));
      }, timeoutMs);
      waiters.add(waiter);
    });
  };
  return {
    port,
    messages,
    send: (message) => port.postMessage(message),
    next,
  };
}

async function completeFrameHandshake(): Promise<{
  iframe: HTMLIFrameElement;
  guest: GuestClient;
}> {
  const iframe = await waitFor(
    () => {
      const node = document.querySelector("iframe");
      expect(node).toBeTruthy();
      return node as HTMLIFrameElement;
    },
    { timeout: 8000 },
  );
  const srcdoc = iframe.getAttribute("srcdoc") ?? iframe.srcdoc;
  const match = /data-boot="([a-f0-9]{32})"/.exec(srcdoc);
  expect(match).toBeTruthy();
  const nonce = match?.[1] ?? "";
  const contentWindow = iframe.contentWindow;
  if (!contentWindow) throw new Error("missing iframe content window");
  let transferredPort: FakePort | null = null;
  let handshakePosted = false;
  const postMessage = (message: unknown, targetOrigin: string, transfer?: Transferable[]) => {
    void message;
    void targetOrigin;
    handshakePosted = true;
    if (!Array.isArray(transfer)) return;
    for (const candidate of transfer) {
      if (candidate instanceof FakePort) transferredPort = candidate;
    }
  };
  contentWindow.postMessage = postMessage as unknown as Window["postMessage"];
  window.dispatchEvent(
    new MessageEvent("message", {
      data: { type: "boot", bootNonce: nonce },
      origin: "null",
      source: contentWindow as unknown as MessageEventSource,
    }),
  );
  await waitFor(() => expect(transferredPort).toBeTruthy());
  expect(handshakePosted).toBe(true);
  const port = transferredPort as FakePort | null;
  if (!port) throw new Error("guest port was not transferred");
  const guest = createGuest(port);
  guest.send({ type: "ready" });
  const init = await guest.next((message) => message.type === "init");
  expect(init.type).toBe("init");
  guest.send({ type: "mounted" });
  return { iframe, guest };
}

async function mountFrame(options: {
  item: PluginRegistryItem;
  partition?: SandboxPartitionDto;
  bundle?: PluginBundleDto;
  props?: Partial<PluginFrameProps>;
}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(
    <ThemeProvider theme={guestTheme("light")}>
      <QueryClientProvider client={client}>
        <DaydreamHostProvider value={providerValue}>
          <PluginFrame
            item={options.item}
            partition={options.partition}
            bundle={options.bundle}
            reload={vi.fn()}
            retry={{ used: false }}
            {...options.props}
          />
        </DaydreamHostProvider>
      </QueryClientProvider>
    </ThemeProvider>,
  );
  const handshake = await completeFrameHandshake();
  return { view, client, ...handshake };
}

function jsonEnvelope(data: unknown): Response {
  return new Response(JSON.stringify({ ok: true, data }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

function mockFormalBundle() {
  vi.mocked(loadSignedBundle).mockImplementation(async (itemArg, _signal, initialize) => {
    const caps = new Set(["net.egress"]);
    const prepared: Awaited<ReturnType<typeof loadSignedBundle>> = {
      payload: { code: "export default function App() { return null }", css: "" },
      frame: undefined,
      wasmModules: new Map<string, { bytes: Uint8Array; sha256: string; wasmMaxPages: number }>(),
      wasiVersion: "none",
      permissions: itemArg.permissions ?? {},
      sourceCommitSha: undefined,
      allowed: () => [caps, caps, caps, caps] as const,
      sdkRange: ">=3.0.0 <4.0.0",
      displayMode: "standard",
      accentPreset: "amber",
      category: "Tools",
    };
    await initialize?.(prepared);
    return prepared;
  });
}

function expectErrorPayload(message: Record<string, unknown>, code: string, retryable: boolean) {
  expect(message.type).toBe("error");
  const error = message.error as { code?: string; retryable?: boolean } | undefined;
  expect(error?.code).toBe(code);
  expect(error?.retryable).toBe(retryable);
}

async function buildFixture(permissions: MiniAppPermissions) {
  const code = "export default function App() { return null }";
  const css = "";
  const item = await describePlugin(
    JSON.stringify({
      slug: "demo-app",
      roomCode: "demo",
      name: "Host Locked App",
      description: "Host security regression fixture",
      author: "Tester",
      category: "Tools",
      accentPreset: "amber",
      icon: "Box",
      version: "1.0.0",
      permissions,
    }),
    code,
    css,
  );
  const bundle: PluginBundleDto = {
    apiVersion: 1,
    slug: item.slug,
    version: item.version,
    bundleSha256: item.bundleSha256,
    manifestSha256: item.manifestSha256,
    entrySha256: item.entrySha256,
    entryBytes: item.entryBytes,
    cssSha256: item.cssSha256,
    cssBytes: item.cssBytes,
    code,
    css,
  };
  const partition: SandboxPartitionDto = {
    targetSlug: item.slug,
    partitionKey: `sbx-${"a".repeat(32)}`,
    generation: 1,
    pendingDeletes: 0,
  };
  return { item, bundle, partition, code, css };
}

function renderHostContainer(entry: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <ThemeProvider theme={guestTheme("light")}>
      <QueryClientProvider client={client}>
        <DaydreamHostProvider value={providerValue}>
          <MemoryRouter initialEntries={[entry]}>
            <Routes>
              <Route path="/app/:slug" element={<MiniAppHostContainer />} />
            </Routes>
          </MemoryRouter>
        </DaydreamHostProvider>
      </QueryClientProvider>
    </ThemeProvider>,
  );
}

async function waitForOverlay(selector: string) {
  return waitFor(() => {
    const node = document.querySelector(selector);
    expect(node).toBeTruthy();
    return node as HTMLElement;
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  catalogMocks.loadCatalog.mockReset();
  catalogMocks.loadSignedBundle.mockReset();
  useLocal.setState({ enabled: false, boxes: [] });
  vi.stubGlobal("MessageChannel", FakeMessageChannel);
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

afterEach(() => {
  clearLocalSession(false);
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

beforeAll(async () => {
  await import("../guest-runtime.txt?raw");
}, 15000);

describe("host boundary security regressions", () => {
  it("polls collection changes through the native bridge without global fetch", async () => {
    const { item, bundle, partition } = await buildFixture({ collections: true });
    const snapshot = {
      instanceId: "instance-1",
      connectionGeneration: 1,
      authenticatedUserId: currentUser.id,
      profile: {
        instanceId: "instance-1",
        services: { platformOrigin: "https://app.example.test" },
      },
    };
    const serverTime = "2026-12-15T06:00:00.000Z";
    const change = {
      recordId: "11111111-1111-4111-8111-111111111111",
      version: 2,
      updatedAt: "2026-12-15T05:59:59.000Z",
    };
    type BridgeRequest = {
      expectedGeneration: number;
      path: string;
      method: string;
      headers?: Record<string, string>;
      bodyBase64?: string;
    };
    const apiRequest = vi.fn(async (request: BridgeRequest) => {
      const data = request.path.includes("/changes?") ? [change] : [];
      return {
        status: 200,
        headers: { "content-type": "application/json" },
        bodyBase64: btoa(
          JSON.stringify({
            ok: true,
            data,
            meta: { hasMore: false, nextCursor: null, serverTime },
          }),
        ),
      };
    });
    const bridge = {
      bridgeVersion: 2,
      getConnectionSnapshot: vi.fn(async () => snapshot),
      apiRequest,
    } as unknown as NativeAdapter;
    configureDaydreamSdk({ apiBaseUrl: "https://app.example.test", bridge });
    const fetchMock = vi.fn(() => {
      throw new Error("global fetch must not be called");
    });
    vi.stubGlobal("fetch", fetchMock);
    const { view, guest } = await mountFrame({ item, partition, bundle });
    guest.send({
      type: "request",
      id: 1,
      op: "collection.subscribe",
      args: { collection: "notes" },
    });
    const reply = await guest.next((message) => message.type === "result" && message.id === 1);
    expect(reply).toMatchObject({ type: "result", id: 1, data: { subscribed: true } });
    const event = await guest.next((message) => message.type === "collectionEvent");
    expect(event).toMatchObject({
      type: "collectionEvent",
      collection: "notes",
      event: { type: "updated", ...change },
    });
    const first = apiRequest.mock.calls[0]?.[0];
    if (!first) throw new Error("missing native api request");
    expect(first.path).toMatch(/^\/api\/v1\/storage\/[^/]+\/collections\/notes\/changes\?since=/);
    expect(first.headers?.["x-daydream-caller-scope"]).toBe(partition.partitionKey);
    expect(first.headers?.["x-daydream-sandbox-gen"]).toBe("1");
    expect(fetchMock).not.toHaveBeenCalled();
    await waitFor(() => expect(apiRequest.mock.calls.length).toBeGreaterThanOrEqual(2), {
      timeout: 4500,
    });
    const second = apiRequest.mock.calls[1]?.[0];
    expect(second?.path).toContain(`since=${encodeURIComponent(serverTime)}`);
    view.unmount();
  }, 10000);

  it("keeps a user-selected coarse grant when the guest asks for precise location", async () => {
    configureDaydreamSdk({ apiBaseUrl: "https://app.example.test" });
    const permissions = {
      location: { level: "precise", rationale: "Choose nearby rooms" },
    } as const;
    await applyPermissionDecision({
      userId: currentUser.id,
      appKey: "slug:demo-app",
      permission: "location",
      permissions,
      decision: "granted",
      precision: "coarse",
    });
    mockFormalBundle();
    const { item } = await buildFixture(permissions);
    const { guest, view } = await mountFrame({ item });
    guest.send({ type: "userGesture" });
    guest.send({
      type: "request",
      id: 1,
      op: "permissions.request",
      args: { permission: "location", desiredPrecision: "precise" },
    });
    expect(await guest.next((m) => m.type === "result" && m.id === 1)).toMatchObject({
      data: { granted: true, precision: "coarse" },
    });
    view.unmount();
    await resetAppPermissions(currentUser.id, "slug:demo-app");
  });

  it("loads device grants and audit across remount without any server consent routes", async () => {
    const endpoint: NetEndpointDeclaration = {
      id: "vendor",
      origin: "https://api.vendor.test",
      paths: ["/v1/"],
      methods: ["GET"],
      purpose: "Fetch vendor data",
      sends: ["none"],
      receives: ["json"],
    };
    const currentNet = { endpoints: [endpoint] };
    const policyHash = await computeNetPolicyHash(currentNet);
    const auditRow = {
      id: "22222222-2222-4222-8222-222222222222",
      endpointId: "vendor",
      origin: "https://api.vendor.test",
      method: "GET",
      statusCode: 200,
      reqBytes: 12,
      resBytes: 34,
      durationMs: 5,
      outcome: "ok",
      createdAt: "2026-12-15T06:00:00.000Z",
      path: "/v1/data",
    };
    const requests: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        requests.push(String(input));
        return jsonEnvelope({});
      }),
    );
    configureDaydreamSdk({ apiBaseUrl: "https://app.example.test" });
    await applyPermissionDecision({
      userId: currentUser.id,
      appKey: "slug:demo-app",
      permission: "net.egress",
      permissions: { net: currentNet },
      decision: "granted",
      policyHash,
      policySnapshot: currentNet,
    });
    await appendAudit(currentUser.id, "slug:demo-app", auditRow);
    mockFormalBundle();
    const { item } = await buildFixture({ net: { endpoints: [endpoint] } });
    const onPermissionsChange = vi.fn((_snapshot: PermissionSnapshot) => {});
    const mounted = await mountFrame({
      item,
      props: {
        onPermissionsChange,
        requestConsent: vi.fn(async () => "granted" as const),
      },
    });
    mounted.guest.send({ type: "request", id: 1, op: "net.status", args: {} });
    const firstStatus = await mounted.guest.next(
      (message) => message.type === "result" && message.id === 1,
    );
    expect(firstStatus).toMatchObject({
      type: "result",
      id: 1,
      data: { granted: true, decision: "granted" },
    });
    await waitFor(() => {
      const latest = onPermissionsChange.mock.calls.at(-1)?.[0];
      expect(latest?.net.granted).toBe(true);
      expect(latest?.audit.some((entry) => entry.id === auditRow.id)).toBe(true);
    });
    mounted.view.unmount();
    const secondPermissions = vi.fn((_snapshot: PermissionSnapshot) => {});
    const remounted = await mountFrame({
      item,
      props: {
        onPermissionsChange: secondPermissions,
        requestConsent: vi.fn(async () => "granted" as const),
      },
    });
    remounted.guest.send({ type: "request", id: 1, op: "net.status", args: {} });
    const refreshedStatus = await remounted.guest.next(
      (message) => message.type === "result" && message.id === 1,
    );
    expect(refreshedStatus).toMatchObject({
      type: "result",
      id: 1,
      data: { granted: true, decision: "granted" },
    });
    await waitFor(() => {
      const latest = secondPermissions.mock.calls.at(-1)?.[0];
      expect(latest?.audit.some((entry) => entry.id === auditRow.id)).toBe(true);
    });
    expect(requests.filter((path) => /consents|egress-audit/.test(path))).toEqual([]);
    remounted.view.unmount();
  });

  it("diffs an upgraded network policy and renders consent badges", async () => {
    const legacyEndpoint: NetEndpointDeclaration = {
      id: "legacy",
      origin: "https://legacy.vendor.test",
      paths: ["/v1/"],
      methods: ["GET"],
      purpose: "Legacy integration",
      sends: ["none"],
      receives: ["json"],
    };
    const oldVendor: NetEndpointDeclaration = {
      id: "vendor",
      origin: "https://api.vendor.test",
      paths: ["/v1/"],
      methods: ["GET"],
      purpose: "Fetch vendor data v1",
      sends: ["none"],
      receives: ["json"],
    };
    const newVendor: NetEndpointDeclaration = {
      id: "vendor",
      origin: "https://api.vendor.test",
      paths: ["/v1/", "/v2/"],
      methods: ["GET", "POST"],
      purpose: "Fetch vendor data v2",
      sends: ["none"],
      receives: ["json", "text"],
    };
    const addedEndpoint: NetEndpointDeclaration = {
      id: "added",
      origin: "https://added.vendor.test",
      paths: ["/v1/"],
      methods: ["GET"],
      purpose: "Added integration",
      sends: ["none"],
      receives: ["json"],
    };
    const oldNet = { endpoints: [oldVendor, legacyEndpoint] };
    const currentNet = { endpoints: [newVendor, addedEndpoint] };
    configureDaydreamSdk({ apiBaseUrl: "https://app.example.test" });
    await resetAppPermissions(currentUser.id, "slug:demo-app");
    await applyPermissionDecision({
      userId: currentUser.id,
      appKey: "slug:demo-app",
      permission: "net.egress",
      permissions: { net: oldNet },
      decision: "granted",
      policySnapshot: oldNet,
    });
    mockFormalBundle();
    const { item } = await buildFixture({ net: { endpoints: currentNet.endpoints } });
    let captured: ConsentDialogModel | undefined;
    const requestConsent = vi.fn(async (model: ConsentDialogModel) => {
      captured = model;
      return "granted" as const;
    });
    const mounted = await mountFrame({
      item,
      props: { requestConsent },
    });
    mounted.guest.send({ type: "userGesture" });
    mounted.guest.send({ type: "request", id: 1, op: "net.requestAccess", args: {} });
    const reply = await mounted.guest.next(
      (message) => message.type === "result" && message.id === 1,
    );
    expect(reply).toMatchObject({ type: "result", id: 1, data: { granted: true } });
    await waitFor(() => expect(captured).toBeTruthy());
    const model = captured as ConsentDialogModel;
    expect(model.mode).toBe("net");
    expect(model.net?.previous).toEqual(oldNet);
    expect(model.net?.diff).toEqual({
      added: ["added"],
      modified: ["vendor"],
      removed: ["legacy"],
    });
    mounted.view.unmount();
    cleanup();
    render(
      <ThemeProvider theme={guestTheme("light")}>
        <ConsentDialog
          open
          mode={model.mode}
          appName="Host Locked App"
          provenance={model.provenance}
          net={model.net}
          commands={model.commands}
          onDecision={() => {}}
        />
      </ThemeProvider>,
    );
    expect(await screen.findByText("策略变更：")).toBeTruthy();
    expect(screen.getAllByText("新增").length).toBeGreaterThan(0);
    expect(screen.getAllByText("修改").length).toBeGreaterThan(0);
    expect(screen.getAllByText("移除").length).toBeGreaterThan(0);
    expect(document.body.textContent).toContain("added");
    expect(document.body.textContent).toContain("vendor");
    expect(document.body.textContent).toContain("legacy");
  });

  it("never hydrates consents or egress audit in sandbox mode", async () => {
    const endpoint: NetEndpointDeclaration = {
      id: "vendor",
      origin: "https://api.vendor.test",
      paths: ["/v1/"],
      methods: ["GET"],
      purpose: "Fetch vendor data",
      sends: ["none"],
      receives: ["json"],
    };
    const { item, bundle, partition } = await buildFixture({
      net: { endpoints: [endpoint] },
    });
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) =>
      jsonEnvelope({ services: {} }),
    );
    vi.stubGlobal("fetch", fetchMock);
    configureDaydreamSdk({ apiBaseUrl: "https://app.example.test" });
    const mounted = await mountFrame({ item, partition, bundle });
    const paths = fetchMock.mock.calls.map(
      (call) => new URL(String(call[0]), "https://app.example.test").pathname,
    );
    expect(paths.some((path) => path.endsWith("/consents") || path.endsWith("/egress-audit"))).toBe(
      false,
    );
    mounted.view.unmount();
  });

  it("returns structured frame errors for oversized, deep and denied requests", async () => {
    const { item, bundle, partition } = await buildFixture({
      collections: true,
      files: { upload: true },
      social: { announce: true },
    });
    const requestOpenExternal = vi.fn(async () => false);
    const { view, guest } = await mountFrame({
      item,
      partition,
      bundle,
      props: { requestOpenExternal },
    });
    guest.send({
      type: "request",
      id: 1,
      op: "kv.set",
      args: { key: "pref", body: { scope: "user", value: "x".repeat(330000) } },
    });
    const tooLarge = await guest.next((message) => message.type === "error" && message.id === 1);
    expectErrorPayload(tooLarge, "PAYLOAD_TOO_LARGE", false);
    guest.send({ type: "request", id: 2, op: "host.setTitle", args: { title: null } });
    const alive = await guest.next((message) => message.type === "result" && message.id === 2);
    expect(alive).toMatchObject({ type: "result", id: 2, data: true });
    let nested: Record<string, unknown> = { leaf: true };
    for (let depth = 0; depth < 40; depth += 1) nested = { a: nested };
    guest.send({ type: "request", id: 3, op: "host.confirm", args: nested });
    const deep = await guest.next((message) => message.type === "error" && message.id === 3);
    expectErrorPayload(deep, "PROTOCOL_ERROR", false);
    guest.send({ type: "request", id: 4, op: "files.pick", args: {} });
    const gesture = await guest.next((message) => message.type === "error" && message.id === 4);
    expectErrorPayload(gesture, "USER_GESTURE_REQUIRED", false);
    guest.send({ type: "userGesture" });
    guest.send({
      type: "request",
      id: 5,
      op: "host.openExternal",
      args: { url: "https://example.test/path" },
    });
    const denied = await guest.next((message) => message.type === "error" && message.id === 5);
    expectErrorPayload(denied, "PERMISSION_DENIED_BY_USER", false);
    expect(requestOpenExternal).toHaveBeenCalledWith("https://example.test/path", "example.test");
    guest.send({
      type: "request",
      id: 6,
      op: "net.request",
      args: { endpointId: "vendor", path: "/v1/data", method: "GET", timeoutMs: 5000 },
    });
    const undeclared = await guest.next((message) => message.type === "error" && message.id === 6);
    expectErrorPayload(undeclared, "NET_NOT_DECLARED", false);
    expect((undeclared.error as { code?: string }).code).not.toBe("VALIDATION_FAILED");
    view.unmount();
  });

  for (const mode of ["formal", "sandbox"] as const) {
    it(`shows host-locked app identity in ${mode} overlays`, async () => {
      const { item, bundle, partition } = await buildFixture({
        files: { upload: true },
        social: { announce: true },
        clipboard: true,
      });
      vi.mocked(loadCatalog).mockImplementation(
        async () => ({ plugins: [item] }) as unknown as Awaited<ReturnType<typeof loadCatalog>>,
      );
      mockFormalBundle();
      const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
        const path = new URL(String(input), "https://app.example.test").pathname;
        if (path === "/api/v1/miniapps/lobby-meta") {
          return jsonEnvelope({ apps: {}, favorites: [] });
        }
        if (path === "/api/v1/auth/instance") {
          return jsonEnvelope({ services: {} });
        }
        return jsonEnvelope({});
      });
      vi.stubGlobal("fetch", fetchMock);
      configureDaydreamSdk({ apiBaseUrl: "https://app.example.test" });
      if (mode === "sandbox") {
        useLocal.setState({
          enabled: true,
          boxes: [{ item, bundle, size: 0, partition }],
        });
      }
      const entry = mode === "sandbox" ? `/app/${item.slug}?sandbox=1` : `/app/${item.slug}`;
      const view = renderHostContainer(entry);
      const { guest } = await completeFrameHandshake();
      const findCancel = (overlay: HTMLElement) => {
        const button = Array.from(overlay.querySelectorAll("button")).find(
          (candidate) => candidate.textContent?.trim() === "取消",
        );
        if (!button) throw new Error("missing cancel button");
        return button;
      };
      const expectOverlay = async (selector: string) => {
        const overlay = await waitForOverlay(selector);
        expect(overlay.textContent).toContain("Host Locked App");
        if (mode === "sandbox") expect(overlay.textContent).toContain("开发沙盒");
        else expect(overlay.textContent).not.toContain("开发沙盒");
        return overlay;
      };
      guest.send({
        type: "request",
        id: 1,
        op: "host.confirm",
        args: { title: "Confirm title", body: "Confirm body" },
      });
      const confirmOverlay = await expectOverlay('[role="alertdialog"]');
      expect(confirmOverlay.textContent).toContain("Confirm title");
      findCancel(confirmOverlay).click();
      const confirmReply = await guest.next((message) => message.id === 1);
      expect(confirmReply).toMatchObject({
        type: "result",
        id: 1,
        data: { confirmed: false },
      });
      await waitFor(() => expect(document.querySelector('[role="alertdialog"]')).toBeFalsy());
      guest.send({ type: "userGesture" });
      guest.send({
        type: "request",
        id: 2,
        op: "host.openExternal",
        args: { url: "https://example.test/path" },
      });
      const externalOverlay = await expectOverlay('[role="alertdialog"]');
      expect(externalOverlay.textContent).toContain("确认打开外部链接");
      findCancel(externalOverlay).click();
      const externalReply = await guest.next((message) => message.id === 2);
      expectErrorPayload(externalReply, "PERMISSION_DENIED_BY_USER", false);
      await waitFor(() => expect(document.querySelector('[role="alertdialog"]')).toBeFalsy());
      guest.send({ type: "userGesture" });
      guest.send({ type: "request", id: 3, op: "files.pick", args: {} });
      const pickOverlay = await expectOverlay('section[aria-label="宿主操作条"]');
      findCancel(pickOverlay).click();
      const pickReply = await guest.next((message) => message.id === 3);
      expectErrorPayload(pickReply, "PERMISSION_DENIED_BY_USER", false);
      await waitFor(() =>
        expect(document.querySelector('section[aria-label="宿主操作条"]')).toBeFalsy(),
      );
      guest.send({ type: "userGesture" });
      guest.send({
        type: "request",
        id: 4,
        op: "files.saveHandle",
        args: {
          name: "report.txt",
          mimeType: "text/plain",
          blob: new Blob(["report"], { type: "text/plain" }),
        },
      });
      const saveOverlay = await expectOverlay('section[aria-label="宿主操作条"]');
      expect(saveOverlay.textContent).toContain("report.txt");
      findCancel(saveOverlay).click();
      const saveReply = await guest.next((message) => message.id === 4);
      expectErrorPayload(saveReply, "PERMISSION_DENIED_BY_USER", false);
      await waitFor(() =>
        expect(document.querySelector('section[aria-label="宿主操作条"]')).toBeFalsy(),
      );
      guest.send({ type: "userGesture" });
      guest.send({
        type: "request",
        id: 5,
        op: "host.clipboardWrite",
        args: { text: "copy text" },
      });
      const clipboardOverlay = await expectOverlay('section[aria-label="宿主操作条"]');
      expect(clipboardOverlay.textContent).toContain("copy text");
      findCancel(clipboardOverlay).click();
      const clipboardReply = await guest.next((message) => message.id === 5);
      expectErrorPayload(clipboardReply, "PERMISSION_DENIED_BY_USER", false);
      await waitFor(() =>
        expect(document.querySelector('section[aria-label="宿主操作条"]')).toBeFalsy(),
      );
      view.unmount();
    });
  }
});
