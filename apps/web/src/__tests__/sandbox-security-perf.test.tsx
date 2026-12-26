import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  type CurrentUserDto,
  MAX_NET_REQUEST_BYTES,
  type MiniAppPermissions,
  type PluginBundleDto,
  type PluginRegistryItem,
  type SandboxPartitionDto,
  describePlugin,
} from "@daydream/contracts";
import {
  DaydreamHostProvider,
  clearLocalSession,
  configureDaydreamSdk,
  retainAuthenticatedAsset,
  revokeChatObjectUrl,
} from "@daydream/sdk/host";
import { ThemeProvider, guestTheme } from "@daydream/ui";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { AccountView } from "../shell/AccountView.js";
import { EgressBrokerError, EgressBrokerFrame } from "../shell/EgressBrokerFrame.js";
import { HostLayout } from "../shell/HostLayout.js";
import {
  MAX_MEDIA_STREAMS_PER_KIND,
  MAX_MEDIA_STREAMS_TOTAL,
  MediaBroker,
} from "../shell/MediaBroker.js";
import { applyPermissionDecision, resetAppPermissions } from "../shell/PermissionLedger.js";
import { PluginFrame, type PluginFrameProps } from "../shell/PluginFrame.js";
import { VaultBroker, clearAppVault } from "../shell/VaultBroker.js";
import { WasiSupervisorFrame } from "../shell/WasiSupervisorFrame.js";
import {
  decodeBase64Strict,
  decodedBase64ByteLength,
  encodeBase64,
  isCanonicalBase64,
} from "../shell/binary.js";
import { createVisibilityPoller } from "../shell/visibilityPoller.js";

vi.mock("../shell/limitPolicy", () => ({
  loadLimitPolicy: async () => (await import("@daydream/contracts")).defaultLimits,
}));

const currentUser: CurrentUserDto = {
  id: "11111111-1111-4111-8111-111111111111",
  username: "tester",
  displayName: "Tester",
  avatarUrl: null,
  role: "admin",
  avatarFileId: null,
  createdAt: "2026-01-01T00:00:00.000Z",
  passkeys: [],
};

const providerValue = {
  user: currentUser,
  requestShareCard: async () => ({ ok: false as const, code: "CHAT_UNAVAILABLE" as const }),
};

class TransferTrackingPort {
  onmessage: ((event: MessageEvent) => void) | null = null;
  onmessageerror: (() => void) | null = null;
  peer: TransferTrackingPort | null = null;
  sentTransfers: Transferable[][] = [];

  postMessage(data: unknown, transfer?: Transferable[]) {
    if (Array.isArray(transfer) && transfer.length > 0) {
      this.sentTransfers.push([...transfer]);
    }
    const peer = this.peer;
    if (!peer) return;
    queueMicrotask(() => {
      peer.onmessage?.({ data, ports: [] } as unknown as MessageEvent);
    });
  }

  close() {}
}

class TransferTrackingChannel {
  port1 = new TransferTrackingPort();
  port2 = new TransferTrackingPort();

  constructor() {
    this.port1.peer = this.port2;
    this.port2.peer = this.port1;
  }
}

interface GuestClient {
  port: TransferTrackingPort;
  messages: Array<Record<string, unknown>>;
  send(message: unknown): void;
  next(
    predicate: (message: Record<string, unknown>) => boolean,
    timeoutMs?: number,
  ): Promise<Record<string, unknown>>;
}

function createGuest(port: TransferTrackingPort): GuestClient {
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
      const waiter = { predicate, resolve, timer: 0 };
      waiter.timer = window.setTimeout(() => {
        waiters.delete(waiter);
        reject(new Error("guest message timeout"));
      }, timeoutMs);
      waiters.add(waiter);
    });
  };
  return { port, messages, send: (message) => port.postMessage(message), next };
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
  const nonce = match?.[1] ?? "";
  const contentWindow = iframe.contentWindow;
  if (!contentWindow) throw new Error("missing iframe content window");
  let transferredPort: TransferTrackingPort | null = null;
  contentWindow.postMessage = ((
    _message: unknown,
    _targetOrigin: string,
    transfer?: Transferable[],
  ) => {
    if (!Array.isArray(transfer)) return;
    for (const candidate of transfer) {
      if (candidate instanceof TransferTrackingPort) transferredPort = candidate;
    }
  }) as unknown as Window["postMessage"];
  window.dispatchEvent(
    new MessageEvent("message", {
      data: { type: "boot", bootNonce: nonce },
      origin: "null",
      source: contentWindow as unknown as MessageEventSource,
    }),
  );
  await waitFor(() => expect(transferredPort).toBeTruthy());
  const guest = createGuest(transferredPort as unknown as TransferTrackingPort);
  guest.send({ type: "ready" });
  await guest.next((message) => message.type === "init");
  guest.send({ type: "mounted" });
  return { iframe, guest };
}

async function buildFixture(permissions: MiniAppPermissions, slug = "sec-perf-app") {
  const code = "export default function App() { return null }";
  const css = "";
  const item: PluginRegistryItem = await describePlugin(
    JSON.stringify({
      slug,
      roomCode: "secperf",
      name: "Security Perf Fixture",
      description: "High intensity security and perf verification",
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
    partitionKey: `sbx-${"b".repeat(32)}`,
    generation: 1,
    pendingDeletes: 0,
  };
  return { item, bundle, partition };
}

async function mountFrame(options: {
  item: PluginRegistryItem;
  partition: SandboxPartitionDto;
  bundle: PluginBundleDto;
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

function setDocumentHidden(hidden: boolean) {
  Object.defineProperty(document, "hidden", { value: hidden, configurable: true });
  Object.defineProperty(document, "visibilityState", {
    value: hidden ? "hidden" : "visible",
    configurable: true,
  });
  document.dispatchEvent(new Event("visibilitychange"));
}

function stubAudioContextAndMediaElements() {
  class FakeAudioContext {
    sampleRate = 16000;
    destination = {};
    createMediaStreamSource() {
      return { connect() {}, disconnect() {} };
    }
    createScriptProcessor() {
      return { onaudioprocess: null, connect() {}, disconnect() {} };
    }
    createGain() {
      return { gain: { value: 0 }, connect() {}, disconnect() {} };
    }
    createAnalyser() {
      return { fftSize: 2048, getFloatTimeDomainData() {}, connect() {}, disconnect() {} };
    }
    close() {
      return Promise.resolve();
    }
  }
  vi.stubGlobal("AudioContext", FakeAudioContext);
  vi.spyOn(HTMLMediaElement.prototype, "play").mockResolvedValue(undefined);
  vi.spyOn(HTMLMediaElement.prototype, "pause").mockImplementation(() => {});
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue({
    drawImage() {},
  } as unknown as CanvasRenderingContext2D);
}

function stubObjectUrls(prefix: string) {
  const originalCreate = URL.createObjectURL;
  const originalRevoke = URL.revokeObjectURL;
  const created: string[] = [];
  const revoked: string[] = [];
  URL.createObjectURL = () => {
    const url = `blob:${prefix}-${created.length + 1}`;
    created.push(url);
    return url;
  };
  URL.revokeObjectURL = (url: string) => {
    revoked.push(url);
  };
  return {
    created,
    revoked,
    restore() {
      URL.createObjectURL = originalCreate;
      URL.revokeObjectURL = originalRevoke;
    },
  };
}

function fakeMediaStream(kind: "audio" | "video") {
  const stop = vi.fn();
  const track = { kind, readyState: "live", stop } as unknown as MediaStreamTrack;
  const stream = {
    getTracks: () => [track],
    getAudioTracks: () => (kind === "audio" ? [track] : []),
    getVideoTracks: () => (kind === "video" ? [track] : []),
  } as unknown as MediaStream;
  return { stream, track, stop };
}

beforeAll(async () => {
  await import("../guest-runtime.txt?raw");
}, 15000);

beforeEach(() => {
  vi.clearAllMocks();
  setDocumentHidden(false);
  vi.stubGlobal("MessageChannel", TransferTrackingChannel);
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
  setDocumentHidden(false);
  clearLocalSession(false);
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("SEC-P1-4: vault.clear enforces user gesture and protected unlock", () => {
  it("blocks VaultBroker.clear when protected entries exist and vault is locked, leaving data intact", async () => {
    const appKey = `test-vault-clear-${crypto.randomUUID()}`;
    const confirmUnlock = vi.fn(async () => true);
    const broker = new VaultBroker({
      userId: currentUser.id,
      appKey,
      appName: "Vault Probe",
      requireUserGesture: () => true,
      confirmProtectedUnlock: confirmUnlock,
    });
    await broker.set("pub", { ok: true }, { tier: "standard" });
    await broker.set("secret", { token: "top-secret" }, { tier: "protected" });
    await broker.lockProtected();

    // Deny protected unlock -> clear MUST fail and preserve all entries + epoch
    confirmUnlock.mockResolvedValueOnce(false);
    const beforeStats = await broker.stats();
    await expect(broker.clear()).rejects.toMatchObject({ code: "VAULT_VERIFICATION_FAILED" });
    const afterFailedStats = await broker.stats();
    expect(afterFailedStats.keyCount).toBe(2);
    expect(afterFailedStats.vaultEpoch).toBe(beforeStats.vaultEpoch);
    expect((await broker.get("pub")).value).toEqual({ ok: true });

    // No confirm hook + no gesture hook -> fails with VAULT_LOCKED
    const lockedBroker = new VaultBroker({
      userId: currentUser.id,
      appKey,
      appName: "Vault Probe",
    });
    await expect(lockedBroker.clear()).rejects.toMatchObject({ code: "VAULT_LOCKED" });
    expect((await broker.stats()).keyCount).toBe(2);

    // Approve protected unlock with operation="delete" -> clears both tiers
    confirmUnlock.mockResolvedValueOnce(true);
    const cleared = await broker.clear();
    expect(cleared.cleared).toBe(true);
    expect(cleared.vaultEpoch).toBe(beforeStats.vaultEpoch + 1);
    expect(confirmUnlock).toHaveBeenLastCalledWith(
      expect.objectContaining({ operation: "delete" }),
    );
    expect((await broker.stats()).keyCount).toBe(0);
  });

  it("keeps host-UI clearAppVault independent from guest protected lock", async () => {
    const appKey = `test-host-clear-${crypto.randomUUID()}`;
    const broker = new VaultBroker({
      userId: currentUser.id,
      appKey,
      requireUserGesture: () => true,
      confirmProtectedUnlock: async () => true,
    });
    await broker.set("secret", "locked-secret", { tier: "protected" });
    await broker.lockProtected();
    const res = await clearAppVault(currentUser.id, appKey);
    expect(res.cleared).toBe(true);
    expect((await broker.stats()).keyCount).toBe(0);
  });

  it("requires consumeUserGesture() on PluginFrame vault.clear and enforces protected confirmation", async () => {
    configureDaydreamSdk({ apiBaseUrl: "https://app.example.test" });
    const permissions: MiniAppPermissions = { vault: { rationale: "Store encrypted credentials" } };
    const { item, bundle, partition } = await buildFixture(permissions, "vault-clear-frame");
    const appKey = `sandbox:${partition.partitionKey}`;
    await resetAppPermissions(currentUser.id, appKey);
    await applyPermissionDecision({
      userId: currentUser.id,
      appKey,
      permission: "storage.vault",
      permissions,
      decision: "granted",
    });
    const requestConfirm = vi.fn(async () => true);
    const { view, guest } = await mountFrame({
      item,
      partition,
      bundle,
      props: { requestConfirm },
    });

    // Write protected secret with gesture + confirmation, then lock protected tier
    guest.send({ type: "userGesture" });
    guest.send({
      type: "request",
      id: 1,
      op: "vault.set",
      args: { key: "k1", value: "v1", tier: "protected" },
    });
    expect(await guest.next((m) => m.id === 1)).toMatchObject({ type: "result", id: 1 });
    guest.send({ type: "request", id: 2, op: "vault.lockProtected", args: {} });
    expect(await guest.next((m) => m.id === 2)).toMatchObject({ type: "result", id: 2 });

    // Background vault.clear WITHOUT userGesture -> MUST fail with USER_GESTURE_REQUIRED
    guest.send({ type: "request", id: 3, op: "vault.clear", args: {} });
    expect(await guest.next((m) => m.id === 3)).toMatchObject({
      type: "error",
      id: 3,
      error: { code: "USER_GESTURE_REQUIRED" },
    });

    // vault.clear WITH userGesture when user declines protected confirm -> VAULT_VERIFICATION_FAILED
    requestConfirm.mockResolvedValueOnce(false);
    guest.send({ type: "userGesture" });
    guest.send({ type: "request", id: 4, op: "vault.clear", args: {} });
    expect(await guest.next((m) => m.id === 4)).toMatchObject({
      type: "error",
      id: 4,
      error: { code: "VAULT_VERIFICATION_FAILED" },
    });

    // vault.clear WITH single userGesture + approved confirm -> succeeds (no double gesture bug)
    requestConfirm.mockResolvedValueOnce(true);
    guest.send({ type: "userGesture" });
    guest.send({ type: "request", id: 5, op: "vault.clear", args: {} });
    expect(await guest.next((m) => m.id === 5)).toMatchObject({
      type: "result",
      id: 5,
      data: { cleared: true },
    });

    // Immediate second vault.clear without fresh gesture -> USER_GESTURE_REQUIRED
    guest.send({ type: "request", id: 6, op: "vault.clear", args: {} });
    expect(await guest.next((m) => m.id === 6)).toMatchObject({
      type: "error",
      id: 6,
      error: { code: "USER_GESTURE_REQUIRED" },
    });

    view.unmount();
    await clearAppVault(currentUser.id, appKey);
    await resetAppPermissions(currentUser.id, appKey);
  });
});

describe("SEC-P1-5: MediaBroker concurrent stream cap with pre-await slot reservation", () => {
  it("caps to 1 active/pending per kind and 3 total under 20-way concurrent flood", async () => {
    stubAudioContextAndMediaElements();
    const micDeferred = Promise.withResolvers<MediaStream>();
    const camDeferred = Promise.withResolvers<MediaStream>();
    const screenDeferred = Promise.withResolvers<MediaStream>();
    const getUserMedia = vi.fn(async (constraints: MediaStreamConstraints) =>
      constraints.audio ? micDeferred.promise : camDeferred.promise,
    );
    const getDisplayMedia = vi.fn(async () => screenDeferred.promise);
    vi.stubGlobal("navigator", { mediaDevices: { getUserMedia, getDisplayMedia } });

    expect(MAX_MEDIA_STREAMS_PER_KIND).toBe(1);
    expect(MAX_MEDIA_STREAMS_TOTAL).toBe(3);

    const broker = new MediaBroker();

    // Flood 20 concurrent microphone opens while #1 is still awaiting getUserMedia
    const micAttempts = Array.from({ length: 20 }, () => broker.openStream({ kind: "microphone" }));
    // Flood 10 concurrent camera opens while #1 is still awaiting
    const camAttempts = Array.from({ length: 10 }, () => broker.openStream({ kind: "camera" }));
    // Flood 10 concurrent screen captures while #1 is still awaiting
    const screenAttempts = Array.from({ length: 10 }, () => broker.captureScreen());

    // Pre-await reservation guarantees hardware APIs were only called once per kind!
    expect(getUserMedia).toHaveBeenCalledTimes(2);
    expect(getDisplayMedia).toHaveBeenCalledTimes(1);

    const micStream = fakeMediaStream("audio");
    const camStream = fakeMediaStream("video");
    const scrStream = fakeMediaStream("video");
    micDeferred.resolve(micStream.stream);
    camDeferred.resolve(camStream.stream);
    screenDeferred.resolve(scrStream.stream);

    const micResults = await Promise.allSettled(micAttempts);
    const camResults = await Promise.allSettled(camAttempts);
    const scrResults = await Promise.allSettled(screenAttempts);

    expect(micResults.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(
      micResults.filter(
        (r) => r.status === "rejected" && (r.reason as { code?: string })?.code === "CAPTURE_BUSY",
      ),
    ).toHaveLength(19);
    expect(camResults.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(camResults.filter((r) => r.status === "rejected")).toHaveLength(9);
    expect(scrResults.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(scrResults.filter((r) => r.status === "rejected")).toHaveLength(9);

    // Closing frees the slot and allows reopening that kind
    const firstMicId = (micResults[0] as PromiseFulfilledResult<{ streamId: string }>).value
      .streamId;
    await broker.closeStream(firstMicId);
    expect(micStream.stop).toHaveBeenCalled();

    const nextMic = fakeMediaStream("audio");
    getUserMedia.mockResolvedValueOnce(nextMic.stream);
    const reopened = await broker.openStream({ kind: "microphone" });
    expect(reopened.kind).toBe("microphone");

    broker.destroy();
    expect(camStream.stop).toHaveBeenCalled();
    expect(scrStream.stop).toHaveBeenCalled();
    expect(nextMic.stop).toHaveBeenCalled();
  });

  it("releases reserved slot on failure and blocks stream if revoked mid-await", async () => {
    stubAudioContextAndMediaElements();
    const pending = Promise.withResolvers<MediaStream>();
    const getUserMedia = vi
      .fn()
      .mockRejectedValueOnce(new Error("device busy"))
      .mockImplementationOnce(() => pending.promise);
    vi.stubGlobal("navigator", { mediaDevices: { getUserMedia } });

    const broker = new MediaBroker();
    await expect(broker.openStream({ kind: "microphone" })).rejects.toMatchObject({
      code: "MEDIA_HARDWARE_UNAVAILABLE",
    });

    // Slot was freed on failure -> next attempt can proceed
    const second = broker.openStream({ kind: "microphone" });
    broker.revokePermission("media.microphone");
    const streamObj = fakeMediaStream("audio");
    pending.resolve(streamObj.stream);
    await expect(second).rejects.toMatchObject({ code: "PERMISSION_DENIED_BY_USER" });
    expect(streamObj.stop).toHaveBeenCalled();
    broker.destroy();
  });
});

describe("SEC-P2-8 & PERF-P1-8: EgressBrokerFrame size cap, zero-copy ArrayBuffer & index.html CSP", () => {
  it("enforces MAX_NET_REQUEST_BYTES up front for all body types before encoding/decoding", async () => {
    const broker = new EgressBrokerFrame("probe", ["https://api.vendor.test"]);
    const oversizedBytes = new Uint8Array(MAX_NET_REQUEST_BYTES + 1);
    const oversizedBase64 = "A".repeat(Math.ceil((MAX_NET_REQUEST_BYTES + 1) / 3) * 4);
    const oversizedString = "a".repeat(MAX_NET_REQUEST_BYTES + 1);

    for (const payload of [
      { body: oversizedBytes },
      { body: oversizedBytes.buffer },
      { body: oversizedString },
      { bodyBase64: oversizedBase64 },
    ]) {
      await expect(
        broker.request({
          url: "https://api.vendor.test/v1/upload",
          method: "POST",
          ...payload,
        }),
      ).rejects.toMatchObject({
        name: "EgressBrokerError",
        code: "PAYLOAD_TOO_LARGE",
      });
    }
    broker.destroy();
  });

  it("transfers request & response bodies via zero-copy Transferable ArrayBuffer with lazy bodyBase64", async () => {
    const broker = new EgressBrokerFrame("probe", ["https://api.vendor.test"]);
    const iframe = broker.frame;
    const contentWindow = iframe.contentWindow;
    if (!contentWindow) throw new Error("missing broker contentWindow");
    let brokerPort: TransferTrackingPort | null = null;
    contentWindow.postMessage = ((_msg: unknown, _origin: string, transfer?: Transferable[]) => {
      if (Array.isArray(transfer) && transfer[0] instanceof TransferTrackingPort) {
        brokerPort = transfer[0];
      }
    }) as unknown as Window["postMessage"];
    window.dispatchEvent(
      new MessageEvent("message", {
        data: { type: "EGRESS_BOOT", bootNonce: broker.nonce },
        origin: "null",
        source: contentWindow as unknown as MessageEventSource,
      }),
    );
    await broker.ready;
    expect(brokerPort).toBeTruthy();

    const responseSize = 4 * 1024 * 1024;
    const responsePayload = new Uint8Array(responseSize);
    for (let i = 0; i < 64; i++) responsePayload[i] = i;

    const receivedRequests: Array<Record<string, unknown>> = [];
    (brokerPort as unknown as TransferTrackingPort).onmessage = (event) => {
      const msg = event.data as Record<string, unknown>;
      receivedRequests.push(msg);
      const out = responsePayload.slice();
      (brokerPort as unknown as TransferTrackingPort).postMessage(
        {
          type: "EGRESS_RESPONSE",
          id: msg.id,
          ok: true,
          status: 200,
          statusText: "OK",
          headers: { "content-type": "application/octet-stream" },
          bodyBuffer: out.buffer,
          bytes: out.byteLength,
        },
        [out.buffer],
      );
    };

    const reqBody = new Uint8Array([1, 2, 3, 4, 5, 6]);
    const started = performance.now();
    const res = await broker.request({
      url: "https://api.vendor.test/v1/blob",
      method: "POST",
      body: reqBody,
    });
    const elapsedMs = performance.now() - started;

    // Request transferred as ArrayBuffer with NO base64 on the wire
    expect(receivedRequests).toHaveLength(1);
    expect(receivedRequests[0]?.bodyBuffer).toBeInstanceOf(ArrayBuffer);
    expect(receivedRequests[0]?.bodyBase64).toBeUndefined();
    const hostPort = broker.channel.port1 as unknown as TransferTrackingPort;
    expect(hostPort.sentTransfers.some((list) => list[0] instanceof ArrayBuffer)).toBe(true);

    // Response delivered directly from ArrayBuffer without Base64 overhead
    expect(res.bytes).toBe(responseSize);
    expect(res.body.byteLength).toBe(responseSize);
    expect(res.body[7]).toBe(7);
    expect(elapsedMs).toBeLessThan(1500);

    // Small check on lazy bodyBase64 getter compatibility
    const smallReq = new Uint8Array([72, 105]);
    (brokerPort as unknown as TransferTrackingPort).onmessage = (event) => {
      const msg = event.data as Record<string, unknown>;
      const out = new Uint8Array([72, 105]);
      (brokerPort as unknown as TransferTrackingPort).postMessage(
        {
          type: "EGRESS_RESPONSE",
          id: msg.id,
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          bodyBuffer: out.buffer,
          bytes: out.byteLength,
        },
        [out.buffer],
      );
    };
    const smallRes = await broker.request({
      url: "https://api.vendor.test/v1/hi",
      method: "POST",
      body: smallReq,
    });
    expect(smallRes.bodyBase64).toBe("SGk=");
    expect(new EgressBrokerError("PAYLOAD_TOO_LARGE", "too big").code).toBe("PAYLOAD_TOO_LARGE");
    broker.destroy();
  });

  it("delivers PluginFrame net.request responses to guest via Transferable ArrayBuffer with zero Base64", async () => {
    const endpoint = {
      id: "vendor",
      origin: "https://api.vendor.test",
      paths: ["/v1/"],
      methods: ["GET" as const],
      purpose: "Fetch binary payload",
      sends: ["none" as const],
      receives: ["binary" as const],
    };
    const permissions: MiniAppPermissions = { net: { endpoints: [endpoint] } };
    const { item, bundle, partition } = await buildFixture(permissions, "net-zero-copy");
    const appKey = `sandbox:${partition.partitionKey}`;
    configureDaydreamSdk({ apiBaseUrl: "https://app.example.test" });
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(JSON.stringify({ ok: true, data: { services: {} } }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      ),
    );
    await resetAppPermissions(currentUser.id, appKey);
    await applyPermissionDecision({
      userId: currentUser.id,
      appKey,
      permission: "net.egress",
      permissions,
      decision: "granted",
    });

    const { view, guest } = await mountFrame({ item, partition, bundle });
    guest.send({
      type: "request",
      id: 1,
      op: "net.request",
      args: { endpointId: "vendor", path: "/v1/bin", method: "GET", timeoutMs: 5000 },
    });

    // Complete handshake for the hidden egress-broker iframe created by PluginFrame
    const brokerIframe = await waitFor(() => {
      const node = Array.from(document.querySelectorAll("iframe")).find(
        (el) => el.title === "egress-broker",
      );
      expect(node).toBeTruthy();
      return node as HTMLIFrameElement;
    });
    const nonceMatch = /data-boot="([a-f0-9]{32})"/.exec(
      brokerIframe.getAttribute("srcdoc") ?? brokerIframe.srcdoc,
    );
    const brokerWin = brokerIframe.contentWindow;
    if (!brokerWin || !nonceMatch?.[1]) throw new Error("missing egress broker iframe");
    let brokerPort: TransferTrackingPort | null = null;
    brokerWin.postMessage = ((_msg: unknown, _origin: string, transfer?: Transferable[]) => {
      if (Array.isArray(transfer) && transfer[0] instanceof TransferTrackingPort) {
        brokerPort = transfer[0];
        brokerPort.onmessage = (event) => {
          const req = event.data as Record<string, unknown>;
          const bytes = new Uint8Array([10, 20, 30, 40]);
          brokerPort?.postMessage(
            {
              type: "EGRESS_RESPONSE",
              id: req.id,
              ok: true,
              status: 200,
              statusText: "OK",
              headers: { "content-type": "application/octet-stream" },
              bodyBuffer: bytes.buffer,
              bytes: bytes.byteLength,
            },
            [bytes.buffer],
          );
        };
      }
    }) as unknown as Window["postMessage"];
    window.dispatchEvent(
      new MessageEvent("message", {
        data: { type: "EGRESS_BOOT", bootNonce: nonceMatch[1] },
        origin: "null",
        source: brokerWin as unknown as MessageEventSource,
      }),
    );

    const reply = await guest.next((m) => m.type === "result" && m.id === 1);
    expect(brokerPort).toBeTruthy();
    const data = reply.data as Record<string, unknown>;
    expect(data.base64).toBeUndefined();
    expect(data.body).toBeInstanceOf(ArrayBuffer);
    expect(Array.from(new Uint8Array(data.body as ArrayBuffer))).toEqual([10, 20, 30, 40]);

    view.unmount();
    await resetAppPermissions(currentUser.id, appKey);
  });

  it("passes canonical appKey to native.miniappEgressRequest for desktop ledger validation", async () => {
    const endpoint = {
      id: "vendor",
      origin: "https://api.vendor.test",
      paths: ["/v1/"],
      methods: ["GET" as const],
      purpose: "Fetch native egress payload",
      sends: ["none" as const],
      receives: ["binary" as const],
    };
    const permissions: MiniAppPermissions = { net: { endpoints: [endpoint] } };
    const { item, bundle, partition } = await buildFixture(permissions, "native-egress-key");
    const appKey = `sandbox:${partition.partitionKey}`;
    const miniappEgressRequest = vi.fn(async () => ({
      ok: true as const,
      status: 200,
      headers: { "content-type": "application/octet-stream" },
      bodyBase64: encodeBase64(new Uint8Array([9, 8, 7])),
    }));
    const bridge = {
      bridgeVersion: 2 as const,
      getConnectionSnapshot: vi.fn(async () => ({
        instanceId: "instance-1",
        connectionGeneration: 3,
        authenticatedUserId: currentUser.id,
        profile: {
          instanceId: "instance-1",
          services: { platformOrigin: "https://app.example.test" },
        },
      })),
      miniappEgressRequest,
    };
    configureDaydreamSdk({
      apiBaseUrl: "https://app.example.test",
      bridge: bridge as unknown as NonNullable<
        Parameters<typeof configureDaydreamSdk>[0]["bridge"]
      >,
    });
    await resetAppPermissions(currentUser.id, appKey);
    await applyPermissionDecision({
      userId: currentUser.id,
      appKey,
      permission: "net.egress",
      permissions,
      decision: "granted",
    });

    const { view, guest } = await mountFrame({ item, partition, bundle });
    guest.send({
      type: "request",
      id: 1,
      op: "net.request",
      args: { endpointId: "vendor", path: "/v1/native", method: "GET", timeoutMs: 5000 },
    });
    const reply = await guest.next((m) => m.type === "result" && m.id === 1);
    expect(miniappEgressRequest).toHaveBeenCalledWith(
      expect.objectContaining({
        expectedGeneration: 3,
        appSlug: partition.partitionKey,
        appKey,
        url: "https://api.vendor.test/v1/native",
      }),
    );
    const data = reply.data as Record<string, unknown>;
    expect(data.body).toBeInstanceOf(ArrayBuffer);
    expect(Array.from(new Uint8Array(data.body as ArrayBuffer))).toEqual([9, 8, 7]);

    view.unmount();
    await resetAppPermissions(currentUser.id, appKey);
  });

  it("enforces strict CSP in apps/web/index.html aligned with sandbox requirements", () => {
    const html = readFileSync(
      resolve(dirname(fileURLToPath(import.meta.url)), "../../index.html"),
      "utf8",
    );
    const match = /http-equiv="Content-Security-Policy"\s+content="([^"]+)"/.exec(html);
    expect(match).toBeTruthy();
    const csp = match?.[1] ?? "";
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("connect-src 'self'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'none'");
    expect(csp).toContain("form-action 'none'");
    expect(csp).toContain("frame-src 'none'");
    expect(csp).not.toContain("'unsafe-eval'");
  });

  it("validates canonical base64 strictly without btoa(atob(v)) re-encoding", () => {
    const sample = new Uint8Array([0, 1, 2, 127, 128, 255]);
    const b64 = encodeBase64(sample);
    expect(isCanonicalBase64(b64)).toBe(true);
    expect(decodedBase64ByteLength(b64)).toBe(sample.byteLength);
    expect(decodeBase64Strict(b64)).toEqual(sample);
    // Non-canonical trailing bits: "AB==" has non-zero low 4 bits in 'B' (index 1)
    expect(isCanonicalBase64("AB==")).toBe(false);
    expect(() => decodeBase64Strict("AB==")).toThrow("INVALID_BASE64");
    expect(() => decodeBase64Strict("SGk= ")).toThrow("INVALID_BASE64");
    expect(() => decodeBase64Strict(b64, 2)).toThrow("BASE64_TOO_LARGE");
  });
});

describe("PERF-P0-3: WasiSupervisorFrame zero 16ms polling + event-driven revocation", () => {
  // Minimal valid WASM module header (magic + version)
  const minimalWasm = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

  it("installs zero setInterval timers on boot and terminates immediately via revocation callback", async () => {
    const setIntervalSpy = vi.spyOn(window, "setInterval");
    const caps = new Set(["wasi.compute"]);
    const policy = () => [caps, caps, caps, caps] as const;
    let triggerRevocation: (() => void) | undefined;
    const unsubscribe = vi.fn();

    const supervisor = new WasiSupervisorFrame(
      "550e8400-e29b-41d4-a716-446655440000",
      "preview1",
      {
        modules: new Map([["main.wasm", minimalWasm]]),
        subscribeRevocation: (check) => {
          triggerRevocation = check;
          return unsubscribe;
        },
      },
      policy,
    );

    const iframe = supervisor.frame;
    const contentWindow = iframe.contentWindow;
    if (!contentWindow) throw new Error("missing wasi contentWindow");
    let supPort: TransferTrackingPort | null = null;
    contentWindow.postMessage = ((_msg: unknown, _origin: string, transfer?: Transferable[]) => {
      if (Array.isArray(transfer) && transfer[0] instanceof TransferTrackingPort) {
        supPort = transfer[0];
      }
    }) as unknown as Window["postMessage"];
    window.dispatchEvent(
      new MessageEvent("message", {
        data: { type: "WASI_BOOT", bootNonce: supervisor.nonce },
        origin: "null",
        source: contentWindow as unknown as MessageEventSource,
      }),
    );

    expect(supPort).toBeTruthy();
    (supPort as unknown as TransferTrackingPort).postMessage({
      type: "WASI_MODULES_ACK",
      bootNonce: supervisor.nonce,
      execGeneration: 1,
    });
    await supervisor.ready;

    // ZERO setInterval timers installed (16ms polling watchdog is gone)
    expect(setIntervalSpy).not.toHaveBeenCalled();
    expect(triggerRevocation).toBeTypeOf("function");

    // Revoke capability and fire event callback -> terminates immediately
    caps.clear();
    triggerRevocation?.();
    expect(supervisor.isRevoked()).toBe(true);
    expect(supervisor.execGeneration).toBe(2);
    expect(unsubscribe).toHaveBeenCalledTimes(1);
    await expect(supervisor.invoke("run", [])).rejects.toThrow("PERMISSION_DENIED");
  });
});

describe("PERF-P1-8: asset-cache dedup, visibilityPoller, HostLayout & AccountView gating", () => {
  it("coalesces 20 concurrent scoped retainAuthenticatedAsset calls into 1 fetch and still revalidates later", async () => {
    const fileId = "01234567-89ab-4cde-8fab-0123456789ab";
    const filePath = `/api/v1/files/${fileId}`;
    let fetchCount = 0;
    let allow = true;
    const pendingFetch = Promise.withResolvers<Response>();

    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        fetchCount += 1;
        if (fetchCount === 1) return pendingFetch.promise;
        if (!allow) {
          return new Response(
            JSON.stringify({ ok: false, error: { code: "FORBIDDEN_ROLE", message: "denied" } }),
            { status: 403, headers: { "content-type": "application/json" } },
          );
        }
        return new Response("webp-bytes", {
          status: 200,
          headers: { "content-type": "image/webp", "x-daydream-file": fileId },
        });
      }),
    );

    const urls = stubObjectUrls("avatar");
    try {
      configureDaydreamSdk({ apiBaseUrl: "https://suite.invalid" });

      // 20 concurrent cards all with callerScope: "shell"
      const updates: Array<Array<string | null>> = [];
      const releases: Array<() => void> = [];
      for (let i = 0; i < 20; i += 1) {
        const seen: Array<string | null> = [];
        updates.push(seen);
        releases.push(
          retainAuthenticatedAsset(filePath, (url) => seen.push(url), { callerScope: "shell" }),
        );
      }

      expect(fetchCount).toBe(1);
      pendingFetch.resolve(
        new Response("webp-bytes", {
          status: 200,
          headers: { "content-type": "image/webp", "x-daydream-file": fileId },
        }),
      );

      await waitFor(() => expect(updates[19]?.at(-1)).toBe("blob:avatar-1"));
      expect(fetchCount).toBe(1);
      expect(urls.created).toEqual(["blob:avatar-1"]);
      for (const seen of updates) expect(seen).toEqual(["blob:avatar-1"]);

      // Subsequent wave after access revocation still revalidates and discards cached URL
      allow = false;
      const lateSeen: Array<string | null> = [];
      const lateRelease = retainAuthenticatedAsset(filePath, (url) => lateSeen.push(url), {
        callerScope: "shell",
      });
      await waitFor(() => expect(lateSeen.at(-1)).toBeNull());
      expect(fetchCount).toBe(2);
      expect(updates[0]?.at(-1)).toBeNull();
      expect(urls.revoked).toContain("blob:avatar-1");

      lateRelease();
      for (const release of releases) release();
    } finally {
      urls.restore();
    }
  });

  it("pauses visibilityPoller when document.hidden is true and prevents overlapping ticks", async () => {
    vi.useFakeTimers();
    try {
      const controller = new AbortController();
      let activeCalls = 0;
      let maxConcurrent = 0;
      let totalCalls = 0;
      let resolveSlow: (() => void) | undefined;

      const poller = createVisibilityPoller({
        intervalMs: 1000,
        immediate: true,
        signal: controller.signal,
        onTick: async () => {
          totalCalls += 1;
          activeCalls += 1;
          maxConcurrent = Math.max(maxConcurrent, activeCalls);
          await new Promise<void>((resolve) => {
            resolveSlow = resolve;
          });
          activeCalls -= 1;
        },
      });

      poller.start();
      expect(totalCalls).toBe(1);
      // Even after 5 seconds while tick #1 is still in-flight, NO overlapping tick fires
      await vi.advanceTimersByTimeAsync(5000);
      expect(totalCalls).toBe(1);
      expect(maxConcurrent).toBe(1);

      resolveSlow?.();
      await Promise.resolve();
      await Promise.resolve();

      // Hide tab -> ZERO polls fire even after 10 seconds
      setDocumentHidden(true);
      await vi.advanceTimersByTimeAsync(10000);
      expect(totalCalls).toBe(1);

      // Show tab after interval elapsed -> resumes immediately with 1 tick
      setDocumentHidden(false);
      expect(totalCalls).toBe(2);
      resolveSlow?.();
      await Promise.resolve();

      controller.abort();
      await vi.advanceTimersByTimeAsync(5000);
      expect(totalCalls).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("gates HostLayout feed query on lobby route + xl viewport and gates AccountView tab queries", async () => {
    const requestedUrls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        requestedUrls.push(url);
        if (url.includes("/meta/source")) {
          return new Response(JSON.stringify({ license: "AGPL-3.0-only", version: "1.2.0" }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(
          JSON.stringify({ ok: true, data: [], meta: { hasMore: false, nextCursor: null } }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }),
    );
    configureDaydreamSdk({ apiBaseUrl: "https://app.example.test" });

    // 1) HostLayout on /chat with xl viewport -> NO /social/feed request
    vi.stubGlobal("matchMedia", (query: string) => ({
      matches: query === "(min-width: 80rem)",
      media: query,
      addEventListener() {},
      removeEventListener() {},
    }));
    const client1 = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const v1 = render(
      <QueryClientProvider client={client1}>
        <DaydreamHostProvider value={providerValue}>
          <MemoryRouter initialEntries={["/chat"]}>
            <HostLayout>
              <div>chat</div>
            </HostLayout>
          </MemoryRouter>
        </DaydreamHostProvider>
      </QueryClientProvider>,
    );
    await new Promise((r) => setTimeout(r, 30));
    expect(requestedUrls.some((u) => u.includes("/social/feed"))).toBe(false);
    v1.unmount();
    client1.clear();

    // 2) HostLayout on / with narrow viewport (< 80rem) -> NO /social/feed request
    requestedUrls.length = 0;
    vi.stubGlobal("matchMedia", () => ({
      matches: false,
      addEventListener() {},
      removeEventListener() {},
    }));
    const client2 = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const v2 = render(
      <QueryClientProvider client={client2}>
        <DaydreamHostProvider value={providerValue}>
          <MemoryRouter initialEntries={["/"]}>
            <HostLayout>
              <div>lobby</div>
            </HostLayout>
          </MemoryRouter>
        </DaydreamHostProvider>
      </QueryClientProvider>,
    );
    await new Promise((r) => setTimeout(r, 30));
    expect(requestedUrls.some((u) => u.includes("/social/feed"))).toBe(false);
    v2.unmount();
    client2.clear();

    // 3) HostLayout on / with xl viewport -> fetches /social/feed
    requestedUrls.length = 0;
    vi.stubGlobal("matchMedia", (query: string) => ({
      matches: query === "(min-width: 80rem)",
      media: query,
      addEventListener() {},
      removeEventListener() {},
    }));
    const client3 = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const v3 = render(
      <QueryClientProvider client={client3}>
        <DaydreamHostProvider value={providerValue}>
          <MemoryRouter initialEntries={["/"]}>
            <HostLayout>
              <div>lobby</div>
            </HostLayout>
          </MemoryRouter>
        </DaydreamHostProvider>
      </QueryClientProvider>,
    );
    await waitFor(() => expect(requestedUrls.some((u) => u.includes("/social/feed"))).toBe(true));
    v3.unmount();
    client3.clear();

    // 4) AccountView on default profile tab -> does NOT fetch /meta/source or /invites
    requestedUrls.length = 0;
    vi.stubGlobal("matchMedia", (query: string) => ({
      matches: query === "(min-width: 64rem)",
      media: query,
      addEventListener() {},
      removeEventListener() {},
    }));
    const client4 = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const v4 = render(
      <QueryClientProvider client={client4}>
        <DaydreamHostProvider value={providerValue}>
          <MemoryRouter initialEntries={["/account"]}>
            <AccountView onUserUpdated={() => {}} onLoggedOut={() => {}} />
          </MemoryRouter>
        </DaydreamHostProvider>
      </QueryClientProvider>,
    );
    await new Promise((r) => setTimeout(r, 30));
    expect(requestedUrls.some((u) => u.includes("/meta/source"))).toBe(false);
    expect(requestedUrls.some((u) => u.includes("/invites"))).toBe(false);

    fireEvent.click(screen.getByRole("tab", { name: "关于" }));
    await waitFor(() => expect(requestedUrls.some((u) => u.includes("/meta/source"))).toBe(true));
    v4.unmount();
    client4.clear();
  });
});

describe("PERF-P2-6: revokeChatObjectUrl releases individual preview/download URLs", () => {
  it("revokes a single preview URL without revoking the sibling thumbnail URL", async () => {
    const urls = stubObjectUrls("chat");
    try {
      const { chatObjectUrl, clearChatMedia } = await import("@daydream/sdk/host");
      const thumb = chatObjectUrl("msg-1", new Blob(["thumb"]));
      const preview = chatObjectUrl("msg-1", new Blob(["orig"]));
      revokeChatObjectUrl("msg-1", preview);
      expect(urls.revoked).toEqual([preview]);
      clearChatMedia("msg-1");
      expect(urls.revoked).toEqual([preview, thumb]);
    } finally {
      urls.restore();
    }
  });
});
