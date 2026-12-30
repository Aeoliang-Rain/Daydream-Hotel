import { afterEach, expect, it, vi } from "vitest";
import { location } from "../../../../platform/sdk/src/location";
import type { Invocation, Program, Resource } from "../../../../platform/sdk/src/program";
import { deviceGrant } from "../DeviceGrant";
import { locationBridge } from "../LocationBridge";
import type { Prompt } from "./confirmation";
import type { Engine } from "./engine";
import { ReadPermissions } from "./objects";
import type { Dict, Profile } from "./shared";
import { Tickets } from "./tickets";
import type { Vault } from "./vault";

const source = "main";
const program = {
  layers: {
    main: { role: "frontend", requires: { bridge: 1 }, label: "标准版", sha256: "front-a" },
    large: { role: "frontend", requires: { bridge: 1 }, label: "大字版", sha256: "front-b" },
    other: { role: "frontend", requires: {} },
    bridge: { role: "local", interface: 1, sha256: "module-a" },
  },
  location: [
    { layer: source, modes: ["foreground"], precision: ["coarse"], purpose: "显示附近的公共车站" },
  ],
} as unknown as Program;
function account(...localAllowed: string[]): Profile {
  return {
    name: "旅者",
    id: crypto.randomUUID(),
    instance: crypto.randomUUID(),
    context: crypto.randomUUID(),
    version: "1",
    revision: 1,
    channel: "stable",
    product: "traveler",
    favorites: [],
    webCapabilities: ["dreams", "location", "camera", "clipboard", "privacy"],
    loginChoices: {
      cloudPrivacy: false,
      localPrivacy: false,
      device: false,
      localAllowed,
      localDenied: [],
    },
  };
}
function withdraw(profile: Profile, permission: string) {
  const choices = profile.loginChoices!;
  choices.localAllowed = choices.localAllowed?.filter((key) => key !== permission);
  choices.localDenied = [permission];
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function devices(...granted: string[]) {
  const profile = account(...granted);
  const close = vi.fn();
  const tickets = new Tickets({ program } as Engine, profile, close, () => true);
  const start = (call: Invocation) =>
    tickets.service(crypto.randomUUID(), { module: "bridge", call });
  const check = (fields: Dict) =>
    tickets.authorize(
      "check",
      { validationOnly: true, ...fields },
      source,
      new AbortController().signal,
      () => {},
    );
  return {
    start,
    check,
    tickets,
    close,
    revoke(permission: string) {
      tickets.withdraw([permission]);
      withdraw(profile, permission);
    },
  };
}

it("stops preapproved location and asks before a new watch without overriding a denial", async () => {
  vi.useFakeTimers();
  vi.stubGlobal("window", new EventTarget());
  vi.stubGlobal("document", new EventTarget());
  const grants = devices("continuousLocation");
  const call = location.watch({ mode: "foreground", precision: "coarse", intervalMs: 1000 });
  const prompt = vi.fn(async () => {});
  const watchPosition = vi.fn(() => 1);
  const clearWatch = vi.fn();
  let allowed = true;
  const bridge = locationBridge(program, source, {
    device: () => ({ watchPosition, clearWatch }),
    async policy(probe, _signal, auth) {
      const permit = grants.check({ locationProbe: probe, ...auth });
      // A stale positive login hint must not re-enable the shortcut locally.
      const result = { allowed, automaticDevice: true, revision: "1", locationIntervalMs: 1000 };
      permit.finish({ result });
      return result;
    },
    prompt,
    foreground: () => true,
    available: () => true,
    indicator: () => () => {},
    event: async () => {},
  });
  const begin = () => bridge.invoke(call, true, grants.start(call));
  try {
    await begin();
    expect(prompt).not.toHaveBeenCalled();
    expect(watchPosition).toHaveBeenCalledOnce();
    grants.revoke("continuousLocation");
    await vi.advanceTimersByTimeAsync(6000);
    expect(clearWatch).toHaveBeenCalledOnce();

    prompt.mockRejectedValueOnce(Error("LOCATION_DECLINED"));
    await expect(begin()).rejects.toThrow("LOCATION_DECLINED");
    expect(watchPosition).toHaveBeenCalledOnce();
    await begin();
    expect(prompt).toHaveBeenCalledTimes(2);
    expect(watchPosition).toHaveBeenCalledTimes(2);

    // A late notification about the same login change cannot cancel a
    // different watch for which the traveler just gave explicit approval.
    grants.revoke("continuousLocation");
    await vi.advanceTimersByTimeAsync(6000);
    expect(clearWatch).toHaveBeenCalledOnce();
    allowed = false;
    await vi.advanceTimersByTimeAsync(6000);
    expect(clearWatch).toHaveBeenCalledTimes(2);
    await expect(begin()).rejects.toThrow("LOCATION_DENIED");
    expect(prompt).toHaveBeenCalledTimes(2);
    expect(watchPosition).toHaveBeenCalledTimes(2);
  } finally {
    bridge.dispose();
    grants.tickets.clear();
  }
});

it("cannot renew a camera stream already in flight when login permission is withdrawn", () => {
  const grants = devices("foregroundCamera", "clipboardWrite");
  const camera = { device: "camera", background: false };
  const grant = deviceGrant(grants.start({ name: "capture.start", version: 1, input: camera }));
  const frame = () => grants.check({ captureProbe: { source, ...camera }, ...grant.next() });
  const answer = () => ({ result: { allowed: true, automaticDevice: true } });
  try {
    frame().finish(answer());
    const pending = frame();
    grants.revoke("foregroundCamera");
    expect(() => pending.finish(answer())).toThrow("LOCAL_PERMISSION_DENIED");
    expect(grants.close).toHaveBeenCalledExactlyOnceWith("camera");
    expect(frame).toThrow("LOCAL_PERMISSION_DENIED");
    const fresh = answer();
    grants
      .check({
        captureProbe: { source, ...camera },
        dreamCall: grants.start({ name: "capture.start", version: 1, input: camera }),
      })
      .finish(fresh);
    expect(fresh.result).toEqual({ allowed: true, automaticDevice: false });
    const other = answer();
    grants
      .check({
        clipboardProbe: { direction: "write", source, format: "text" },
        dreamCall: grants.start({ name: "clipboard.write", version: 1, input: { format: "text" } }),
      })
      .finish(other);
    expect(other.result.automaticDevice).toBe(true);
  } finally {
    grants.tickets.clear();
  }
});

function journal(...granted: string[]) {
  const profile = account(...granted);
  let saved: unknown;
  const vault = {
    persistent: true,
    get: async () => saved,
    async update(_key: string, mutate: (value: unknown) => unknown, guard: () => void) {
      guard();
      saved = mutate(saved);
    },
  } as unknown as Vault;
  const prompt = vi.fn<Prompt>(async () => "once");
  const permissions = new ReadPermissions(vault, profile, prompt);
  const scope = {
    program,
    source,
    dream: crypto.randomUUID(),
    digest: "package-a",
    epoch: 1,
    channel: crypto.randomUUID(),
  };
  const alternate = { ...scope, source: "large", channel: crypto.randomUUID() };
  const item = {
    id: "journal",
    label: "日记",
    kind: "database",
    classification: "private",
    privacy: { purpose: "展示当天的记录", contents: ["日记正文"], revision: 1 },
  } as Resource;
  const read = (s = scope, resource = item) =>
    permissions.read(s, resource, "bridge", new AbortController().signal, () => {});
  return { profile, prompt, permissions, scope, alternate, read, item };
}

it("shares permanent consent across authorized frontends but rechecks issuer, edition and scope", async () => {
  const { prompt, permissions, scope, alternate, read, item } = journal();
  try {
    prompt.mockResolvedValueOnce("always");
    await read();
    await read(alternate);
    expect(prompt).toHaveBeenCalledOnce();
    await expect(read({ ...alternate, source: "other" })).rejects.toThrow("OPERATION_DENIED");
    const updated = structuredClone(program);
    updated.layers.bridge!.sha256 = "module-b";
    await read({ ...alternate, program: updated });
    expect(prompt).toHaveBeenLastCalledWith(
      expect.objectContaining({
        changed: true,
        source: "大字版",
        layer: "bridge",
      }),
      expect.any(AbortSignal),
    );
    await read({ ...scope, digest: "package-b" });
    await read({ ...scope, epoch: 2 });
    await read(scope, { ...item, privacy: { ...item.privacy!, revision: 2 } });
    expect(prompt).toHaveBeenCalledTimes(5);
  } finally {
    permissions.close();
  }
});

it("limits run consent to its channel and keeps it independent of login preapproval", async () => {
  const { profile, prompt, permissions, scope, alternate, read } = journal();
  try {
    prompt.mockResolvedValueOnce("run");
    await read();
    await read();
    expect(prompt).toHaveBeenCalledOnce();
    profile.loginChoices!.localAllowed = ["localPrivacyRead"];
    const inFlight = await read(alternate);
    expect(prompt).toHaveBeenCalledOnce();
    withdraw(profile, "localPrivacyRead");
    expect(inFlight).toThrow("LOCAL_PERMISSION_DENIED");
    await read();
    expect(prompt).toHaveBeenCalledOnce();
    prompt.mockRejectedValueOnce(Error("LOCAL_PRIVACY_CANCELLED"));
    await expect(read(alternate)).rejects.toThrow("LOCAL_PRIVACY_CANCELLED");
    await read(alternate);
    expect(prompt).toHaveBeenCalledTimes(3);
    permissions.end(scope.channel);
    await read();
    expect(prompt).toHaveBeenCalledTimes(4);
  } finally {
    permissions.close();
  }
});
