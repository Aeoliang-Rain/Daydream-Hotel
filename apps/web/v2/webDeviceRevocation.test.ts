import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { type Account, acceptWebContext, signedOut } from "../../../platform/sdk/src/client";
import { announceDeviceWithdrawals, watchDeviceWithdrawals } from "./webDeviceRevocation";

const channels: Link[] = [];
class Link {
  constructor(readonly name: string) {
    channels.push(this);
  }
  postMessage = vi.fn();
  close = vi.fn();
  onmessage?: (event: { data: unknown }) => void;
  receive(data: unknown) {
    // Model an event already queued before close() or an account switch.
    this.onmessage?.({ data });
  }
}

function account() {
  const choices = {
    device: true,
    cloudPrivacy: false,
    localPrivacy: false,
    localAllowed: ["foregroundCamera", "continuousLocation"],
    localDenied: [] as string[],
  };
  const me: Account = {
    id: crypto.randomUUID(),
    instance: crypto.randomUUID(),
    context: crypto.randomUUID(),
    product: "traveler",
    name: "测试旅者",
    revision: 1,
    version: "1",
    channel: "stable",
    favorites: [],
    loginChoices: choices,
  };
  return { me, choices };
}

function login() {
  const { me, choices } = account();
  acceptWebContext(me.context);
  const revoked = vi.fn();
  window.addEventListener("hotel-device-revoked", revoked);
  const stop = watchDeviceWithdrawals(me)!;
  const channel = channels.at(-1)!;
  return { me, choices, channel, stop, revoked };
}

beforeEach(() => {
  vi.stubGlobal("window", new EventTarget());
  vi.stubGlobal("BroadcastChannel", Link);
});
afterEach(() => {
  signedOut();
  channels.length = 0;
  vi.unstubAllGlobals();
});

it("sends only matching device withdrawals confirmed by the same account and login", () => {
  const { me, choices, channel, stop, revoked } = login();
  const reviewed = {
    ...choices,
    localAllowed: ["continuousLocation"],
    localDenied: ["foregroundCamera", "notifications", "continuousLocation"],
  };
  const confirmed = { ...me, loginChoices: reviewed };
  const items = [
    "all",
    "device",
    "foregroundCamera",
    "continuousLocation",
    "notifications",
    "clipboardWrite",
  ];
  try {
    for (const other of [
      { ...confirmed, id: crypto.randomUUID() },
      { ...confirmed, instance: crypto.randomUUID() },
      { ...confirmed, context: crypto.randomUUID() },
      { ...confirmed, product: "admin" as const },
      me,
    ])
      announceDeviceWithdrawals(other, items);
    expect(channel.postMessage).not.toHaveBeenCalled();
    announceDeviceWithdrawals(confirmed, items);
    const notice = { revoked: ["foregroundCamera"] };
    expect(channel.postMessage).toHaveBeenCalledExactlyOnceWith(notice);
    expect(revoked).not.toHaveBeenCalled();
    channel.receive({ revoked: ["all", "device", "notifications"] });
    channel.receive({ localAllowed: ["foregroundCamera"] });
    channel.receive({ revoked: "device" });
    expect(revoked).not.toHaveBeenCalled();
    channel.receive(notice);
    expect(revoked).toHaveBeenCalledOnce();
    expect(revoked.mock.calls[0]?.[0].detail).toEqual(notice);
    expect(choices.localAllowed).toEqual(["foregroundCamera", "continuousLocation"]);
    expect(channel.postMessage).toHaveBeenCalledOnce();
  } finally {
    stop();
  }
});

it("ignores delayed deliveries after switching, cleanup, or signing back into the same account", () => {
  const first = login();
  const notice = { revoked: ["continuousLocation"] };
  signedOut();
  const again = { ...first.me, context: crypto.randomUUID() };
  acceptWebContext(again.context);
  first.channel.receive(notice);
  expect(first.revoked).not.toHaveBeenCalled();
  const stop = watchDeviceWithdrawals(again)!;
  const current = channels.at(-1)!;
  expect(current.name).not.toBe(first.channel.name);
  first.stop();
  first.channel.receive(notice);
  expect(first.revoked).not.toHaveBeenCalled();
  current.receive(notice);
  expect(first.revoked).toHaveBeenCalledOnce();
  stop();
  current.receive(notice);
  expect(first.revoked).toHaveBeenCalledOnce();
  expect(current.close).toHaveBeenCalledOnce();
});

it("delivers a withdrawal over BroadcastChannel to a second authenticated frontend", async () => {
  vi.unstubAllGlobals();
  vi.stubGlobal("window", new EventTarget());
  const { me, choices } = account();
  acceptWebContext(me.context);
  const stop = watchDeviceWithdrawals(me)!;
  // Separate module instances emulate two tabs with their own SDK generations.
  vi.resetModules();
  const sdk = await import("../../../platform/sdk/src/client");
  const peer = await import("./webDeviceRevocation");
  sdk.acceptWebContext(me.context);
  const closePeer = peer.watchDeviceWithdrawals(structuredClone(me))!;
  try {
    const delivered = new Promise<unknown>((resolve) =>
      window.addEventListener(
        "hotel-device-revoked",
        (event) => resolve((event as CustomEvent).detail),
        { once: true },
      ),
    );
    const reviewed = {
      ...choices,
      localAllowed: ["foregroundCamera"],
      localDenied: ["continuousLocation"],
    };
    announceDeviceWithdrawals({ ...me, loginChoices: reviewed }, ["continuousLocation"]);
    expect(await delivered).toEqual({ revoked: ["continuousLocation"] });
  } finally {
    closePeer();
    sdk.signedOut();
    stop();
  }
});
