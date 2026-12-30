// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { Account } from "../../../platform/sdk/src/client";
import { notifications } from "../../../platform/sdk/src/push";
import { type AskNotice, clearSignals, invokeNotification, preferenceChanged } from "./PushBridge";

const host = vi.hoisted(() => ({ native: true, post: vi.fn(), rpc: vi.fn() }));
vi.mock("./connection", () => host);

const me = { id: "actor", name: "A", instance: "hotel", context: "current" } as Account;
const context = {
  dream: "rent",
  digest: "test",
  version: "1.0.0",
  epoch: 1,
  hostSdkVersion: "0.5.1",
  dreamCall: "ticket",
};
const when = () => Math.floor(Date.now() / 1000) + 3600;
function setup() {
  let login = false;
  const states: Record<string, Record<string, string>> = {
    bills: { instant: "DENIED", scheduled: "CONSENT_REQUIRED", remote: "CONSENT_REQUIRED" },
    rent: {
      instant: "CONSENT_REQUIRED",
      scheduled: "CONSENT_REQUIRED",
      remote: "CONSENT_REQUIRED",
    },
  };
  const deliveries: Record<string, unknown>[] = [];
  const ask = vi.fn<AskNotice>(async () => "once");
  host.rpc.mockImplementation(async (op: string, value: Record<string, string>) => {
    if (op === "me")
      return { ...me, loginChoices: { localAllowed: login ? ["notifications"] : [] } };
    expect(op).toBe("notifications");
    const state = states[value.category ?? ""] ?? {};
    if (value.op === "status") return { ...state };
    if (value.op === "settings")
      return {
        items: Object.entries(states).map(([id, state]) => ({
          category: { id, label: id },
          state,
        })),
      };
    if (value.op === "consent") {
      expect(value.dreamCall).toBe("ticket");
      if (value.decision === "deny" || value.decision === "always") {
        state[value.kind ?? ""] = value.decision === "deny" ? "DENIED" : "AUTHORIZED";
        return { authorized: value.decision !== "deny" };
      }
      return { authorized: true, receipt: "one-use" };
    }
    if (value.op === "send") {
      deliveries.push(value);
      return { authorized: true, request: value.request };
    }
    throw Error("UNEXPECTED_CALL");
  });
  host.post.mockImplementation(async (_path: string, data: Record<string, unknown>) => {
    if (data.op === "status")
      return {
        automaticDevice: login,
        instant: "AUTHORIZED",
        scheduled: "AUTHORIZED",
      };
    deliveries.push(data);
    return { scheduled: true };
  });
  return {
    ask,
    states,
    deliveries,
    login: () => {
      login = true;
    },
    call: (call: ReturnType<typeof notifications.send>, current?: () => boolean) =>
      invokeNotification(me, "测试", context, "main", call, ask, current),
  };
}
beforeEach(() => {
  host.native = true;
  vi.clearAllMocks();
});
afterEach(() => {
  clearSignals();
  vi.unstubAllGlobals();
});

it("binds one consent to one plan and asks on the next plan", async () => {
  const { call, ask, deliveries } = setup();
  const at = when();
  await call(notifications.schedule("rent", at));
  await call(notifications.schedule("rent", at + 60));
  expect(ask).toHaveBeenCalledTimes(2);
  expect(ask.mock.calls[0]?.[0]).toEqual({ label: "rent", kind: "scheduled", at });
  expect(deliveries[0]).toMatchObject({
    op: "scheduled",
    category: "rent",
    at,
    decision: "once",
    receipt: "one-use",
    dreamCall: "ticket",
  });
  expect(deliveries[1]?.request).not.toBe(deliveries[0]?.request);
  const decision = host.rpc.mock.calls.find(([, data]) => data?.op === "consent")?.[1];
  expect(decision.request).toBe(deliveries[0]?.request);
  expect(decision.at).toBe(at);
});
it("allows a single category and mode long term and never overrides a refusal", async () => {
  const { call, ask, deliveries, login } = setup();
  ask.mockResolvedValueOnce("always").mockResolvedValueOnce("deny");
  await call(notifications.schedule("rent", when()));
  await call(notifications.schedule("rent", when()));
  await expect(call(notifications.schedule("bills", when()))).rejects.toThrow(
    "NOTIFICATION_DENIED",
  );
  expect(ask).toHaveBeenCalledTimes(2);
  login();
  await expect(call(notifications.schedule("bills", when()))).rejects.toThrow(
    "NOTIFICATION_DENIED",
  );
  await expect(call(notifications.send("bills"))).rejects.toThrow("NOTIFICATION_DENIED");
  expect(await call(notifications.status("rent"))).toEqual({
    instant: "AUTHORIZED",
    scheduled: "AUTHORIZED",
    remote: "CONSENT_REQUIRED",
  });
  await call(notifications.send("rent"));
  expect(deliveries).toHaveLength(3);
  expect(deliveries[2]).toMatchObject({ decision: "login", kind: "instant" });
  await expect(call(notifications.send("rent", "member"))).rejects.toThrow("NOTIFICATION_DENIED");
  expect(deliveries).toHaveLength(3);
});
it("rejects recurring requests and drops an approval after the requesting view closes", async () => {
  const { call, ask, deliveries } = setup();
  const invalid = notifications.schedule("rent", when());
  invalid.input.interval = 60;
  await expect(call(invalid)).rejects.toThrow("INVALID_NOTIFICATION");
  let visible = true;
  ask.mockImplementationOnce(async () => {
    visible = false;
    return "once";
  });
  await expect(call(notifications.send("rent"), () => visible)).rejects.toThrow("SESSION_CLOSED");
  expect(deliveries).toHaveLength(0);
});
it("never turns browser timers into system schedules and clears only scoped browser alerts", async () => {
  host.native = false;
  const closed: number[] = [];
  let next = 0;
  vi.stubGlobal(
    "Notification",
    class {
      static permission = "granted";
      id = ++next;
      close() {
        closed.push(this.id);
      }
    },
  );
  const { call, states, deliveries } = setup();
  states.bills = { instant: "AUTHORIZED" };
  await expect(call(notifications.schedule("rent", when()))).rejects.toThrow("DEVICE_UNSUPPORTED");
  await call(notifications.send("rent"));
  await call(notifications.send("bills"));
  expect(deliveries).toHaveLength(2);
  preferenceChanged({
    dream: "rent",
    category: "bills",
    kinds: ["instant"],
    owner: "different-account",
  });
  expect(closed).toEqual([]);
  preferenceChanged({ dream: "rent", category: "bills", kinds: ["scheduled"] });
  expect(closed).toEqual([]);
  preferenceChanged({ dream: "rent", category: "bills", kinds: ["instant"] });
  expect(closed).toEqual([2]);
  clearSignals();
  expect(closed).toEqual([2, 1]);
});

it("requests browser permission inside an explicit approval and never treats preapproval as an OS grant", async () => {
  host.native = false;
  let permission = "default";
  const requestPermission = vi.fn(async () => {
    permission = "granted";
    return permission;
  });
  vi.stubGlobal(
    "Notification",
    class {
      static get permission() {
        return permission;
      }
      static requestPermission = requestPermission;
      close() {}
    },
  );
  const { call, ask, login, deliveries } = setup();
  ask.mockImplementationOnce(async (request) => {
    expect(request.systemOnly).toBe(false);
    await request.requestSystem?.();
    return "once";
  });
  await call(notifications.send("rent"));
  expect(requestPermission).toHaveBeenCalledTimes(1);
  expect(deliveries[0]).toMatchObject({ kind: "instant", decision: "once" });
  permission = "default";
  login();
  ask.mockImplementationOnce(async (request) => {
    expect(request.systemOnly).toBe(true);
    await request.requestSystem?.();
    return "system";
  });
  await call(notifications.send("rent"));
  expect(requestPermission).toHaveBeenCalledTimes(2);
  expect(deliveries[1]).toMatchObject({ kind: "instant", decision: "login" });
  permission = "denied";
  await expect(call(notifications.send("rent"))).rejects.toThrow("SYSTEM_PERMISSION_REQUIRED");
  expect(deliveries).toHaveLength(2);
});

it("discards late browser responses after category or login withdrawal and preserves independent grants", async () => {
  host.native = false;
  let displayed = 0;
  vi.stubGlobal(
    "Notification",
    class {
      static permission = "granted";
      constructor() {
        displayed++;
      }
      close() {}
    },
  );
  const { call, states, login } = setup();
  const original = host.rpc.getMockImplementation();
  if (!original) throw Error("missing fixture");
  let revoke = () => preferenceChanged({ dream: "rent", category: "rent", kinds: ["instant"] });
  host.rpc.mockImplementation(async (op: string, body: Record<string, string>) => {
    const result = await original(op, body);
    if (body?.op === "send") revoke();
    return result;
  });
  await expect(call(notifications.send("rent"))).rejects.toThrow("OPERATION_DENIED");
  states.bills = { instant: "AUTHORIZED" };
  await call(notifications.send("bills"));
  expect(displayed).toBe(1);
  login();
  revoke = () => clearSignals(undefined, true);
  await expect(call(notifications.send("rent"))).rejects.toThrow("OPERATION_DENIED");
  await call(notifications.send("bills"));
  expect(displayed).toBe(2);
});
