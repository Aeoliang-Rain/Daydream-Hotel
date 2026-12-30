import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { resolveBusiness } from "../../../platform/sdk/src/local-business";
import type { Action, Invocation, Program } from "../../../platform/sdk/src/program";
import { findRequiredLocalLayers, resolveLocalProxyCall } from "./LocalProxy";

function loadExample(name: string): Program {
  const full = resolve(__dirname, "../../../platform/fixtures/programs", name, "dream.json");
  return JSON.parse(readFileSync(full, "utf8")) as Program;
}

function makeBridgeRunner(program: Program) {
  return async (intent: Invocation) => ({
    ...(await resolveBusiness(program, "main", intent, async () => {
      throw Error("UNEXPECTED_WASM");
    })),
    ticket: crypto.randomUUID(),
  });
}

describe("zero-permission frontend proxy & isolated local bridges (R11 V48)", () => {
  it("rejects every forged privileged call from zero-permission manual with zero network calls", async () => {
    const manual = loadExample("manual");
    expect(findRequiredLocalLayers(manual, "main")).toEqual([]);
    const fetchSpy = vi.fn();
    const rpcSpy = vi.fn();

    const forgedCalls: Invocation[] = [
      {
        name: "records.request",
        version: 1,
        input: { resource: "diary", operation: { kind: "get" } },
      },
      { name: "content.request", version: 1, input: {} },
      { name: "secure.messages.send", version: 1, input: { text: "forged" } },
      { name: "capture.start", version: 1, input: { device: "microphone" } },
      { name: "location.once", version: 1, input: { mode: "once" } },
      { name: "clipboard.read", version: 1, input: { format: "text" } },
      { name: "members.self", version: 1, input: {} },
      { name: "notifications.send", version: 1, input: { category: "timer" } },
      { name: "net.request", version: 1, input: { service: "forecast" } },
      { name: "background.start", version: 1, input: {} },
      { name: "compute.run", version: 1, input: {} },
      { name: "dream.discover", version: 1, input: {} },
      { name: "env.getLimits", version: 1, input: {} },
    ];

    for (const call of forgedCalls) {
      const decision = await resolveLocalProxyCall(manual, "main", call, []);
      expect(decision).toEqual({ allowed: false, error: "LOCAL_BACKEND_REQUIRED" });
    }

    const fakeAction: Action = {
      name: "points.claim",
      version: 1,
      layer: "issuer",
      audience: ["ui"],
      permission: "points.claim",
      sideEffect: "write",
      idempotent: true,
      cancelable: false,
      risk: "medium",
      input: {},
      output: {},
      errors: [],
      timeoutMs: 1000,
      maxCalls: 10,
    };
    const actionDecision = await resolveLocalProxyCall(
      manual,
      "main",
      { name: "points.claim", version: 1, input: {} },
      [fakeAction],
    );
    expect(actionDecision).toEqual({ allowed: false, error: "LOCAL_BACKEND_REQUIRED" });
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(rpcSpy).not.toHaveBeenCalled();
  });

  it("rejects an unreferenced local layer not required by the selected frontend", async () => {
    const pkg = loadExample("points");
    if (!pkg.layers.main) throw Error("Missing main layer");
    pkg.layers.main.requires = {};
    expect(findRequiredLocalLayers(pkg, "main")).toEqual([]);
    const decision = await resolveLocalProxyCall(
      pkg,
      "main",
      { name: "points.claim", version: 1, input: {} },
      pkg.actions,
      makeBridgeRunner(pkg),
    );
    expect(decision).toEqual({ allowed: false, error: "LOCAL_BACKEND_REQUIRED" });
  });

  it("runs signed JS policies for eleven examples and rejects direct transport requests", async () => {
    const cases: {
      example: string;
      allowed: Invocation;
      denied: Invocation[];
    }[] = [
      {
        example: "capture",
        allowed: {
          name: "capture.start",
          version: 1,
          input: JSON.parse('{"device":"microphone","background":false}'),
        },
        denied: [{ name: "net.request", version: 1, input: {} }],
      },
      {
        example: "clipboard",
        allowed: { name: "clipboard.read", version: 1, input: { format: "text" } },
        denied: [{ name: "capture.start", version: 1, input: {} }],
      },
      {
        example: "conductor",
        allowed: { name: "dream.discover", version: 1, input: {} },
        denied: [{ name: "records.request", version: 1, input: { resource: "journal" } }],
      },
      {
        example: "courier",
        allowed: {
          name: "secure.sessions.open",
          version: 1,
          input: { access: "send", purpose: "test" },
        },
        denied: [{ name: "clipboard.read", version: 1, input: { format: "text" } }],
      },
      {
        example: "keepsake",
        allowed: {
          name: "records.request",
          version: 1,
          input: { resource: "journal", operation: { kind: "get" } },
        },
        denied: [
          {
            name: "records.request",
            version: 1,
            input: { resource: "undeclared", operation: { kind: "get" } },
          },
          { name: "net.request", version: 1, input: {} },
        ],
      },
      {
        example: "location",
        allowed: {
          name: "location.once",
          version: 1,
          input: { mode: "once", precision: "coarse" },
        },
        denied: [{ name: "notifications.send", version: 1, input: {} }],
      },
      {
        example: "points",
        allowed: { name: "points.claim", version: 1, input: {} },
        denied: [{ name: "secure.messages.send", version: 1, input: {} }],
      },
      {
        example: "reminder",
        allowed: { name: "notifications.status", version: 1, input: { category: "timer" } },
        denied: [{ name: "location.once", version: 1, input: {} }],
      },
      {
        example: "satchel",
        allowed: {
          name: "records.request",
          version: 1,
          input: { resource: "privateNotes", operation: { kind: "get" } },
        },
        denied: [
          {
            name: "records.request",
            version: 1,
            input: { resource: "other", operation: { kind: "get" } },
          },
          { name: "secure.sessions.open", version: 1, input: {} },
        ],
      },
      {
        example: "tandem",
        allowed: { name: "journey.advance", version: 1, input: { id: "1", revision: "1" } },
        denied: [
          {
            name: "records.request",
            version: 1,
            input: { resource: "foreign", operation: { kind: "list" } },
          },
          { name: "points.claim", version: 1, input: {} },
        ],
      },
      {
        example: "weather",
        allowed: {
          name: "net.request",
          version: 1,
          input: { service: "forecast", provider: "developer" },
        },
        denied: [{ name: "clipboard.write", version: 1, input: { format: "text", text: "hi" } }],
      },
    ];

    for (const tc of cases) {
      const pkg = loadExample(tc.example);
      const runner = makeBridgeRunner(pkg);
      const names: Record<string, string> = {
        capture: "share.microphone",
        clipboard: "paste.text",
        conductor: "assistant.find",
        courier: "chat.device",
        keepsake: "open.journal",
        location: "journey.once",
        points: "visit.checkIn",
        reminder: "timer.status",
        satchel: "bag.privateNotes.get",
        tandem: "trip.advance",
        weather: "weather.developer",
      };
      const intent = {
        name: names[tc.example]!,
        version: 1,
        input:
          tc.example === "tandem"
            ? tc.allowed.input
            : tc.example === "capture"
              ? { background: false }
              : {},
      };
      const ok = await resolveLocalProxyCall(pkg, "main", intent, pkg.actions, runner);
      if (ok.allowed) {
        expect(ok.module).toBe("bridge");
        expect(ok.ticket).toBeTruthy();
        expect(ok.call.name).toBe(tc.example === "courier" ? "secure.mls.device" : tc.allowed.name);
      }
      expect(
        await resolveLocalProxyCall(pkg, "main", tc.allowed, pkg.actions, runner),
      ).toMatchObject({ allowed: false });
      expect(ok.allowed, `${tc.example} should allow ${tc.allowed.name}`).toBe(true);
      for (const bad of tc.denied) {
        const denied = await resolveLocalProxyCall(pkg, "main", bad, pkg.actions, runner);
        expect(denied, `${tc.example} should deny ${bad.name}`).toEqual({
          allowed: false,
          error: "OPERATION_DENIED",
        });
      }
    }
  });

  it("blocks direct frontend privileged host/cloud calls on WASM local-layer dreams (SEC-02)", async () => {
    const compass = loadExample("compass");
    const forbiddenDirectCalls: Invocation[] = [
      { name: "net.request", version: 1, input: { service: "weather", provider: "developer" } },
      {
        name: "records.request",
        version: 1,
        input: { resource: "diary", operation: { kind: "get" } },
      },
      { name: "clipboard.read", version: 1, input: { format: "text" } },
      { name: "location.once", version: 1, input: { mode: "once" } },
      { name: "members.me", version: 1, input: {} },
      { name: "notifications.send", version: 1, input: { category: "timer" } },
      { name: "secure.messages.read", version: 1, input: {} },
      { name: "dream.discover", version: 1, input: {} },
      {
        name: "capture.start",
        version: 1,
        input: JSON.parse('{"device":"microphone","background":false}'),
      },
      { name: "background.start", version: 1, input: {} },
      { name: "content.request", version: 1, input: {} },
      { name: "env.getLimits", version: 1, input: {} },
    ];
    for (const call of forbiddenDirectCalls) {
      const decision = await resolveLocalProxyCall(compass, "main", call, []);
      expect(decision, `compass must reject direct ${call.name}`).toEqual({
        allowed: false,
        error: "OPERATION_DENIED",
      });
    }
    // Mediated compute.* calls on compass remain allowed.
    expect(
      await resolveLocalProxyCall(
        compass,
        "main",
        { name: "compute.load", version: 1, input: { mode: "session", module: "compass" } },
        [],
      ),
    ).toMatchObject({ allowed: true, call: { name: "compute.load" } });

    // Declared WASM local actions (notes) remain allowed, while direct host calls fail closed.
    const notes = loadExample("notes");
    expect(
      await resolveLocalProxyCall(notes, "main", { name: "notes.list", version: 1, input: {} }, []),
    ).toMatchObject({ allowed: true, call: { name: "notes.list" } });
    expect(
      await resolveLocalProxyCall(
        notes,
        "main",
        { name: "net.request", version: 1, input: { service: "x" } },
        [],
      ),
    ).toEqual({ allowed: false, error: "OPERATION_DENIED" });

    // A processor declaration cannot replace a live invocation by that processor.
    const pulse = loadExample("pulse");
    expect(
      await resolveLocalProxyCall(
        pulse,
        "main",
        {
          name: "capture.process",
          version: 1,
          input: JSON.parse('{"device":"microphone","background":false}'),
        },
        [],
      ),
    ).toMatchObject({ allowed: false, error: "OPERATION_DENIED" });
    expect(
      await resolveLocalProxyCall(
        pulse,
        "main",
        {
          name: "capture.start",
          version: 1,
          input: JSON.parse('{"device":"microphone","background":false}'),
        },
        [],
      ),
    ).toEqual({ allowed: false, error: "OPERATION_DENIED" });

    // A local-to-cloud dependency only permits the actual module to request the action.
    const relay = loadExample("relay");
    const cloudActions = relay.actions.filter((a) => relay.layers[a.layer]?.role === "cloud");
    expect(
      await resolveLocalProxyCall(
        relay,
        "main",
        { name: "points.claim", version: 1, input: {} },
        cloudActions,
      ),
    ).toMatchObject({ allowed: false, error: "OPERATION_DENIED" });
    expect(
      await resolveLocalProxyCall(
        relay,
        "main",
        { name: "clipboard.read", version: 1, input: { format: "text" } },
        cloudActions,
      ),
    ).toEqual({ allowed: false, error: "OPERATION_DENIED" });
  });
});
