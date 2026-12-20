import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Account } from "../../../platform/sdk/src/client";
import { peers } from "../../../platform/sdk/src/peer";
import { peerBridge, receiveVisits } from "./PeerBridge";

const { rpc } = vi.hoisted(() => ({ rpc: vi.fn() }));
vi.mock("./connection", () => ({ rpc }));
const me = { instance: "hotel", id: "user", context: "browser" } as Account;
const ctx = {
  dream: "from",
  layer: "main",
  digest: "c",
  epoch: 2,
  version: "0.1.0",
  hostSdkVersion: "0.5.0",
};
const spec = { name: "report.show", kind: "route", layer: "main", version: 1, timeoutMs: 500 };
const to = { dream: "report", digest: "d", epoch: 2 };
const file = vi.fn();
const open = vi.fn();
const call = peerBridge(me, ctx, [spec.name], open, file, () => true);
describe("dream-to-dream access is limited to typed grants", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    rpc.mockImplementation(async (cmd, d) => {
      expect(cmd).toBe("peer");
      expect(d.from).toEqual(ctx);
      if (d.op === "choices") return { ids: ["deleted", "live"] };
      if (d.id !== "live") throw Error("DELEGATION_EXPIRED");
      if (d.op === "discover")
        return {
          id: d.id,
          target: to.dream,
          digest: to.digest,
          epoch: to.epoch,
          spec,
          preferred: true,
        };
      if (d.op === "invoke") return { ticket: "ticket" };
      if (d.op === "finish" && d.ticket === "ticket") return { value: d.value };
      throw Error("DENIED");
    });
  });
  it("omits stale targets, never exposes policy probes or credentials", async () => {
    await expect(call(peers.discover({ target: to.dream }))).resolves.toEqual({
      choices: [{ id: "live", target: to.dream, preferred: true, spec }],
    });
    await expect(call(peers.discover({ name: "music.export" }))).rejects.toThrow("INVALID_INPUT");
    expect(open).not.toHaveBeenCalled();
  });
  it("denies control, screenshot, arbitrary data, forged provenance and files on routes", async () => {
    for (const name of [
      "dream.screenshot",
      "dream.control",
      "dream.tables",
      "dream.approve",
      "dream.file",
    ]) {
      await expect(call({ name, version: 1, input: { id: "live" } })).rejects.toThrow(
        "OPERATION_DENIED",
      );
    }
    await expect(
      call({ ...peers.invoke("live", {}), input: { id: "live", from: "other", input: {} } }),
    ).rejects.toThrow("OPERATION_DENIED");
    expect(open).not.toHaveBeenCalled();
    expect(file).not.toHaveBeenCalled();
  });
  it("uses the original host, account and generation for routing, then verifies the reply", async () => {
    const input = { topic: "June" };
    const wrong = vi.fn();
    const end = receiveVisits({ ...me, id: "other" }, to, "main", wrong);
    const stop = receiveVisits(me, to, "main", async (visit, timeout, validate) => {
      expect(visit).toEqual({ source: ctx.dream, name: spec.name, version: 1, input });
      expect(timeout).toBe(spec.timeoutMs);
      await validate({ page: "summary" });
    });
    try {
      await expect(call(peers.invoke("live", input))).resolves.toEqual({
        value: { page: "summary" },
      });
      expect(wrong).not.toHaveBeenCalled();
      expect(open).toHaveBeenCalledWith(to);
    } finally {
      end();
      stop();
    }
  });
  it("fails closed if the initiating surface disappears", async () => {
    let live = true;
    const send = peerBridge(
      me,
      ctx,
      [spec.name],
      async () => {
        live = false;
      },
      file,
      () => live,
    );
    await expect(send(peers.invoke("live", {}))).rejects.toThrow("CLOSED");
    expect(rpc.mock.calls.map((c) => c[1].op)).toEqual(["discover", "invoke"]);
  });
});
