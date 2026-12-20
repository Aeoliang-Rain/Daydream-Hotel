import { afterEach, expect, it, vi } from "vitest";
import { dreamMembers, validMembers } from "../../../platform/sdk/src/members";
import { memberCall } from "./MemberPicker";
import { rpc } from "./connection";

vi.mock("@fluentui/react-components", () => ({}));
vi.mock("./connection", () => ({ rpc: vi.fn() }));
const ctx = { dream: "abc", epoch: 8 };
const calls = vi.mocked(rpc);
afterEach(() => vi.resetAllMocks());

it("allows declarations only on one signed UI layer", () => {
  const row = { layer: "front", select: true, directory: false };
  const layers = { front: { role: "frontend" }, worker: { role: "local" } };
  expect(validMembers({ layers, members: [row] })).toBe(true);
  expect(validMembers({ layers, members: [row, row] })).toBe(false);
  expect(validMembers({ layers, members: [{ ...row, layer: "worker" }] })).toBe(false);
  expect(validMembers({ layers, members: [{ ...row, select: false }] })).toBe(false);
});

it("rejects scripted picks and guest-supplied selections", async () => {
  const ask = vi.fn();
  for (const input of [{}, { member: "candidate" }, { code: "hidden" }, { source: "other" }]) {
    await expect(
      memberCall(
        ctx,
        "front",
        { ...dreamMembers.pick(), input },
        !!Object.keys(input).length,
        ask,
        () => true,
      ),
    ).rejects.toThrow();
  }
  expect(ask).not.toHaveBeenCalled();
  expect(calls).not.toHaveBeenCalled();
});
it("does not pass the host list through cancellation; the confirmed alias is rechecked", async () => {
  calls.mockResolvedValueOnce({ result: { items: [{ member: "a" }, { member: "b" }] } });
  expect(
    await memberCall(
      ctx,
      "front",
      dreamMembers.pick(),
      true,
      async (list) => {
        expect((await list()).items.length).toBe(2);
        return null;
      },
      () => true,
    ),
  ).toBeNull();
  calls.mockResolvedValueOnce({ result: { member: "a" } });
  expect(
    await memberCall(
      ctx,
      "front",
      dreamMembers.pick(),
      true,
      async () => ({ member: "a" }),
      () => true,
    ),
  ).toEqual({ member: "a" });
  expect(calls).toHaveBeenLastCalledWith("check", {
    ...ctx,
    memberProbe: { source: "front", op: "choose", member: "a" },
  });
});
it("drops a pick when the foreground session has changed", async () => {
  let live = true;
  await expect(
    memberCall(
      ctx,
      "front",
      dreamMembers.pick(),
      true,
      async () => {
        live = false;
        return { member: "a" };
      },
      () => live,
    ),
  ).rejects.toThrow("MEMBER_UNAVAILABLE");
  expect(calls).not.toHaveBeenCalled();
});
