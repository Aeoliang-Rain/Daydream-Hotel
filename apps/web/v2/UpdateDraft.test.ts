import { expect, it, vi } from "vitest";
import type { Listing } from "../../../platform/sdk/src/client";
import { confirmTerms, restartWithDraft } from "./UpdateDraft";

function setup() {
  const host = {
    live: vi.fn(() => true),
    input: vi.fn<() => string | undefined>(),
    renew: vi.fn(async (_draft?: string) => {}),
    failed: vi.fn(),
  };
  let finish!: (text: string) => void;
  const draft = new Promise<string>((resolve) => {
    finish = resolve;
  });
  return { ...host, draft, finish, open: restartWithDraft(host) };
}

it("coalesces manual restart and deadline while receiving the final draft", async () => {
  const h = setup();
  const first = h.open(h.draft);
  await h.open(h.draft);
  expect(h.renew).not.toHaveBeenCalled();
  h.finish("旅途草稿");
  await first;
  await h.open(h.draft);
  expect(h.renew).toHaveBeenCalledExactlyOnceWith("旅途草稿");
});

it("does not reopen a revoked or closed dream after the draft arrives", async () => {
  const h = setup();
  const waiting = h.open(h.draft);
  h.live.mockReturnValue(false);
  h.finish("属于旧账号");
  await waiting;
  expect(h.renew).not.toHaveBeenCalled();
});

it("retains the draft on a failed refresh and retries only when requested", async () => {
  const h = setup();
  h.renew.mockRejectedValueOnce(Error("DENIED"));
  h.finish("pending");
  await h.open(h.draft);
  expect(h.failed).toHaveBeenCalledOnce();
  expect(h.renew).toHaveBeenCalledExactlyOnceWith("pending");
  await h.open(h.draft);
  expect(h.renew).toHaveBeenNthCalledWith(2, "pending");
});

it("keeps local input when the bounded receive fails", async () => {
  const h = setup();
  h.input.mockReturnValue("手写便签");
  await h.open(Promise.reject(Error("EXECUTION_TIMEOUT")));
  expect(h.renew).toHaveBeenCalledExactlyOnceWith("手写便签");
});

it("requires an explicit acceptance scoped to this hotel, UUID and exact package", async () => {
  const entry = { id: "trip", digest: "a".repeat(64), version: "1.0.0" } as Listing;
  const snapshot = { scope: [entry.id, entry.digest].join("@"), instance: "first" };
  const read = vi.fn().mockResolvedValue({ snapshot, state: { accepted: true } });
  expect(await confirmTerms(entry, read, "first")).toBe(true);
  expect(read).toHaveBeenCalledExactlyOnceWith("legalRead", {
    dream: entry.id,
    digest: entry.digest,
  });
  await expect(confirmTerms(entry, read, "another")).rejects.toThrow("DREAM_TERMS_REQUIRED");
  await expect(confirmTerms({ ...entry, digest: "b".repeat(64) }, read, "first")).rejects.toThrow(
    "DREAM_TERMS_REQUIRED",
  );
  await expect(confirmTerms({ ...entry, id: "copy" }, read, "first")).rejects.toThrow(
    "DREAM_TERMS_REQUIRED",
  );
  read.mockResolvedValueOnce({ snapshot, state: { accepted: "yes" } });
  await expect(confirmTerms(entry, read, "first")).rejects.toThrow("DREAM_TERMS_REQUIRED");
  read.mockResolvedValueOnce({ snapshot, state: { accepted: false } });
  expect(await confirmTerms(entry, read, "first")).toBe(false);
  expect(read.mock.calls.every(([command]) => command === "legalRead")).toBe(true);
});
