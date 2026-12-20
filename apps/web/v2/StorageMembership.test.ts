import { expect, it, vi } from "vitest";
import { encryptedAction } from "./StorageFiles";

const id = (n: number) => `00000000-0000-4000-8000-${n.toString().padStart(12, "0")}`;
const proposal = {
  kind: "membership",
  object: id(1),
  revision: id(2),
  member: id(3),
  history: "history",
  historyWindow: [1000, 2000],
};
const resource = {
  location: "cloud",
  access: "owner",
  encrypted: true,
  kind: "database",
} as Parameters<typeof encryptedAction>[2];
function fixture(confirmed = true) {
  const manage = vi.fn();
  const share = vi.fn();
  const prompt = vi.fn(async (_: unknown) => confirmed);
  const store = { cloud: () => ({ manage, share }), prompt } as unknown as Parameters<
    typeof encryptedAction
  >[0];
  const run = (op: Record<string, unknown>, gesture = true) =>
    encryptedAction(
      store,
      vi.fn(),
      resource,
      op,
      gesture,
      {} as Parameters<typeof encryptedAction>[5],
    );
  return { manage, share, prompt, run };
}
it("requires an interactive decision for each new admission and version delivery", async () => {
  const f = fixture(false);
  await expect(f.run(proposal, false)).rejects.toThrow("OPERATION_DENIED");
  expect(f.prompt).not.toHaveBeenCalled();
  await expect(f.run(proposal)).rejects.toThrow("CANCELLED");
  await expect(f.run({ ...proposal, kind: "share" })).rejects.toThrow("CANCELLED");
  expect(f.manage).not.toHaveBeenCalled();
  expect(f.share).not.toHaveBeenCalled();
});
it("binds the chosen member, object, current revision and UTC bounds before prompting", async () => {
  const f = fixture();
  const range = [1000, 2000];
  const op = { ...proposal, historyWindow: range };
  const pending = f.run(op);
  range[0] = 0;
  op.member = id(9);
  op.revision = id(8);
  await pending;
  expect(f.prompt).toHaveBeenCalledWith({
    kind: "storage",
    action: "membership",
    resource,
    member: id(3),
    revision: id(2),
    object: id(1),
    history: "history",
    historyWindow: [1000, 2000],
  });
  expect(f.manage).toHaveBeenCalledWith(resource, id(1), id(3), "history", {
    expectedRevision: id(2),
    historyWindow: [1000, 2000],
  });
  expect(f.share).not.toHaveBeenCalled();
  await f.run({ kind: "share", member: id(3), object: id(1), revision: id(5) });
  expect(f.share).toHaveBeenCalledWith(resource, id(1), id(5), id(3));
});
it("rejects ambiguous dates and recipients before asking", async () => {
  const f = fixture();
  for (const fields of [
    { member: "someone" },
    { history: "future" },
    { historyWindow: [12, 12] },
    { historyWindow: [100, 1] },
    { historyWindow: [0, Number.NaN] },
    { historyWindow: [-1, 0] },
    { historyWindow: [0, 1, 2] },
    { revision: undefined },
  ]) {
    await expect(f.run({ ...proposal, ...fields })).rejects.toThrow("INVALID_OBJECT");
  }
  expect(f.prompt).not.toHaveBeenCalled();
});
