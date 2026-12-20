import { expect, test, vi } from "vitest";
import type { Action, Program } from "../../../platform/sdk/src/program";
import { withTemporaryFile } from "./TemporaryFile";

const p = {
  requirements: { required: ["fileRead"] },
  layers: { scan: { role: "local" } },
} as unknown as Program;
const spec = {
  layer: "scan",
  permission: "compute",
  input: { file: "string" },
  audience: ["ui"],
} satisfies Pick<Action, "layer" | "permission" | "input" | "audience">;
const call = { name: "scan.begin", version: 1, input: { file: "" }, temporaryFile: true as const };
const available = async () => ({ available: ["open", "fileRead"] });
const blocked = async () => ({ available: ["open"] });
test("template can transfer one file only after a real action and two scope checks", async () => {
  const select = vi.fn(async () => "AQ");
  const policy = vi.fn(available);
  const current = () => true;
  await expect(withTemporaryFile(p, spec, call, false, current, policy, select)).rejects.toThrow(
    "OPERATION_DENIED",
  );
  await expect(withTemporaryFile(p, spec, call, true, current, blocked, select)).rejects.toThrow(
    "CAPABILITY_DISABLED",
  );
  expect(select).not.toHaveBeenCalled();
  expect(await withTemporaryFile(p, spec, call, true, current, policy, select)).toEqual({
    file: "AQ",
  });
  expect(policy).toHaveBeenCalledTimes(2);
  expect(call.input.file).toBe("");
});
test("a revoked file policy or closed window discards selected bytes", async () => {
  let live = true;
  const policy = vi.fn(blocked).mockImplementationOnce(available);
  await expect(
    withTemporaryFile(
      p,
      spec,
      call,
      true,
      () => live,
      policy,
      async () => "AQ",
    ),
  ).rejects.toThrow("CAPABILITY_DISABLED");
  await expect(
    withTemporaryFile(
      p,
      spec,
      call,
      true,
      () => live,
      available,
      async () => {
        live = false;
        return "AQ";
      },
    ),
  ).rejects.toThrow("OPERATION_DENIED");
});
test("undeclared, remote and persistent modules do not receive a temporary input", async () => {
  const select = vi.fn(async () => "AQ");
  for (const changed of [
    { layers: { scan: { role: "cloud" } } },
    { requirements: { required: [] } },
    { requirements: { required: ["fileRead"], localState: "notes" } },
  ]) {
    await expect(
      withTemporaryFile(
        { ...p, ...changed } as Program,
        spec,
        call,
        true,
        () => true,
        available,
        select,
      ),
    ).rejects.toThrow("OPERATION_DENIED");
  }
  expect(select).not.toHaveBeenCalled();
  await expect(
    withTemporaryFile(
      p,
      spec,
      call,
      true,
      () => true,
      available,
      async () => "A".repeat(10924),
    ),
  ).rejects.toThrow("INVALID_INPUT");
});
