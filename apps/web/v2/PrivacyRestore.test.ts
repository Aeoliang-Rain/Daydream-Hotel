import { expect, it, vi } from "vitest";
import { startCloudSession } from "../../../platform/sdk/src/privacy";
import { resourceAccess } from "./PrivacyPanel";
import { rpc } from "./connection";

vi.mock("./connection", () => ({ rpc: vi.fn(), native: true }));

type Args = Parameters<typeof resourceAccess>;
function access(resourceBound: boolean) {
  const opened: string[] = [];
  const closed: string[] = [];
  const read: string[] = [];
  const invoke = async (command: string, params?: unknown) => {
    const { resource, run } = params as { resource: string; run: string };
    if (command === "startPrivacyRun") {
      opened.push(resource);
      return { run: resource, resourceBound };
    }
    if (command === "endPrivacyRun") {
      expect(resource).toBe(run);
      closed.push(resource);
      return { closed: true };
    }
    expect(command).toBe("privacyRead");
    read.push(run);
    if (resourceBound) expect(run).toBe(resource);
    return { state: "approved", value: [] };
  };
  vi.mocked(rpc).mockImplementation(invoke as typeof rpc);
  const program = {
    resources: ["notes", "images"].map((id) => ({
      id,
      access: "owner",
      location: "cloud",
      kind: "folder",
      classification: id === "notes" && !resourceBound ? "private" : "ordinary",
    })),
    layers: { main: { role: "frontend" }, bridge: { role: "local", sha256: "digest" } },
  } as unknown as Args[1];
  const api = resourceAccess(
    { issuingModule: "bridge" } as Args[0],
    program,
    "main",
    {} as Args[3],
    async () => {
      throw Error("UNEXPECTED_LOCAL_ACCESS");
    },
    () => {},
  );
  return {
    open: (resource: string) => api.read({ resource, operation: { command: "fileList" } }),
    close: () => api.close(),
    opened,
    read,
    closed,
  };
}

it("keeps the interactive private run when opening an ordinary folder", async () => {
  const a = access(false);
  await a.open("notes");
  await a.open("images");
  await a.open("notes");
  expect(a.opened).toEqual(["notes"]);
  expect(a.read).toEqual(["notes", "notes", "notes"]);
  expect(a.closed).toEqual([]);
  a.close();
  await Promise.resolve();
  expect(a.closed).toEqual(["notes"]);
});

it("isolates concurrent restored folder reads and closes each resource run", async () => {
  const a = access(true);
  await Promise.all([a.open("notes"), a.open("images"), a.open("images")]);
  expect(a.opened).toEqual(["notes", "images"]);
  expect(a.read.sort()).toEqual(["images", "images", "notes"]);
  a.close();
  await Promise.resolve();
  expect(a.closed.sort()).toEqual(["images", "notes"]);
});

it("can open a new run after the initial or a secondary start fails without replaying reads", async () => {
  const a = access(true);
  vi.mocked(rpc).mockRejectedValueOnce(Error("OFFLINE"));
  await expect(a.open("notes")).rejects.toThrow("OFFLINE");
  expect(a.read).toEqual([]);
  await a.open("notes");
  vi.mocked(rpc).mockRejectedValueOnce(Error("OFFLINE"));
  await expect(a.open("images")).rejects.toThrow("OFFLINE");
  expect(a.read).toEqual(["notes"]);
  await a.open("images");
  expect(a.read).toEqual(["notes", "images"]);
  a.close();
});

it("discards a delayed read after a run is closed", async () => {
  let finish!: (v: unknown) => void;
  const delayed = new Promise<unknown>((resolve) => {
    finish = resolve;
  });
  const call = vi.fn(async (command: string) => {
    if (command === "startPrivacyRun") return { run: "test" };
    if (command === "privacyRead") return delayed;
    return {};
  });
  const session = await startCloudSession(
    call as typeof rpc,
    { ...({} as Args[0]), issuingModule: "bridge" },
    "main",
    async () => {
      throw Error("UNEXPECTED_PROMPT");
    },
  );
  const pending = session.request("images", { command: "fileList" });
  await session.close();
  finish({ state: "approved", value: [] });
  await expect(pending).rejects.toThrow("PRIVACY_CONTEXT_CHANGED");
});
