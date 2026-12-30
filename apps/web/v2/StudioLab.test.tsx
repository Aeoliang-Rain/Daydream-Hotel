// @vitest-environment jsdom
import { createHash } from "node:crypto";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { Job } from "./CreatorRelease";
import { StudioLab } from "./StudioLab";
import { validateSource } from "./StudioValidation";

vi.mock("./StudioCompile", () => ({ StudioCompile: () => null }));
vi.mock("./StudioKits", () => ({ StudioKits: () => null }));
vi.mock("./CreatorRelease", () => ({ ManifestReview: () => null }));
vi.mock("./connection", () => ({ windowsClient: true, rpc: vi.fn() }));
vi.mock("./StudioSession", () => ({ explain: () => "校验未通过" }));
vi.mock("./StudioFrame", () => ({
  StudioFrame: ({ program }: { program: { version: string } }) => (
    <span>运行包 {program.version}</span>
  ),
}));
vi.mock("./StudioValidation", () => ({
  hash: async (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex"),
  validateSource: vi.fn(async (text: string) => {
    if (text === "bad") throw Error("INVALID_PACKAGE");
    return { digest: text.trim(), program: { version: text.trim() } };
  }),
}));

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

const build = (raw: string) => ({
  name: "dream.json",
  lastModified: 123,
  size: raw.length,
  arrayBuffer: async () => new TextEncoder().encode(raw).buffer,
});
async function open() {
  vi.useFakeTimers();
  const getFile = vi.fn(async () => build("one"));
  const picker = vi.fn(async () => [{ getFile }]);
  vi.stubGlobal("showOpenFilePicker", picker);
  render(<StudioLab />);
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "跟随构建文件" }));
  });
  expect(screen.getByText("运行包 one")).toBeTruthy();
  return { getFile, picker };
}
async function tick() {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1501);
  });
}
it("detects same-size edits with unchanged timestamps and recovers after a partial build", async () => {
  const { getFile } = await open();
  await tick();
  expect(validateSource).toHaveBeenCalledTimes(1);
  getFile.mockResolvedValue(build("two"));
  await tick();
  expect(screen.getByText("运行包 two")).toBeTruthy();
  getFile.mockResolvedValue(build("bad"));
  await tick();
  expect(screen.getByRole("alert").textContent).toContain("保留上次通过验证的包");
  expect(screen.getByText("运行包 two")).toBeTruthy();
  getFile.mockResolvedValue(build("two"));
  await tick();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByText("运行包 two")).toBeTruthy();
});
it("stops polling on permission withdrawal without reopening the picker", async () => {
  const { getFile, picker } = await open();
  getFile.mockRejectedValue(new DOMException("denied", "NotAllowedError"));
  await tick();
  expect(screen.getByRole("alert").textContent).toContain("已停止跟随");
  expect(screen.queryByText("正在跟随本地构建文件。")).toBeNull();
  const reads = getFile.mock.calls.length;
  await tick();
  expect(getFile).toHaveBeenCalledTimes(reads);
  expect(picker).toHaveBeenCalledTimes(1);
});
it("never reads a late file after the traveler unloads the project", async () => {
  const { getFile } = await open();
  const arrayBuffer = vi.fn(async () => new TextEncoder().encode("two").buffer);
  let finish!: (value: ReturnType<typeof build>) => void;
  getFile.mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  await tick();
  fireEvent.click(screen.getByRole("button", { name: "卸载调试包" }));
  await act(async () => finish({ ...build("two"), arrayBuffer }));
  expect(arrayBuffer).not.toHaveBeenCalled();
  expect(screen.queryByText("运行包 one")).toBeNull();
  expect(screen.queryByText("运行包 two")).toBeNull();
});

const project = {
  id: "project",
  title: "旅途",
  slug: "travel",
  source: "https://example.test/project",
  current_digest: null,
};
const digest = "a".repeat(64);
const revision = "1".repeat(40);
const recipe = {
  revision,
  source: createHash("sha256").update(digest).digest("hex"),
  settings: 1,
  layers: {},
};
const job: Job = {
  dream_id: project.id,
  id: "build",
  digest,
  revision,
  recipe,
  version: digest,
  status: "verified",
  created: "",
  published: false,
  revoked: false,
};
const show = (candidate?: Job) => <StudioLab project={project} candidate={candidate} />;
async function choose(text: string) {
  await act(async () => {
    fireEvent.change(screen.getByLabelText("本地运行包与可选锁文件"), {
      target: { files: [build(text)] },
    });
  });
}
const enter = (value: string) =>
  fireEvent.change(screen.getByLabelText(/本地 Git 提交/), { target: { value } });
const match = /手填提交、输入摘要和包摘要均与所选构建相同/;

it("compares a selected snapshot without inferring the Git commit or accepting a stale build", async () => {
  const app = render(show());
  await choose(digest);
  expect(screen.getByText(/独立试跑无需选择构建/)).toBeTruthy();
  app.rerender(show(job));
  expect(screen.getByText(/本地提交尚未填写/)).toBeTruthy();
  enter("1".repeat(39));
  expect(screen.getByText(/请填写完整的本地提交摘要/)).toBeTruthy();
  enter("2".repeat(64));
  expect(screen.getByText(/手填提交与构建记录不同/)).toBeTruthy();
  enter(revision);
  expect(screen.getByText(match)).toBeTruthy();
  // The same version label must not mask a different manifest digest.
  app.rerender(show({ ...job, digest: "b".repeat(64) }));
  expect(screen.getByText(/预览包与所选构建不同/)).toBeTruthy();
  for (const patch of [
    { dream_id: "elsewhere" },
    { revoked: true },
    { revoked: undefined },
    { status: "building" },
    { recipe: undefined },
    { recipe: { ...recipe, revision: "2".repeat(40) } },
    { recipe: { ...recipe, source: "" } },
  ]) {
    app.rerender(show({ ...job, ...patch }));
    expect(screen.queryByText(match)).toBeNull();
    expect(screen.queryByLabelText(/本地 Git 提交/)).toBeNull();
  }
});

it("checks exact bytes even when the manifest stays equal and suppresses stale matches on failure", async () => {
  render(show(job));
  await choose(digest);
  enter(revision);
  expect(screen.getByText(match)).toBeTruthy();
  // UTF-8 BOM is consumed by decoding but is part of the hotel's original input.
  await choose(`\uFEFF${digest}`);
  expect(screen.queryByText(match)).toBeNull();
  expect(screen.getByText(/构建输入不同/)).toBeTruthy();
  expect((screen.getByLabelText(/本地 Git 提交/) as HTMLInputElement).value).toBe("");
  await choose(digest);
  enter(revision);
  expect(screen.getByText(match)).toBeTruthy();
  await choose("bad");
  expect(screen.queryByText(match)).toBeNull();
  expect(screen.getByText(`运行包 ${digest}`)).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("保留上次通过验证的包");
});

it("updates the watched input hash when only JSON whitespace changes", async () => {
  vi.useFakeTimers();
  const getFile = vi.fn(async () => build(digest));
  vi.stubGlobal("showOpenFilePicker", async () => [{ getFile }]);
  render(show(job));
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "跟随构建文件" }));
  });
  enter(revision);
  expect(screen.getByText(match)).toBeTruthy();
  getFile.mockResolvedValue(build(`${digest}\n`));
  await tick();
  expect(screen.getByText(/构建输入不同/)).toBeTruthy();
  expect(screen.queryByText(match)).toBeNull();
});
