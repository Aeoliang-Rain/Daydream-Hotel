// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { StudioLab } from "./StudioLab";
import { validateSource } from "./StudioValidation";

vi.mock("./StudioCompile", () => ({ StudioCompile: () => null }));
vi.mock("./StudioKits", () => ({ StudioKits: () => null }));
vi.mock("./CreatorRelease", () => ({ ManifestReview: () => null }));
vi.mock("./connection", () => ({ windowsClient: true }));
vi.mock("./StudioSession", () => ({ explain: () => "校验未通过" }));
vi.mock("./StudioFrame", () => ({
  StudioFrame: ({ program }: { program: { version: string } }) => (
    <span>运行包 {program.version}</span>
  ),
}));
vi.mock("./StudioValidation", () => ({
  hash: async (bytes: Uint8Array) => new TextDecoder().decode(bytes),
  validateSource: vi.fn(async (text: string) => {
    if (text === "bad") throw Error("INVALID_PACKAGE");
    return { digest: text, program: { version: text } };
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
  text: async () => raw,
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
  const text = vi.fn(async () => "two");
  let finish!: (value: ReturnType<typeof build>) => void;
  getFile.mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  await tick();
  fireEvent.click(screen.getByRole("button", { name: "卸载调试包" }));
  await act(async () => finish({ ...build("two"), text }));
  expect(text).not.toHaveBeenCalled();
  expect(screen.queryByText("运行包 one")).toBeNull();
  expect(screen.queryByText("运行包 two")).toBeNull();
});
