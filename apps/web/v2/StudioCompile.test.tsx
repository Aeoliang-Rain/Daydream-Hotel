// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { describeBuildPolicy } from "./BuildPolicy";
import { StudioCompile } from "./StudioCompile";
import { validateSource } from "./StudioValidation";
import { post } from "./connection";
vi.mock("./connection", () => ({ post: vi.fn(), rpc: vi.fn() }));
vi.mock("./StudioValidation", () => ({
  hash: vi.fn(async () => "a".repeat(64)),
  validateSource: vi.fn(),
}));
vi.mock("./StudioSession", () => ({ explain: () => "输入不匹配" }));
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});
const raw = JSON.stringify({ format: "daydream.dream/1" });
async function select() {
  const loaded = vi.fn();
  render(<StudioCompile onBuilt={loaded} />);
  fireEvent.change(screen.getByLabelText("选择 Rust 构建输入"), {
    target: { files: [{ name: "dream.json", size: raw.length, text: async () => raw }] },
  });
  await screen.findByText("dream.json");
  expect(post).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("本机编译并试跑"));
  return loaded;
}
test("only an explicitly selected local build with a matching digest enters the Studio session", async () => {
  vi.mocked(post).mockResolvedValueOnce({ source: "a".repeat(64), package: "fixture" });
  vi.mocked(validateSource).mockResolvedValueOnce({ digest: "published", program: {} as never });
  const loaded = await select();
  await waitFor(() => expect(loaded).toHaveBeenCalledOnce());
  expect(loaded).toHaveBeenCalledExactlyOnceWith(
    { digest: "published", program: {} },
    "a".repeat(64),
  );
  expect(post).toHaveBeenCalledExactlyOnceWith(
    "studio-build",
    { op: "compile", source: raw },
    expect.any(AbortSignal),
  );
  expect(validateSource).toHaveBeenCalledExactlyOnceWith("fixture");
  expect(screen.getByText("保存运行包")).toBeTruthy();
});
test("foreign result cannot mount a preview or enable downloads", async () => {
  vi.mocked(post).mockResolvedValueOnce({ source: "b".repeat(64), package: "wrong" });
  const loaded = await select();
  expect(await screen.findByText("输入不匹配")).toBeTruthy();
  expect(loaded).not.toHaveBeenCalled();
  expect(validateSource).not.toHaveBeenCalled();
  expect(screen.queryByText("保存运行包")).toBeNull();
});
test("aborting a local build aborts the native request without publishing", async () => {
  vi.mocked(post).mockImplementationOnce(
    (_p, _data, signal) =>
      new Promise((_ok, reject) =>
        signal?.addEventListener("abort", () => reject(Error("cancel"))),
      ),
  );
  const loaded = await select();
  fireEvent.click(await screen.findByText("取消编译"));
  expect(await screen.findByText("已停止编译。")).toBeTruthy();
  expect(loaded).not.toHaveBeenCalled();
  expect(post).toHaveBeenCalledOnce();
});
test("all four build policies and missing node give distinct guidance", () => {
  const msg = (allowRust: boolean, allowWasm: boolean, rustOnline = true) =>
    describeBuildPolicy({ allowRust, allowWasm, rustOnline, revision: 4 });
  expect(
    new Set([
      msg(true, true),
      msg(true, false),
      msg(false, true),
      msg(false, false),
      msg(true, true, false),
      msg(true, false, false),
    ]).size,
  ).toBe(6);
});
