import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import demo from "../../../platform/fixtures/programs/manual/dream.json";
import { BuilderHint } from "./BuildPolicy";
import { CreatorBuilds } from "./CreatorBuilds";
import { CreatorRelease, type Job } from "./CreatorRelease";

const { rpc, ask } = vi.hoisted(() => ({ rpc: vi.fn(), ask: vi.fn(async () => true) }));
vi.mock("./connection", () => ({ rpc, windowsClient: false }));
vi.mock("./Decision", () => ({ useDecision: () => ({ ask, dialog: null }) }));
vi.mock("./CreatorIdentity", () => ({ CreatorIdentity: () => null }));
vi.mock("./ForgePanel", () => ({ ForgePanel: () => null }));
vi.mock("./LegalEditor", () => ({
  LegalEditor: ({ openRequest, onPublished }: { openRequest: number; onPublished: () => void }) =>
    openRequest > 0 ? (
      <button type="button" onClick={() => onPublished()}>
        发布本版条款
      </button>
    ) : null,
}));

const revision = "e".repeat(40);
const project = {
  id: "project",
  title: "示例",
  source: "https://example.test/project",
  slug: "demo",
  current_digest: null,
};
const job: Job = {
  dream_id: project.id,
  id: "build123",
  revision,
  version: "1.0.0",
  created: "",
  status: "verified",
  published: false,
  digest: "b".repeat(64),
};
const release = {
  revision,
  digest: job.digest,
  manifest: { ...demo, version: job.version },
};
const run = (fn: () => Promise<unknown>) => {
  void fn().catch(() => undefined);
};
const settings = { allowWasm: true, allowRust: false, rustOnline: false, revision: 1 };
const recipe = { revision, source: "demo", settings: 1, layers: {} };
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  rpc.mockReset();
  ask.mockClear();
});

it("qualifies unknown input and reports only the reviewed modules of this revision", async () => {
  rpc.mockResolvedValue(settings);
  const { rerender } = render(<BuilderHint />);
  await screen.findByText(/纯前端项目无需编译/);
  await screen.findByText(/如有 Rust 模块/);
  rerender(<BuilderHint job={{ ...job, recipe }} />);
  expect(screen.getByText(/此提交没有构建 WASM/)).toBeTruthy();
  expect(screen.queryByText(/如有 Rust 模块/)).toBeNull();
  const compiled = {
    ...recipe,
    layers: { main: { wasm: "a" }, issuer: { wasm: "b", toolchain: "1.100.1" } },
  };
  rerender(<BuilderHint job={{ ...job, recipe: compiled }} />);
  expect(screen.getByText(/main（预编译 WASM）.*issuer（Rust 源码）/)).toBeTruthy();
  rerender(<BuilderHint job={{ ...job, revision: "old", recipe: compiled }} />);
  expect(screen.queryByText(/main（预编译 WASM）/)).toBeNull();
});

it("tracks only the latest attempt when the queue reuses the row; polling stops on a terminal response", async () => {
  vi.useFakeTimers();
  let current = { ...job, digest: null, status: "cancelled", failure: "TIMEOUT" };
  const queued = vi.fn();
  rpc.mockImplementation(async (cmd) => {
    if (cmd === "buildPolicy") return settings;
    if (cmd === "queue") {
      current = { ...current, status: "queued", failure: "" };
      return { id: job.id };
    }
    if (cmd === "jobs")
      return [current, { ...job, dream_id: "another", id: "other", version: "foreign" }];
    return {};
  });
  await act(async () => {
    render(
      <CreatorBuilds
        project={project}
        run={run}
        debug={false}
        refresh={async () => {}}
        onQueued={queued}
      />,
    );
  });
  fireEvent.change(screen.getByLabelText(/固定提交摘要/), { target: { value: revision } });
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "提交构建" }));
  });
  expect(queued).toHaveBeenCalledTimes(1);
  expect(screen.getByText(/任务 build123 · 排队中/)).toBeTruthy();
  expect(screen.queryByText("已取消")).toBeNull();
  expect(screen.queryByText("foreign")).toBeNull();
  current = { ...current, status: "building" };
  await act(async () => {
    await vi.advanceTimersByTimeAsync(5000);
  });
  expect(screen.getByText(/任务 build123 · 构建中/)).toBeTruthy();
  current = { ...current, status: "invalid", failure: "INVALID_MODULE" };
  await act(async () => {
    await vi.advanceTimersByTimeAsync(5000);
  });
  expect(screen.getByText("校验失败")).toBeTruthy();
  expect(screen.getByText(/daydream check/)).toBeTruthy();
  expect(screen.queryByText(/每 5 秒更新/)).toBeNull();
  const count = rpc.mock.calls.length;
  await act(async () => {
    await vi.advanceTimersByTimeAsync(5000);
  });
  expect(rpc.mock.calls).toHaveLength(count);
  current = { ...current, status: "verified", failure: "" };
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "刷新记录" }));
  });
  expect(screen.getByText("已构建")).toBeTruthy();
  expect(screen.queryByText("INVALID_MODULE")).toBeNull();
});

it("compares the preview only with the expanded build and stops on a failed refresh", async () => {
  let failed = false;
  const next = { ...job, id: "other-build", digest: "c".repeat(64) };
  rpc.mockImplementation(async (cmd) => {
    if (cmd === "jobs") {
      if (failed) throw Error("OFFLINE");
      return [job, next];
    }
    return release;
  });
  render(
    <CreatorBuilds
      debug
      project={project}
      run={run}
      refresh={async () => {}}
      preview={(row) => <output>对照项 {row?.id ?? "无"}</output>}
    />,
  );
  const cards = await screen.findAllByRole("button", { name: /1\.0\.0/ });
  expect(screen.getByText("对照项 无")).toBeTruthy();
  fireEvent.click(cards[0]!);
  expect(screen.getByText("对照项 build123")).toBeTruthy();
  fireEvent.click(cards[1]!);
  expect(screen.getByText("对照项 other-build")).toBeTruthy();
  failed = true;
  fireEvent.click(screen.getByRole("button", { name: "刷新记录" }));
  await screen.findByText(/记录更新失败/);
  expect(screen.getByText("对照项 无")).toBeTruthy();
});

it("checks the exact dream package before confirmation and rechecks when the terms are published", async () => {
  let published = false;
  const changed = vi.fn(async () => {});
  rpc.mockImplementation(async (cmd, data) => {
    if (cmd === "releaseDetails") return release;
    if (cmd === "legalRead") {
      expect(data).toEqual({ dream: project.id, digest: job.digest });
      if (!published) throw Error("POLICY_NOT_PUBLISHED");
      return { snapshot: { scope: `${project.id}@${job.digest}` } };
    }
    return {};
  });
  render(<CreatorRelease project={project} job={job} changed={changed} run={run} debug={false} />);
  await screen.findByText(/尚未发布有效的梦境条款/);
  const button = screen.getByRole("button", { name: "发布" }) as HTMLButtonElement;
  expect(button.disabled).toBe(true);
  fireEvent.click(button);
  expect(ask).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "前往梦境条款管理" }));
  published = true;
  fireEvent.click(screen.getByRole("button", { name: "发布本版条款" }));
  await waitFor(() => expect(button.disabled).toBe(false));
  await act(async () => {
    fireEvent.click(button);
  });
  expect(changed).toHaveBeenCalledTimes(1);
  expect(rpc.mock.calls.filter(([op]) => op === "publish")).toHaveLength(1);
});

it.each([
  ["POLICY_NOT_PUBLISHED", /尚未发布有效的梦境条款/],
  ["LEGAL_REVIEW_STALE", /接收方已变化/],
  ["DENIED", /酒店拒绝/],
  ["REQUEST_TIMEOUT", /发布状态未确认/],
] as const)("distinguishes the outcome of a release request (%s)", async (code, message) => {
  rpc.mockImplementation(async (cmd) => {
    if (cmd === "releaseDetails") return release;
    if (cmd === "legalRead") return { snapshot: { scope: `${project.id}@${job.digest}` } };
    if (cmd === "publish") throw Error(code);
  });
  render(
    <CreatorRelease project={project} job={job} changed={async () => {}} run={run} debug={false} />,
  );
  const button = (await screen.findByRole("button", { name: "发布" })) as HTMLButtonElement;
  await waitFor(() => expect(button.disabled).toBe(false));
  fireEvent.click(button);
  await screen.findByText(message);
  if (code !== "REQUEST_TIMEOUT") expect(screen.queryByText(/发布状态未确认/)).toBeNull();
  else expect(button.disabled).toBe(true);
});
