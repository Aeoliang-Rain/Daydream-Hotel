// @vitest-environment jsdom
import { FluentProvider, webLightTheme } from "@fluentui/react-components";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, expect, it, vi } from "vitest";
import type { Account, Listing } from "../../../platform/sdk/src/client";
import { rpc } from "./connection";
import { type Launcher, requested, reserve } from "./launch";
import { Workspace } from "./runtime";

vi.mock("./connection", () => ({
  desktopTarget: "",
  hostPlatform: "android",
  native: true,
  windowsClient: false,
  hotelReachable: () => true,
  rpc: vi.fn(),
}));
vi.mock("./launch", async (load) => ({
  ...(await load<typeof import("./launch")>()),
  requested: vi.fn(),
  reserve: vi.fn(),
  forgetTarget: vi.fn(),
}));
vi.mock("../../../platform/sdk/src/program", async (load) => ({
  ...(await load<typeof import("../../../platform/sdk/src/program")>()),
  verifyProgram: vi.fn(),
}));
vi.mock("./browser/connection", () => ({ browserBackend: () => false }));
vi.mock("./environment", () => ({
  environment: () => ({ current: () => ({ effectiveEnvironment: {} }), listen: () => {} }),
}));
vi.mock("./ShelfCompatibility", () => ({
  requiresPolicy: () => false,
  assess: () => ({ mode: "split", available: ["split"] }),
}));
vi.mock("./Surface", () => ({ Surface: ({ children }: { children: ReactNode }) => children }));
vi.mock("./ProgramView", () => ({
  ProgramView: () => <input className="programView" aria-label="草稿" />,
}));
vi.mock("./AssistSurface", () => ({ AssistSurface: () => null }));
vi.mock("./PushSurface", () => ({ PushSurface: () => null }));
vi.mock("./BackgroundActivity", () => ({ BackgroundIndicators: () => null }));
vi.mock("./LocationPrompt", () => ({ LocationIndicators: () => null }));
vi.mock("./CapturePrompt", () => ({ CaptureIndicators: () => null }));

const me: Account = {
  id: "alice",
  context: "session-a",
  instance: "hotel",
  product: "traveler",
  revision: 1,
  version: "1",
  name: "旅者",
  channel: "stable",
  favorites: [],
};
const original: Listing = {
  id: "10200000-0000-4000-8000-000000000001",
  slug: "notes",
  title: "笔记",
  category: "日常",
  summary: "",
  version: "1.0.0",
  digest: "a".repeat(64),
  recommended: false,
  published: "2026-12-10",
  rating: null,
  uses: 0,
  online: 0,
  manifest: {
    format: "daydream.dream/1",
    protocolVersion: 5,
    sdk: 5,
    manifestVersion: 1,
    requirements: { windows: ["split"] },
  },
};
const upgraded = { ...original, version: "1.1.0", digest: "b".repeat(64) };
const epoch = 7;

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.resetAllMocks();
});

function pending<T>() {
  let finish!: (value: T) => void;
  const promise = new Promise<T>((resolve) => {
    finish = resolve;
  });
  return { finish, promise };
}

async function workspace(running = true) {
  const focus = vi.spyOn(window, "focus").mockImplementation(() => {});
  const catalog = vi.fn<() => Promise<Listing[]>>().mockResolvedValue([upgraded]);
  const check = vi.fn<() => Promise<{ epoch: number }>>().mockResolvedValue({ epoch });
  const terms = vi.fn(async () => ({
    snapshot: { scope: [original.id, upgraded.digest].join("@"), instance: me.instance },
    state: { accepted: true },
  }));
  vi.mocked(reserve).mockResolvedValue({ release: vi.fn() });
  vi.mocked(rpc).mockImplementation(async (command) => {
    if (command === "catalog") return catalog();
    if (command === "check") return check();
    if (command === "permissions") return ["open"];
    if (command === "legalRead") return terms();
    if (command === "open")
      return {
        result: { ...original.manifest, version: running ? original.version : upgraded.version },
        epoch,
        local: { owner: me.id, session: "active" },
      };
    if (command === "close") return {};
    throw Error(command);
  });
  let launcher!: Launcher;
  const page = (launch: number, account: Account = me) => (
    <FluentProvider theme={webLightTheme}>
      <Workspace
        me={account}
        accounts={() => {}}
        launch={launch}
        layout="tablet"
        width={1100}
        height={720}
        simulation=""
        insets={false}
      >
        {(current) => {
          launcher = current;
          return null;
        }}
      </Workspace>
    </FluentProvider>
  );
  const view = render(page(0));
  if (running) {
    await act(async () => launcher.open(original));
    fireEvent.change(screen.getByLabelText("草稿"), { target: { value: "未提交" } });
  }
  vi.mocked(rpc).mockClear();
  vi.mocked(reserve).mockClear();
  focus.mockClear();
  const activate = async () => {
    vi.mocked(requested).mockResolvedValueOnce({ id: original.id, target: "shortcut" });
    await act(async () => view.rerender(page(1)));
  };
  return {
    focus,
    catalog,
    terms,
    check,
    activate,
    change: (launch: number, account: Account = me) => view.rerender(page(launch, account)),
    close: () => launcher.close(original.id),
  };
}

it("reuses a compatible window only after checking its actual package and epoch", async () => {
  const { activate, focus, check, change } = await workspace();
  const result = pending<{ epoch: number }>();
  check.mockReturnValueOnce(result.promise);
  await activate();
  expect(rpc).toHaveBeenCalledWith("catalog", { ids: [original.id], limit: 1 });
  expect(rpc).toHaveBeenCalledWith(
    "check",
    expect.objectContaining({
      dream: original.id,
      version: original.version,
      digest: original.digest,
      epoch,
    }),
  );
  expect(focus).not.toHaveBeenCalled();
  change(1, { ...me, revision: 2 });
  await act(async () => result.finish({ epoch }));
  expect(focus).toHaveBeenCalledTimes(1);
  expect(screen.getByDisplayValue("未提交")).toBeTruthy();
  expect(vi.mocked(rpc).mock.calls.map(([cmd]) => cmd)).toEqual(["catalog", "check"]);
  expect(reserve).not.toHaveBeenCalled();
});

it.each([
  { reason: "unlisted", rows: [] },
  { reason: "held", rows: [{ ...upgraded, protocolHeld: true }] },
  { reason: "no longer supported", rows: [{ ...upgraded, protocols: [] }] },
])("does not focus a running window when its current listing is $reason", async ({ rows }) => {
  const { activate, focus, catalog } = await workspace();
  catalog.mockResolvedValueOnce(rows);
  await activate();
  expect(screen.getByText(/已下架或当前环境不兼容/)).toBeTruthy();
  expect(rpc).toHaveBeenCalledTimes(1);
  expect(focus).not.toHaveBeenCalled();
  expect(screen.getByDisplayValue("未提交")).toBeTruthy();
});

it.each(["UPDATE_REQUIRED", "VERSION_REVOKED", "DATA_GENERATION_CHANGED"])(
  "keeps a shortcut from focusing the old window on %s",
  async (reason) => {
    const { activate, focus, check } = await workspace();
    if (reason === "DATA_GENERATION_CHANGED") check.mockResolvedValueOnce({ epoch: epoch + 1 });
    else check.mockRejectedValueOnce(Error(reason));
    await activate();
    expect(screen.getByText(/快捷方式未能打开/)).toBeTruthy();
    expect(focus).not.toHaveBeenCalled();
    expect(reserve).not.toHaveBeenCalled();
  },
);

it.each([
  { reason: "account", account: { ...me, id: "bob" }, launch: 1 },
  { reason: "hotel", account: { ...me, instance: "other" }, launch: 1 },
  { reason: "context", account: { ...me, context: "session-b" }, launch: 1 },
  { reason: "new launch", account: me, launch: 2 },
])("ignores the previous activation after a change of $reason", async ({ account, launch }) => {
  const { activate, focus, check, change, catalog } = await workspace();
  const result = pending<Listing[]>();
  catalog.mockReturnValueOnce(result.promise);
  await activate();
  expect(catalog).toHaveBeenCalledOnce();
  change(launch, account);
  await act(async () => result.finish([upgraded]));
  expect(check).not.toHaveBeenCalled();
  expect(focus).not.toHaveBeenCalled();
  expect(reserve).not.toHaveBeenCalled();
});

it.each(["close", "launch", "context"])(
  "discards a pending window check after %s",
  async (action) => {
    const { activate, focus, check, change, close } = await workspace();
    const result = pending<{ epoch: number }>();
    check.mockReturnValueOnce(result.promise);
    await activate();
    expect(check).toHaveBeenCalledOnce();
    if (action === "close") act(close);
    else if (action === "launch") change(2);
    else change(1, { ...me, context: "session-b" });
    await act(async () => result.finish({ epoch }));
    expect(focus).not.toHaveBeenCalled();
    expect(reserve).not.toHaveBeenCalled();
  },
);

it("does not start a fresh window for a different login while waiting for terms", async () => {
  const { activate, terms, change } = await workspace(false);
  const result = pending<Awaited<ReturnType<typeof terms>>>();
  terms.mockReturnValueOnce(result.promise);
  await activate();
  expect(terms).toHaveBeenCalledOnce();
  change(1, { ...me, context: "session-b" });
  await act(async () =>
    result.finish({
      snapshot: { scope: [original.id, upgraded.digest].join("@"), instance: me.instance },
      state: { accepted: true },
    }),
  );
  expect(reserve).not.toHaveBeenCalled();
});

it("does not reopen a window closed during the listing lookup", async () => {
  const { activate, focus, check, catalog, close } = await workspace();
  const result = pending<Listing[]>();
  catalog.mockReturnValueOnce(result.promise);
  await activate();
  expect(catalog).toHaveBeenCalledOnce();
  act(close);
  await act(async () => result.finish([upgraded]));
  expect(check).not.toHaveBeenCalled();
  expect(focus).not.toHaveBeenCalled();
  expect(reserve).not.toHaveBeenCalled();
  expect(screen.queryByLabelText("草稿")).toBeNull();
});

it("still checks current permissions and terms before opening a fresh window", async () => {
  const { activate } = await workspace(false);
  await activate();
  expect(vi.mocked(rpc).mock.calls.map(([cmd]) => cmd)).toEqual([
    "catalog",
    "permissions",
    "legalRead",
    "open",
  ]);
  expect(rpc).toHaveBeenCalledWith(
    "open",
    expect.objectContaining({
      dream: upgraded.id,
      version: upgraded.version,
      digest: upgraded.digest,
    }),
  );
  expect(screen.getByLabelText("草稿")).toBeTruthy();
});

it("releases an unclaimed window if the activation changes while reserving it", async () => {
  const { activate, change } = await workspace(false);
  const result = pending<{ release: () => void }>();
  const release = vi.fn();
  vi.mocked(reserve).mockReturnValueOnce(result.promise);
  await activate();
  expect(reserve).toHaveBeenCalledOnce();
  change(2);
  await act(async () => result.finish({ release }));
  expect(release).toHaveBeenCalledOnce();
  expect(rpc).not.toHaveBeenCalledWith("open", expect.anything());
});
