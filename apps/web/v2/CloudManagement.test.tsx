// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { Account } from "../../../platform/sdk/src/client";
import { presentApproval } from "./PersonalConfirmation";
import { PrivacyPanel } from "./PrivacyPanel";
import { PendingManage, VisitPanel } from "./VisitPanel";
import { rpc } from "./connection";

const host = vi.hoisted(() => ({ native: false, isolated: vi.fn() }));
vi.mock("./web-login", () => ({ openIsolatedPrompt: host.isolated }));
vi.mock("./connection", () => ({
  get native() {
    return host.native;
  },
  rpc: vi.fn(),
}));
const api = vi.mocked(rpc);
const account: Account = {
  id: "guest",
  instance: "local",
  name: "旅者",
  version: "1",
  channel: "dev",
  revision: 1,
  favorites: [],
  product: "traveler",
};
const origin = "https://confirmation.example.test";
const id = "11111111-1111-4111-8111-111111111111";
const url = `${origin}/_ddh/manage/${id}`;
const reply = { id, url, state: "pending", mode: "external" } as const;
const pending = () => ({ ...reply, expires: Math.ceil(Date.now() / 1000) + 90 });
const popup = vi.fn();
const button = (name: string | RegExp) => screen.getByRole("button", { name });
const count = (method: string) => api.mock.calls.filter(([m]) => m === method).length;
function site(approvalOrigin: string, webIsolation: string) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => ({ ok: true, json: async () => ({ approvalOrigin, webIsolation }) })),
  );
}
beforeEach(() => {
  host.native = false;
  site(origin, "separate-origin");
  vi.stubGlobal("open", popup);
  popup.mockReturnValue(null);
  api.mockImplementation(async (method) => {
    if (method === "openCloudManage") return pending();
    if (method === "checkManagePrompt") return { state: "cancelled" };
    if (method === "me")
      return {
        ...account,
        loginChoices: { preset: "temporary", cloudAllowed: [], localAllowed: [] },
      };
    if (method === "privacyPreferences") return [];
    throw Error(method);
  });
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.resetAllMocks();
  vi.unstubAllGlobals();
});

it.each(["manage", "privacy"] as const)(
  "opens same-origin %s only inside the verified container",
  async (kind) => {
    vi.stubGlobal("location", new URL(`${origin}/traveler/`));
    const prompt = { ...pending(), mode: "internal" as const, url: `${origin}/_ddh/${kind}/${id}` };
    await expect(presentApproval(kind, prompt)).rejects.toThrow("PRIVACY_LOGIN_REQUIRED");
    expect(host.isolated).not.toHaveBeenCalled();
    site(origin, "firefox-container");
    host.isolated.mockRejectedValueOnce(Error("WEB_CONTAINER_UNAVAILABLE"));
    await expect(presentApproval(kind, prompt)).rejects.toThrow("WEB_CONTAINER_UNAVAILABLE");
    const task = await presentApproval(kind, prompt);
    expect(host.isolated).toHaveBeenCalledTimes(2);
    expect(host.isolated.mock.calls[1]?.[0].href).toBe(prompt.url);
    expect(task.url).toBeUndefined();
    expect(popup).not.toHaveBeenCalled();
  },
);

it("rejects an untrusted destination, wrong operation, missing data, or expired approval", async () => {
  for (const change of [
    { url: undefined },
    { url: `${origin}/_ddh/privacy/${id}` },
    { url: url.replace("confirmation.", "attacker.") },
    { url: `${url}?next=/` },
    { url: `${origin}/other/../_ddh/manage/${id}` },
    { expires: 1 },
  ]) {
    await expect(presentApproval("manage", { ...pending(), ...change })).rejects.toThrow();
  }
  vi.stubGlobal("location", new URL(`${origin}:8443/`));
  await expect(presentApproval("manage", pending())).rejects.toThrow();
  expect(host.isolated).not.toHaveBeenCalled();
  expect(popup).not.toHaveBeenCalled();
});

it("does not expose or follow a link for a native internal approval", async () => {
  host.native = true;
  const prompt = { ...pending(), mode: "internal" as const };
  await expect(presentApproval("manage", prompt)).rejects.toThrow();
  const task = await presentApproval("manage", { ...prompt, url: undefined });
  expect(task.url).toBeUndefined();
  expect((await presentApproval("manage", pending())).url).toBe(url);
  expect(fetch).not.toHaveBeenCalled();
  expect(popup).not.toHaveBeenCalled();
});

it("does not show a normal permissions link when the isolated container is unavailable", async () => {
  vi.stubGlobal("location", new URL(`${origin}/traveler/`));
  site(origin, "firefox-container");
  host.isolated.mockRejectedValueOnce(Error("WEB_CONTAINER_UNAVAILABLE"));
  render(<VisitPanel account={account} />);
  await screen.findByLabelText("当前预设：临时");
  api.mockResolvedValueOnce({ state: "pending", url: "./client/permissions" });
  fireEvent.click(button("管理本机权限"));
  await screen.findByText("无法打开独立本机权限管理界面，请重试。");
  expect(host.isolated).toHaveBeenCalledOnce();
  expect(screen.queryByText("重新打开本机权限页")).toBeNull();
  expect(popup).not.toHaveBeenCalled();
});

it("retains a single isolated request on a null window handle, collapse and server cancellation", async () => {
  render(<VisitPanel account={account} />);
  await screen.findByLabelText("当前预设：临时");
  const start = button("在酒店独立页管理云端权限");
  fireEvent.click(start);
  fireEvent.click(start);
  const link = await screen.findByRole("link", { name: "重新打开管理页" });
  expect(popup).toHaveBeenCalledWith(url, "_blank", "noopener,noreferrer");
  expect(popup).toHaveBeenCalledOnce();
  expect(link.getAttribute("href")).toBe(url);
  expect(link.getAttribute("target")).toBe("_blank");
  expect(link.getAttribute("rel")).toBe("noopener noreferrer");
  expect(link.getAttribute("referrerpolicy")).toBe("no-referrer");
  expect(screen.queryByRole("alert")).toBeNull();
  fireEvent.click(button("收起管理选项"));
  expect(start.hasAttribute("disabled")).toBe(true);
  expect(screen.queryByText("重新打开管理页")).toBeNull();
  fireEvent.click(button("展开管理选项"));
  expect(screen.getByRole("link", { name: "重新打开管理页" }).getAttribute("href")).toBe(url);
  expect(count("openCloudManage")).toBe(1);
  fireEvent.click(button(/点此核验状态/));
  const result = await screen.findByText(/本次操作没有修改权限/);
  expect(result.closest("output")?.dataset.outcome).toBe("cancelled");
  expect(screen.getByLabelText("当前预设：临时")).toBeTruthy();
  expect(start.hasAttribute("disabled")).toBe(false);
  expect(count("checkManagePrompt")).toBe(1);
});
it("offers the same link on open failure and keeps the privacy cancellation note after reloading", async () => {
  popup.mockImplementationOnce(() => {
    throw Error("Popup unavailable");
  });
  render(<PrivacyPanel />);
  fireEvent.click(button("在酒店独立页管理云端偏好"));
  expect((await screen.findByRole("alert")).textContent).toContain("未能自动打开");
  expect(screen.getByRole("link", { name: "重新打开管理页" }).getAttribute("href")).toBe(url);
  fireEvent.click(button(/点此核验状态/));
  await screen.findByText("没有记住的选择。");
  expect(screen.getByText(/本次操作没有修改权限/)).toBeTruthy();
  expect(count("openCloudManage")).toBe(1);
  expect(count("checkManagePrompt")).toBe(1);
  expect(count("privacyPreferences")).toBe(1);
});
it("does not launch an abandoned window after leaving the requesting panel", async () => {
  let finish!: () => void;
  api.mockReturnValueOnce(
    new Promise((resolve) => {
      finish = () => resolve(pending());
    }),
  );
  const app = render(<PrivacyPanel />);
  fireEvent.click(button("在酒店独立页管理云端偏好"));
  await waitFor(() => expect(count("openCloudManage")).toBe(1));
  app.unmount();
  await act(async () => {
    finish();
  });
  expect(popup).not.toHaveBeenCalled();
});
it("waits for the server's final state after the local countdown", async () => {
  vi.useFakeTimers();
  const done = vi.fn();
  api.mockResolvedValueOnce({ state: "pending" }).mockResolvedValueOnce({ state: "expired" });
  render(
    <PendingManage
      task={{ ...reply, expires: Math.floor(Date.now() / 1000) - 1 }}
      onDone={done}
      onClose={vi.fn()}
    />,
  );
  await act(async () => {
    await vi.advanceTimersByTimeAsync(10);
  });
  expect(done).not.toHaveBeenCalled();
  expect(screen.queryByText("重新打开管理页")).toBeNull();
  expect(screen.queryByText("结束等待")).toBeNull();
  await act(async () => {
    await vi.advanceTimersByTimeAsync(3000);
  });
  expect(done).toHaveBeenCalledWith(expect.stringContaining("超时失效"), "expired");
  expect(count("openCloudManage")).toBe(0);
});

it("allows ending an unverifiable wait without treating it as a permission change", async () => {
  const done = vi.fn();
  const close = vi.fn();
  api.mockRejectedValueOnce(Error("UNAVAILABLE"));
  render(
    <PendingManage
      task={{ ...reply, expires: Math.floor(Date.now() / 1000) - 1 }}
      onDone={done}
      onClose={close}
    />,
  );
  fireEvent.click(await screen.findByRole("button", { name: "结束等待" }));
  expect(close).toHaveBeenCalledOnce();
  expect(done).not.toHaveBeenCalled();
});

it.each([
  ["PRIVACY_LOGIN_REQUIRED", "expired", "重新登录当前账号（旅者 · guest）"],
  ["UNAVAILABLE", "error", "请核对连接后重试"],
])(
  "keeps %s distinct from a completed cloud change and allows retry",
  async (error, state, note) => {
    render(<VisitPanel account={account} />);
    await screen.findByLabelText("当前预设：临时");
    const start = button("在酒店独立页管理云端权限");
    api.mockRejectedValueOnce(Error(error));
    fireEvent.click(start);
    const message = await screen.findByText((text) => text.includes(note));
    const failure = message.closest("output");
    expect(failure?.dataset.outcome).toBe(state);
    expect(failure?.className).toBe("");
    if (state === "expired") {
      expect(message.textContent).toContain("保存各标签页的工作");
      expect(message.textContent).toContain("本页底部选择「退出登录」");
      expect(message.textContent).toContain("「旅者档案」→「账号与连接」，重新发起云端权限管理");
    } else {
      expect(message.textContent).not.toContain("退出登录");
    }
    expect(popup).not.toHaveBeenCalled();

    fireEvent.click(start);
    await screen.findByRole("link", { name: "重新打开管理页" });
    expect(message.isConnected).toBe(false);
    expect(count("openCloudManage")).toBe(2);
    api.mockResolvedValueOnce({ state: "completed" });
    fireEvent.click(button(/点此核验状态/));
    const success = (await screen.findByText(/已在独立管理页完成权限更新/)).closest("output");
    expect(success?.dataset.outcome).toBe("completed");
    expect(success?.className).toBeTruthy();
  },
);
