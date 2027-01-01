import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { TransferPanel } from "./TransferPanel";

const { post, host } = vi.hoisted(() => ({
  post: vi.fn(),
  host: { windows: true },
}));
vi.mock("./connection", () => ({
  get windowsClient() {
    return host.windows;
  },
  post,
}));
afterEach(() => {
  cleanup();
  post.mockReset();
  host.windows = true;
});

it.each([false, true])("never forwards a transfer outside Windows, offline %s", (offline) => {
  host.windows = false;
  render(<TransferPanel offline={offline} />);
  expect(screen.getByText(/当前平台不支持此功能/)).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
  expect(post).not.toHaveBeenCalled();
});

it("requires a manual action on Windows even after opening the panel", async () => {
  post.mockResolvedValue({ phase: "idle", busy: false });
  render(<TransferPanel />);
  expect(post).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("异机备份与接管"));
  await waitFor(() => expect(post).toHaveBeenCalledWith("transfer", { action: "status" }));
  expect(post.mock.calls.map(([, input]) => input.action)).toEqual(["status"]);
});

it("binds verification to the selected archive, rejecting late results and unrelated history", async () => {
  const snapshot = (name: string) => ({
    package: name,
    instance: "local",
    checkpoints: 1,
    bytes: 20,
    started: 1200,
    version: "0.3.3",
    channel: "stable",
  });
  let receive: (s: unknown) => void = () => {};
  let selected = "A";
  let result = "A";
  const status = new Promise((resolve) => {
    receive = resolve;
  });
  const verified = (id: string) => ({
    phase: "verified",
    busy: false,
    result: snapshot(id),
    digest: `hash-${id}`,
  });
  post.mockImplementation(async (_: string, data: { action: string; digest?: string }) => {
    if (data.action === "status") return status;
    if (data.action === "import")
      return { archive: selected, summary: snapshot(selected), digest: `hash-${selected}` };
    if (data.action === "verify") {
      if (data.digest !== `hash-${selected}`) throw Error("WRONG_INPUT");
      if (!result) throw Error("BAD_SIGNATURE");
      return verified(result);
    }
    throw Error("UNEXPECTED_ACTION");
  });
  render(<TransferPanel />);
  fireEvent.click(screen.getByText("异机备份与接管"));
  const choose = await screen.findByText("导入已有副本");
  fireEvent.click(choose);
  const verify = await screen.findByText("校验此副本");
  fireEvent.click(verify);
  await screen.findByText("当前副本已通过校验");
  selected = "B";
  fireEvent.click(choose);
  await screen.findByText("当前副本无有效校验结果");
  await act(async () => receive(verified("A")));
  expect(screen.queryByText("签名和全部密文块均有效")).toBeNull();
  fireEvent.click(verify);
  await waitFor(() => expect((verify as HTMLButtonElement).disabled).toBe(false));
  expect(screen.queryByText("当前副本已通过校验")).toBeNull();
  result = "";
  fireEvent.click(verify);
  await screen.findByText("操作未完成");
  expect(screen.queryByText("当前副本已通过校验")).toBeNull();
  result = "B";
  fireEvent.click(verify);
  await screen.findByText("当前副本已通过校验");
});
