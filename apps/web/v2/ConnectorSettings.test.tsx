import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ConnectorSettings } from "./ConnectorSettings";

const rpc = vi.hoisted(() => vi.fn());
vi.mock("./connection", () => ({ rpc }));

afterEach(() => {
  cleanup();
  rpc.mockReset();
});

function rows(dream: string) {
  return ["first", "second"].map((name) => ({
    name,
    dream,
    title: dream,
    actionVersion: 1,
    digest: "0".repeat(64),
    active: true,
    uses: ["traveler"],
    version: "0.1.0",
  }));
}

it("keeps connector pages separate and resets on refresh", async () => {
  rpc
    .mockResolvedValueOnce({ items: rows("alpha"), after: "alpha" })
    .mockResolvedValueOnce({ items: rows("beta") })
    .mockResolvedValueOnce({ items: rows("alpha"), after: "alpha" })
    .mockResolvedValueOnce({ items: rows("archive") });
  render(<ConnectorSettings payer="traveler" />);
  fireEvent.click(screen.getByRole("button", { name: "查看服务" }));
  expect(await screen.findByText(/alpha · first/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "下一页" }));
  expect(await screen.findByText(/beta · first/)).toBeTruthy();
  expect(screen.queryByText(/alpha · first/)).toBeNull();
  expect(rpc.mock.calls[1]?.[1]).toEqual({ pageSize: 16, after: "alpha" });
  fireEvent.click(screen.getByRole("button", { name: "上一页" }));
  expect(await screen.findByText(/alpha · first/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "刷新列表" }));
  expect(await screen.findByText(/archive · first/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "下一页" })).toBeNull();
});

it("reports malformed pages and refuses a stalled cursor", async () => {
  rpc
    .mockResolvedValueOnce(rows("wrong"))
    .mockResolvedValueOnce({ items: rows("alpha"), after: "alpha" })
    .mockResolvedValueOnce({ items: rows("alpha"), after: "alpha" });
  render(<ConnectorSettings payer="traveler" />);
  fireEvent.click(screen.getByRole("button", { name: "查看服务" }));
  expect(await screen.findByText(/无法读取可管理的服务/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "刷新列表" }));
  expect(await screen.findByText(/alpha · first/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "下一页" }));
  expect(await screen.findByText(/无法读取可管理的服务/)).toBeTruthy();
  expect(screen.queryByText(/alpha · first/)).toBeNull();
});

it("cancels obsolete requests and discards late results when the dream changes or closes", async () => {
  let stale: (value: unknown) => void = () => {};
  rpc
    .mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          stale = resolve;
        }),
    )
    .mockResolvedValueOnce({ items: rows("active") });
  const form = render(<ConnectorSettings payer="creator" dream="before" />);
  fireEvent.click(screen.getByRole("button", { name: "查看服务" }));
  await waitFor(() => expect(rpc).toHaveBeenCalledOnce());
  const oldSignal = rpc.mock.calls[0]?.[2] as AbortSignal;
  form.rerender(<ConnectorSettings payer="creator" dream="active" />);
  expect(oldSignal.aborted).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: "查看服务" }));
  expect(await screen.findByText(/active · first/)).toBeTruthy();
  await act(async () => {
    stale({ items: rows("before"), after: "late" });
  });
  expect(screen.queryByRole("button", { name: "下一页" })).toBeNull();
  expect(screen.getByText(/active · first/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "收起服务" }));
  expect((rpc.mock.calls[1]?.[2] as AbortSignal).aborted).toBe(true);
});
