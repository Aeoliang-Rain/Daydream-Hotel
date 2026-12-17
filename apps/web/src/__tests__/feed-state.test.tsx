import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { FeedView } from "../shell/FeedView.js";
const request = vi.hoisted(() => vi.fn());
vi.mock("@daydream/sdk/host", () => ({ apiFetchPaginated: request }));
vi.mock("../shell/registry.js", () => ({ useRegistry: () => ({}) }));
afterEach(cleanup);
it("动态失败允许重试，成功读到空列表后才显示空态", async () => {
  request
    .mockRejectedValueOnce(new Error("offline"))
    .mockResolvedValueOnce({ data: [], meta: { hasMore: false } });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <FeedView />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const retry = await screen.findByRole("button", { name: "重试" });
  expect(screen.queryByText("暂时还没有共创动态")).toBeNull();
  fireEvent.click(retry);
  expect(await screen.findByText("暂时还没有共创动态")).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(request).toHaveBeenCalledTimes(2);
  client.clear();
});
