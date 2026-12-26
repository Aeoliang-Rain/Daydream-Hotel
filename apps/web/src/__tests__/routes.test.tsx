import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { App } from "../App.js";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
it("handles an unlisted room across refresh and returns plural paths to the lobby", async () => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  vi.stubGlobal("fetch", async (path: string) => {
    const list =
      path.includes("/collections/") || path.includes("/social/feed") || path.includes("/members");
    const data = path.endsWith("/auth/me")
      ? { id: "1", username: "test", displayName: "tester", passkeys: [] }
      : path.endsWith("lobby-meta")
        ? { apps: {}, favorites: [] }
        : list
          ? []
          : { value: null, version: 0 };
    return Response.json({ ok: true, data, meta: { hasMore: false, nextCursor: null } });
  });
  for (const path of ["/app/unlisted", "/app/unlisted", "/apps/unlisted"]) {
    history.replaceState(null, "", path);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const view = render(
      <QueryClientProvider client={client}>
        <App />
      </QueryClientProvider>,
    );
    if (path.startsWith("/app/")) {
      expect(
        await screen.findByText("清单加载失败，点击重试", undefined, { timeout: 5000 }),
      ).toBeTruthy();
    } else await waitFor(() => expect(location.pathname).toBe("/"), { timeout: 5000 });
    view.unmount();
    client.clear();
  }
});
