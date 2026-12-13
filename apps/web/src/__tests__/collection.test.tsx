import { useMiniAppCollection } from "@daydream/sdk";
import { MiniAppScopeProvider, setGuestRpc } from "@daydream/sdk/host";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function collection(repeatCursor = false, fetchAll = true) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string) => {
      const page = Number(new URL(path, "http://localhost").searchParams.get("cursor") ?? 1);
      return Response.json({
        ok: true,
        data: [{ id: String(page), data: { votes: page }, createdBy: { avatarUrl: null } }],
        meta: {
          nextCursor: repeatCursor ? "2" : page < 26 ? String(page + 1) : null,
          hasMore: page < 26,
        },
      });
    }),
  );
  setGuestRpc(async (_op, params) => {
    const { data, meta } = await (
      await fetch(`/?cursor=${(params as { cursor: string }).cursor ?? 1}`)
    ).json();
    return { data, meta };
  }, 1048576);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return renderHook(() => useMiniAppCollection("ideas", { limit: 1, fetchAll }), {
    wrapper: ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>
        <MiniAppScopeProvider slug="fixture">{children}</MiniAppScopeProvider>
      </QueryClientProvider>
    ),
  }).result;
}

describe("collection pagination", () => {
  it("includes the highest ranked record on page 26", async () => {
    const result = collection();
    await waitFor(() => expect(result.current.records).toHaveLength(26));
    expect(result.current.records[25]?.data.votes).toBe(26);
  });

  it("rejects a repeated cursor without returning a partial ranking", async () => {
    const result = collection(true);
    await waitFor(() => expect(result.current.error?.message).toContain("游标"));
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(result.current.records).toEqual([]);
  });

  it("only reads the first page when fetchAll is disabled", async () => {
    const result = collection(false, false);
    await waitFor(() => expect(result.current.records).toHaveLength(1));
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});
