import { useCollection } from "@daydream/sdk/react";
import { type MockHost, MockHostProvider, createMockHost } from "@daydream/sdk/testing";
import { cleanup, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it } from "vitest";

afterEach(() => {
  cleanup();
});

function wrap(host: MockHost) {
  return function Wrapper({ children }: { children: ReactNode }) {
    return <MockHostProvider host={host}>{children}</MockHostProvider>;
  };
}

type Idea = Record<string, unknown> & {
  title: string;
  votes?: number;
};

describe("collection pagination and live updates", () => {
  it("loads every page in order when fetchAll is enabled", async () => {
    const host = createMockHost({
      app: { slug: "probe" },
      collections: {
        ideas: [
          { data: { title: "one", votes: 1 }, createdAt: "2026-01-01T00:00:00.000Z" },
          { data: { title: "two", votes: 2 }, createdAt: "2026-01-02T00:00:00.000Z" },
          { data: { title: "three", votes: 3 }, createdAt: "2026-01-03T00:00:00.000Z" },
        ],
      },
    });
    const { result, unmount } = renderHook(
      () => useCollection<Idea>("ideas", { limit: 1, fetchAll: true }),
      { wrapper: wrap(host) },
    );
    await waitFor(() => expect(result.current.isLoading).toBe(false));
    await waitFor(() => expect(result.current.records).toHaveLength(3));
    expect(result.current.records.map((record) => record.data.title)).toEqual([
      "three",
      "two",
      "one",
    ]);
    expect(result.current.items).toEqual(result.current.records);
    expect(result.current.data).toEqual(result.current.records);
    unmount();
  });

  it("rejects a repeated cursor without returning a partial ranking", async () => {
    const host = createMockHost({ app: { slug: "probe" } });
    const originalRpc = host.rpc.bind(host);
    let pages = 0;
    Object.assign(host, {
      rpc: async (op: string, args?: unknown) => {
        if (op === "collection.list") {
          pages++;
          return {
            data: [
              {
                id: `00000000-0000-4000-8000-00000000000${pages}`,
                appSlug: "probe",
                collection: "ideas",
                data: { title: "one", votes: 1 },
                accessPolicy: "members_read",
                createdBy: {
                  id: "11111111-1111-4111-8111-111111111111",
                  displayName: "Tester",
                  avatarUrl: null,
                },
                updatedBy: {
                  id: "11111111-1111-4111-8111-111111111111",
                  displayName: "Tester",
                  avatarUrl: null,
                },
                version: 1,
                createdAt: "2026-01-01T00:00:00.000Z",
                updatedAt: "2026-01-01T00:00:00.000Z",
              },
            ],
            meta: { hasMore: true, nextCursor: "2" },
          };
        }
        return originalRpc(op, args);
      },
    });
    const { result, unmount } = renderHook(
      () => useCollection<Idea>("ideas", { limit: 1, fetchAll: true }),
      { wrapper: wrap(host) },
    );
    await waitFor(() => expect(result.current.error).toBeTruthy());
    expect(result.current.error?.code).toBe("VALIDATION_FAILED");
    expect(result.current.error?.message).toContain("游标");
    expect(pages).toBe(2);
    expect(result.current.records).toEqual([]);
    unmount();
  });

  it("only reads the first page when fetchAll is disabled", async () => {
    const host = createMockHost({
      app: { slug: "probe" },
      collections: {
        ideas: [
          { data: { title: "one", votes: 1 }, createdAt: "2026-01-01T00:00:00.000Z" },
          { data: { title: "two", votes: 2 }, createdAt: "2026-01-02T00:00:00.000Z" },
        ],
      },
    });
    const { result, unmount } = renderHook(
      () => useCollection<Idea>("ideas", { limit: 1, fetchAll: false }),
      { wrapper: wrap(host) },
    );
    await waitFor(() => expect(result.current.records).toHaveLength(1));
    expect(host.requests.filter((request) => request.op === "collection.list")).toHaveLength(1);
    unmount();
  });

  it("subscribes for live collection updates and cleans up on unmount", async () => {
    const host = createMockHost({
      app: { slug: "probe" },
      collections: {
        ideas: [{ data: { title: "seed", votes: 1 } }],
      },
    });
    const { result, rerender, unmount } = renderHook(
      ({ live }: { live: boolean }) => useCollection<Idea>("ideas", { live, fetchAll: true }),
      { initialProps: { live: true }, wrapper: wrap(host) },
    );
    await waitFor(() => expect(result.current.records).toHaveLength(1));
    await waitFor(() => expect(host.collections.subscribed.get("ideas")).toBe(1));
    await result.current.create({ title: "created", votes: 2 });
    await waitFor(() =>
      expect(result.current.records.some((record) => record.data.title === "created")).toBe(true),
    );
    expect(host.collections.subscribed.get("ideas")).toBe(1);
    rerender({ live: false });
    await waitFor(() => expect(host.collections.subscribed.has("ideas")).toBe(false));
    unmount();
  });
});
