import {
  type CatalogCategory,
  type CatalogPage,
  type CatalogQuery,
  type Listing,
  client,
} from "../../../platform/sdk/src/client";
import { rpc } from "./connection";

export type ShelfQuery =
  | { kind: "saved"; ids: string[]; offline: boolean }
  | { kind: "detail"; id: string }
  | { kind: "directory"; q: string; compatible: boolean }
  | { kind: "search"; q: string; category?: string; group?: string }
  | { kind: "chart"; q: string; rank: string }
  | { kind: "lobby"; rank: string };
export type ShelfSource = "list" | "rank" | "featured" | "directory";
type Feed<T> = Pick<CatalogPage<T>, "items" | "next">;
export interface ShelfResult {
  list: Feed<Listing>;
  rank: Feed<Listing>;
  featured: Feed<Listing>;
  directory: Feed<CatalogCategory>;
}
export function emptyShelf(): ShelfResult {
  return {
    list: { items: [] },
    rank: { items: [] },
    featured: { items: [] },
    directory: { items: [] },
  };
}
function ranking(rank: string): CatalogQuery["order"] {
  return rank === "使用榜" ? "uses" : rank === "在线榜" ? "online" : "rating";
}

// The live list can move between pages. Keep a single up-to-date card per ID.
function merge<T>(previous: Feed<T>, incoming: CatalogPage<T>, key: (item: T) => string): Feed<T> {
  const entries = new Map(previous.items.map((row) => [key(row), row]));
  for (const row of incoming.items) entries.set(key(row), row);
  return { items: Array.from(entries.values()), next: incoming.next };
}

export async function readShelf(
  query: ShelfQuery,
  signal: AbortSignal,
  append?: { source: ShelfSource; previous: ShelfResult },
): Promise<ShelfResult> {
  const api = client(<T>(command: string, data?: unknown) => {
    signal.throwIfAborted();
    return rpc<T>(command, data, signal);
  });
  const result = append ? { ...append.previous } : emptyShelf();
  async function page(source: Exclude<ShelfSource, "directory">, options: CatalogQuery) {
    if (append && (source !== append.source || result[source].next === undefined)) return;
    const rows = await api.catalogPage({ ...options, offset: result[source].next ?? 0 });
    result[source] = merge(result[source], rows, (row) => row.id);
  }
  switch (query.kind) {
    case "detail": {
      const current = await api.listing(query.id);
      result.list.items = current ? [current] : [];
      break;
    }
    case "saved":
      // Offline installations may also contain items outside the current favorite set.
      if (query.offline) await page("list", {});
      else result.list.items = await api.listings(query.ids);
      break;
    case "search":
      await page("list", { q: query.q, category: query.category, group: query.group });
      break;
    case "directory":
      if (query.compatible) {
        // Only the host can measure display and input compatibility.
        await page("list", { order: "types", q: query.q });
      } else {
        const rows = await api.catalogCategories({
          q: query.q,
          offset: result.directory.next ?? 0,
        });
        result.directory = merge(result.directory, rows, (row) =>
          JSON.stringify([row.group, row.category]),
        );
      }
      break;
    case "chart":
      await page("rank", { order: ranking(query.rank), q: query.q });
      break;
    case "lobby":
      await Promise.all([
        page("list", { order: "recent" }),
        page("featured", { order: "featured" }),
        page("rank", { order: ranking(query.rank) }),
      ]);
      break;
  }
  return result;
}
