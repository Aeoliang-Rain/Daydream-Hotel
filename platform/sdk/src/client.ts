export { manage } from "./policy.js";
import type { Transport } from "./host.js";
export type LoginMethod = "internal" | "external";
export type LoginPolicy = { modes: LoginMethod[]; revision: number };
export interface Account {
  id: string;
  name: string;
  revision: number;
  favorites: string[];
  instance: string;
  product: "traveler" | "studio" | "admin";
  version: string;
  channel: string;
}
export interface Listing {
  id: string;
  title: string;
  summary: string;
  slug: string;
  category: string;
  version: string;
  digest: string;
  recommended: boolean;
  published: string;
  rating: number | null;
  uses: number;
  online: number;
  manifest: Record<string, unknown>;
}
export async function rpc<T>(
  command: string,
  data: unknown = {},
  signal?: AbortSignal,
): Promise<T> {
  const response = await fetch("/client/rpc", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Daydream": "4" },
    body: JSON.stringify({ command, data }),
    signal,
    redirect: "error",
    credentials: "same-origin",
  });
  const result = await response.json();
  if (!response.ok) throw Error(result.error ?? "REQUEST_FAILED");
  return result;
}
export function client(call: Transport = rpc) {
  return {
    loginPolicy: () => call<LoginPolicy>("loginPolicy"),
    setLoginPolicy: (policy: LoginPolicy) => call<LoginPolicy>("setLoginPolicy", policy),
    account: () => call<Account>("me"),
    catalog: () => call<Listing[]>("catalog"),
    favorites: (ids: string[], revision: number) =>
      call<{ revision: number }>("favorites", { ids, revision }),
    reviews: (dream: string) => call<{ text: string; score: number }[]>("reviews", { dream }),
    review: (dream: string, text: string, score: number) => call("review", { dream, text, score }),
  };
}
