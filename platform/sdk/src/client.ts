export { businessSession, type AttachedSurface } from "./business-session.js";
export type { BusinessRequest, BusinessDispatch } from "./local-business.js";
export {
  protocolPolicy,
  type ProtocolOperation,
  type ProtocolPolicy,
  type ProtocolStatus,
  type ProtocolReview,
} from "./protocol-policy.js";
export {
  manage,
  type Level,
  type Quota,
  type RuntimeBudget,
  type EffectiveLimits,
} from "./policy.js";
export {
  openCloudManage,
  checkManagePrompt,
  checkPrivacyPrompt,
  manageLocalPermissions,
  type CloudManageKind,
  type CloudManageRequest,
  type CloudManagePrompt,
  type ManagePromptStatus,
  type PrivacyPromptStatus,
  type LocalPermissionManageResult,
} from "./privacy.js";
import type { Transport } from "./host.js";
import {
  type CloudManageRequest,
  checkManagePrompt,
  checkPrivacyPrompt,
  manageLocalPermissions,
  openCloudManage,
} from "./privacy.js";
export type LoginMethod = "internal" | "external";
export type LoginPolicy = { modes: LoginMethod[]; revision: number };
export interface AccountRetention {
  rememberAccount: boolean;
  retainLocalData: boolean;
  keepLoggedIn: boolean;
  autoLogin: boolean;
  backgroundOnline: boolean;
  retainDeviceKeys: boolean;
}
export interface LoginChoices {
  cloudPrivacy: boolean;
  localPrivacy: boolean;
  device: boolean;
  pending?: boolean;
  preset?: string;
  retention?: AccountRetention;
  cloudAllowed?: string[];
  localAllowed?: string[];
  expires?: number;
}
export interface Account {
  /** Display hints only. The backend verifies identity and permissions on each call. */
  webCapabilities?: string[];
  route?: string;
  disconnected?: boolean;
  loginChoices?: LoginChoices;
  context?: string;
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
  detailsAvailable?: boolean;
  group?: string | null;
  icon?: string | null;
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
  protocols?: number[];
  protocolHeld?: boolean;
}
/** The hotel filters the entire live catalog, then applies stable ordering and bounds.
 * "types" lists individual entries grouped by category for host-only compatibility checks. */
export interface CatalogQuery {
  order?: "recent" | "featured" | "uses" | "online" | "rating" | "types";
  q?: string;
  ids?: readonly string[];
  category?: string;
  group?: string;
  protocol?: number;
  offset?: number;
  limit?: number;
}
export interface CatalogCategory {
  category: string;
  group: string;
  count: number;
}
export interface CatalogPage<T> {
  items: T[];
  offset: number;
  next?: number;
}
export const catalogBatchSize = 48;
export const catalogPageSize = 24;
type DirectoryQuery = Pick<CatalogQuery, "q" | "offset" | "limit">;

async function catalogPage<T>(
  call: Transport,
  query: CatalogQuery | (DirectoryQuery & { order: "directory" }),
): Promise<CatalogPage<T>> {
  const { limit = catalogPageSize, offset = 0 } = query;
  if (
    !Number.isSafeInteger(limit) ||
    limit < 1 ||
    limit >= catalogBatchSize ||
    !Number.isSafeInteger(offset) ||
    offset < 0 ||
    offset > 2_147_483_647
  )
    throw Error("INVALID_CATALOG");
  const rows = await call<T[]>("catalog", { ...query, offset, limit: limit + 1 });
  if (!Array.isArray(rows) || rows.length > limit + 1) throw Error("INVALID_RESPONSE");
  return {
    items: rows.slice(0, limit),
    offset,
    next: rows.length > limit ? offset + limit : undefined,
  };
}

let generation: string | undefined;
export function context() {
  return generation;
}
export function signedOut() {
  generation = undefined;
}
// This generation identifies UI state. It is never a credential. The browser
// worker authenticates the actual account, target, body and one-use request.
export function acceptWebContext(value: unknown) {
  if (typeof value !== "string" || !value || (generation && generation !== value))
    throw Error("ACCOUNT_CHANGED");
  generation = value;
}
export async function rpc<T>(
  command: string,
  data: unknown = {},
  signal?: AbortSignal,
): Promise<T> {
  const response = await fetch("./client/rpc", {
    method: "POST",
    // Allow a compatibility Web viewer to release its remote session on pagehide.
    keepalive: command === "close",
    headers: {
      "Content-Type": "application/json",
      "X-Daydream": "4",
      ...(generation ? { "X-Daydream-Context": generation } : {}),
    },
    body: JSON.stringify({ command, data }),
    signal,
    redirect: "error",
    credentials: "same-origin",
  });
  const text = await response.text();
  let parsed: unknown;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      if (response.ok) throw Error("INVALID_RESPONSE");
    }
  } else if (response.ok) {
    throw Error("INVALID_RESPONSE");
  }
  const obj = parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {};
  if (!response.ok) {
    const code =
      typeof obj.error === "string"
        ? obj.error
        : response.status === 408
          ? "REQUEST_TIMEOUT"
          : response.status === 502 || response.status === 503
            ? "UPSTREAM_UNAVAILABLE"
            : "REQUEST_FAILED";
    const err = Error(code);
    if (response.status === 409 && code === "MLS_EPOCH_CONFLICT") {
      Object.assign(err, {
        error: code,
        currentEpoch: obj.currentEpoch,
        missingCommits: obj.missingCommits,
      });
    }
    throw err;
  }
  if (command === "me" && typeof obj.context === "string") {
    acceptWebContext(obj.context);
  }
  return parsed as T;
}
export function client(call: Transport = rpc) {
  return {
    loginPolicy: () => call<LoginPolicy>("loginPolicy"),
    setLoginPolicy: (policy: LoginPolicy) => call<LoginPolicy>("setLoginPolicy", policy),
    account: () => call<Account>("me"),
    catalog: (query: CatalogQuery = {}) => call<Listing[]>("catalog", query),
    catalogPage: (query: CatalogQuery = {}) => catalogPage<Listing>(call, query),
    catalogCategories: (query: DirectoryQuery = {}) =>
      catalogPage<CatalogCategory>(call, { ...query, order: "directory" }),
    // Absence from a list page carries no information about another ID.
    listing: async (id: string) => {
      const rows = await call<Listing[]>("catalog", { ids: [id], limit: 1 });
      return rows.find((item) => item.id === id);
    },
    // A favorite list is already bounded by the account contract. Keep its exact order
    // even though batches arrive sorted by publication and some entries may be withdrawn.
    listings: async (ids: readonly string[]) => {
      if (ids.length > 500) throw Error("INVALID_CATALOG");
      const unique = Array.from(new Set(ids));
      const found = new Map<string, Listing>();
      for (let from = 0; from < unique.length; from += catalogBatchSize) {
        const batch = unique.slice(from, from + catalogBatchSize);
        const rows = await call<Listing[]>("catalog", { ids: batch, limit: batch.length });
        for (const item of rows) if (batch.includes(item.id)) found.set(item.id, item);
      }
      return unique.flatMap((id) => found.get(id) ?? []);
    },
    favorites: (ids: string[], revision: number) =>
      call<{ revision: number }>("favorites", { ids, revision }),
    reviews: (dream: string) =>
      call<
        {
          id: string;
          text: string;
          score: number;
          revision: number;
          updated: string;
          mine: boolean;
          hidden: boolean;
        }[]
      >("reviews", { dream }),
    review: (dream: string, text: string, score: number, revision = 0) =>
      call("review", { dream, text, score, revision }),
    deleteReview: (dream: string, revision: number) => call("deleteReview", { dream, revision }),
    openCloudManage: (params?: CloudManageRequest) => openCloudManage(call, params),
    checkManagePrompt: (prompt: string) => checkManagePrompt(call, prompt),
    checkPrivacyPrompt: (prompt: string) => checkPrivacyPrompt(call, prompt),
    manageLocalPermissions: (params?: { object?: string }) => manageLocalPermissions(call, params),
  };
}

export { attachments, type FolderTransport } from "./files.js";
