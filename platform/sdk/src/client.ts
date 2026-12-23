export {
  protocolPolicy,
  type ProtocolOperation,
  type ProtocolPolicy,
  type ProtocolStatus,
  type ProtocolReview,
} from "./protocol-policy.js";
export { manage } from "./policy.js";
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
let generation: string | undefined;
export function context() {
  return generation;
}
export function signedOut() {
  generation = undefined;
}
export async function rpc<T>(
  command: string,
  data: unknown = {},
  signal?: AbortSignal,
): Promise<T> {
  const response = await fetch("./client/rpc", {
    method: "POST",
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
    if (generation && generation !== obj.context) throw Error("ACCOUNT_CHANGED");
    generation = obj.context;
  }
  return parsed as T;
}
export function client(call: Transport = rpc) {
  return {
    loginPolicy: () => call<LoginPolicy>("loginPolicy"),
    setLoginPolicy: (policy: LoginPolicy) => call<LoginPolicy>("setLoginPolicy", policy),
    account: () => call<Account>("me"),
    catalog: () => call<Listing[]>("catalog"),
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
