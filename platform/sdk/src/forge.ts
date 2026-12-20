import type { Transport } from "./host.js";

export type ForgeMode = "request" | "allow" | "deny";
export type ForgeStamp = { service: string; generation: number };
export type ForgeSelection = ForgeStamp & {
  dream: string;
  repository: string;
  revision: string;
  version: string;
  snapshot: string;
};
export type SourcePreview = ForgeSelection & {
  name: string;
  private: boolean;
  mode: ForgeMode;
};
export type ForgeRequest = Omit<ForgeSelection, keyof ForgeStamp> & {
  id: string;
  title: string;
  requestedBy: string;
  requested: string;
  scope: "once" | "ongoing" | "until" | null;
  expires: string | null;
  status: "pending" | "approved" | "rejected" | "revoked" | "used" | "expired" | "superseded";
};
export type ForgeDecision =
  | { status: "approved"; scope: "once" | "ongoing" }
  | { status: "approved"; scope: "until"; until: number }
  | { status: "rejected" | "revoked" };
export type ForgePolicy = ForgeStamp & { enabled: true; mode: ForgeMode; requests: ForgeRequest[] };
export type ForgeState = (ForgePolicy | { enabled: false; requests: [] }) & {
  publicGitOrigin?: string;
  gitSupported?: boolean;
  community?: boolean;
};
export function forge(call: Transport) {
  return {
    state: () => call<ForgeState>("forgeState"),
    preview: (dream: string, revision: string) =>
      call<SourcePreview>("previewForge", { dream, revision }),
    request: (selection: SourcePreview) =>
      call<SourcePreview & { id: string }>("askForge", selection),
    configure: ({ service, generation }: ForgeStamp, mode: ForgeMode) =>
      call<ForgeStamp & { mode: ForgeMode }>("forgeMode", { service, generation, mode }),
    decide: ({ service, generation }: ForgeStamp, id: string, decision: ForgeDecision) =>
      call<ForgeStamp & { id: string; status: ForgeDecision["status"] }>("decideForge", {
        service,
        generation,
        id,
        ...decision,
      }),
  };
}
