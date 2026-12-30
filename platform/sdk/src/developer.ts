export { type BusinessIntent, type BusinessRoute, localPolicySource } from "./local-business.js";
import { forge } from "./forge.js";
export * from "./forge.js";
export * from "./migration.js";
export { manage } from "./policy.js";
import type { Transport } from "./host.js";
export type OriginReceipt = {
  instanceId: string;
  immutableUpstreamAppId: string;
  revision: string;
  packageManifestDigest: string;
  source: string;
  format: "daydream.dream/1";
  signature: string;
};
export type Project = {
  origin?: OriginReceipt | null;
  id: string;
  slug: string;
  title: string;
  source: string;
  current_digest: string | null;
};
export type BuildSettings = {
  allowRust: boolean;
  allowWasm: boolean;
  rustOnline: boolean;
  revision: number;
};
export type Build = {
  failure?: string;
  recipe?: {
    revision: string;
    source: string;
    settings: number;
    approvedSettings?: number;
    layers: Record<
      string,
      {
        wasm: string;
        source?: string;
        lock?: string;
        toolchain?: string;
        target?: string;
        sdk?: string;
      }
    >;
  };
  id: string;
  dream_id: string;
  revision: string;
  status: string;
  runId?: string;
  attempt?: number;
  phase?: "fetch" | "compile";
  finished?: string;
  digest: string | null;
  version?: string;
  protocolVersion?: number;
  sdkVersion?: string;
  manifestVersion?: number;
  revoked?: boolean;
  until_time?: string;
  created: string;
  published: boolean;
};
export type StudioCandidate = { dream: string; digest: string };
export type StudioReview = StudioCandidate & {
  job: string;
  revision: string;
  inputSha256: string;
  terms: string;
};
export type StudioCapabilities = Omit<StudioReview, "terms"> & {
  base: string | null;
  terms: string | null;
  version: string;
  host: { capabilities: boolean; publish: boolean; compileLocal: boolean; tools: boolean };
  instance: BuildSettings;
  authorization: { queue: boolean; publish: boolean };
  quota: { pending: number; limit: number; remaining: number };
  candidate: {
    current: boolean;
    enabled: boolean;
    protocol: boolean;
    input: boolean;
    signed: boolean;
    sourcePolicy: boolean;
    eligible: boolean;
    recheckAtPublish: true;
  };
};
export type StudioToolCapabilities = StudioCapabilities & {
  tool: { publish: boolean; perMinute: number; remaining: number; expiresIn: number };
};
export type PrivacyCorrection = {
  resource: string;
  fromDigest: string;
  toDigest: string;
};
export function developer(call: Transport) {
  return {
    forge: forge(call),
    buildPolicy: () => call<BuildSettings>("buildPolicy"),
    setBuildPolicy: (data: Omit<BuildSettings, "rustOnline">) =>
      call<BuildSettings>("setBuildPolicy", data),
    projects: () => call<Project[]>("projects"),
    originReceipt: (dream: string) => call<OriginReceipt>("originReceipt", { dream }),
    importOrigin: (
      receipt: OriginReceipt,
      action:
        | { title: string; slug: string; summary: string; category: string }
        | { dream: string; base: string },
    ) => call<{ id: string }>("importOrigin", { ...action, receipt }),
    renameDream: (dream: string, base: string, slug: string) =>
      call<{ id: string }>("renameDream", { dream, base, slug }),
    create: (data: {
      title: string;
      slug: string;
      source: string;
      summary: string;
      category: string;
    }) => call<{ id: string }>("create", data),
    queue: (dream: string, revision: string) => call<{ id: string }>("queue", { dream, revision }),
    cancelBuild: (dream: string, id: string, runId: string) =>
      call<{ cancelled: true }>("cancelBuild", { dream, id, runId }),
    jobs: (dream?: string) => call<Build[]>("jobs", dream === undefined ? {} : { dream }),
    capabilities: (dream: string, digest: string) =>
      call<StudioCapabilities>("studioCapabilities", { dream, digest }),
    releaseDetails: (dream: string, digest: string) =>
      call<{
        revision: string;
        digest: string;
        manifest: Record<string, unknown>;
        recordTables: import("./records.js").PublishedTables;
      }>("releaseDetails", { dream, digest }),
    withdraw: (dream: string, base: string) =>
      call<{ withdrawn: true }>("withdraw", { dream, base }),
    publish: (
      dream: string,
      digest: string,
      base: string | null,
      policy: "compatible" | "revoke" | "force" | "deadline",
      until?: number,
      privacyCorrections?: readonly PrivacyCorrection[],
    ) =>
      call<StudioReview & { publisher: string }>("publish", {
        dream,
        digest,
        base,
        policy,
        until,
        ...(privacyCorrections?.length ? { privacyCorrections } : {}),
      }),
  };
}
