import { forge } from "./forge.js";
export * from "./forge.js";
export * from "./migration.js";
export { manage } from "./policy.js";
import type { Transport } from "./host.js";
export type Project = {
  id: string;
  slug: string;
  title: string;
  source: string;
  current_digest: string | null;
};
export type Build = {
  id: string;
  dream_id: string;
  revision: string;
  status: string;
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
export function developer(call: Transport) {
  return {
    forge: forge(call),
    projects: () => call<Project[]>("projects"),
    create: (data: {
      title: string;
      slug: string;
      source: string;
      summary: string;
      category: string;
    }) => call<{ id: string }>("create", data),
    queue: (dream: string, revision: string) => call<{ id: string }>("queue", { dream, revision }),
    jobs: (dream?: string) => call<Build[]>("jobs", dream === undefined ? {} : { dream }),
    releaseDetails: (dream: string, digest: string) =>
      call<{ revision: string; digest: string; manifest: Record<string, unknown> }>(
        "releaseDetails",
        { dream, digest },
      ),
    withdraw: (dream: string, base: string) =>
      call<{ withdrawn: true }>("withdraw", { dream, base }),
    publish: (
      dream: string,
      digest: string,
      base: string | null,
      policy: "compatible" | "revoke" | "force" | "deadline",
      until?: number,
    ) => call("publish", { dream, digest, base, policy, until }),
  };
}
