import type { Transport } from "./host.js";
import { type RecordContext, cloudRecords } from "./records.js";

export type CloudPrompt = {
  state: "pending";
  id: string;
  mode: "external" | "internal";
  transport: "direct" | "tunnel";
  url: string;
  expires: number;
};
export type CloudDecision<T> = { state: "approved"; value: T } | CloudPrompt;
export type CloudPreference = {
  object: string;
  resource: string;
  dream: string;
  title: string;
  updated: string;
  declaration: { purpose: string; contents: string[]; revision: number };
};

export function cloudPreferences(call: Transport) {
  return {
    list: () => call<CloudPreference[]>("privacyPreferences"),
    forget: (object: string) => call<{ cleared: boolean }>("forgetPrivacy", { object }),
  };
}

/** Host-only transport. The provided renderer opens the exact, verified
 * HTTPS destination in its proper trusted context. It cannot grant access;
 * the hotel checks the independent identity page on every poll. */
export async function startCloudSession(
  call: Transport,
  context: RecordContext,
  source: string,
  open: (prompt: CloudPrompt) => Promise<void>,
  signal?: AbortSignal,
) {
  const { dream, digest, version, epoch, hostSdkVersion } = context;
  const fixed = {
    dream,
    digest,
    version,
    epoch,
    hostSdkVersion,
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
  };
  const { run } = await call<{ run: string }>("startPrivacyRun", { ...fixed, source });
  let active = true;
  const cancel = (prompt: string) => call("cancelPrivacy", { ...fixed, run, prompt });
  const request = async <T>(
    resource: string,
    operation: unknown,
    id = crypto.randomUUID() as string,
  ) => {
    if (!active) throw Error("PRIVACY_CONTEXT_CHANGED");
    const selection = {
      ...fixed,
      run,
      resource,
      operation: structuredClone(operation),
      request: id,
    };
    signal?.throwIfAborted();
    let response = await call<CloudDecision<T>>("privacyRead", selection);
    if (response.state === "approved") {
      signal?.throwIfAborted();
      if (!active) throw Error("PRIVACY_CONTEXT_CHANGED");
      return response.value;
    }
    const prompt = response.id;
    try {
      const target = new URL(response.url);
      if (
        target.protocol !== "https:" ||
        target.href !== `${target.origin}/_ddh/privacy/${prompt}` ||
        !active
      )
        throw Error("PRIVACY_CONTEXT_CHANGED");
      signal?.throwIfAborted();
      await open(response);
      while (active) {
        signal?.throwIfAborted();
        response = await call<CloudDecision<T>>("privacyRead", { ...selection, prompt });
        signal?.throwIfAborted();
        if (!active) break;
        if (response.state === "approved") return response.value;
        if (response.id !== prompt || response.expires <= Date.now() / 1000)
          throw Error("PRIVACY_EXPIRED");
        await new Promise((resolve) => setTimeout(resolve, 500));
      }
      throw Error("PRIVACY_CONTEXT_CHANGED");
    } catch (error) {
      await cancel(prompt).catch(() => {});
      throw error;
    }
  };
  return {
    run,
    records: (resource: string) =>
      cloudRecords(call, context, resource, <T>(operation: unknown) =>
        request<T>(resource, operation),
      ),
    request,
    async close() {
      if (!active) return;
      active = false;
      await call("endPrivacyRun", { ...fixed, run });
    },
  };
}
