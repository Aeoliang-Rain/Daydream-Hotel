import { useEffect, useState } from "react";
import type { Listing } from "../../../platform/sdk/src/client";
import type { Environment } from "../../../platform/sdk/src/index";
import { type HostPolicy, requiresPolicy } from "./ShelfCompatibility";
import { rpc } from "./connection";
import { startVisiblePoll } from "./useVisiblePoll";

export async function readHostPolicy(id: string, signal?: AbortSignal): Promise<HostPolicy> {
  const policy = await rpc<HostPolicy>("capabilities", { dream: id }, signal);
  if (
    !Array.isArray(policy?.available) ||
    !policy.available.every((cap) => typeof cap === "string")
  )
    throw Error("CAPABILITIES_UNAVAILABLE");
  return policy;
}

/** Only entries declaring mandatory capabilities require an extra lookup.
 * Cancel obsolete pages, bound concurrency and never grant from this cache. */
export function useShelfPolicies(items: Listing[], env?: Environment) {
  const [policies, publish] = useState(new Map<string, HostPolicy>());
  const targets = JSON.stringify(
    env ? items.filter((entry) => requiresPolicy(entry, env)).map((e) => [e.id, e.digest]) : [],
  );
  useEffect(() => {
    const ids = (JSON.parse(targets) as [string, string][]).map(([id]) => id);
    const empty = new Map(ids.map((id) => [id, { available: [] } as HostPolicy]));
    publish(empty);
    if (!ids.length) return;
    const poller = startVisiblePoll(
      async (signal) => {
        const pending = [...ids];
        const result = new Map(empty);
        async function fetchNext() {
          while (!signal.aborted) {
            const id = pending.shift();
            if (!id) return;
            try {
              result.set(id, await readHostPolicy(id, signal));
            } catch {
              // Missing policy is never a positive eligibility decision.
            }
          }
        }
        await Promise.all(Array.from({ length: Math.min(ids.length, 4) }, fetchNext));
        if (!signal.aborted) publish(result);
      },
      { intervalMs: 30000 },
    );
    return () => poller.stop();
  }, [targets]);
  return policies;
}
