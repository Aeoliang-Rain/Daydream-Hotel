import { EffectiveLimitsSchema } from "@daydream/contracts";
import { apiFetch } from "@daydream/sdk/host";

export async function loadLimitPolicy(signal: AbortSignal) {
  return EffectiveLimitsSchema.parse(await apiFetch("/api/v1/miniapps/limits", { signal }));
}
