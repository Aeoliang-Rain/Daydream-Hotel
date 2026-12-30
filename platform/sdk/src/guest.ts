/** Only portable request constructors. No account, transport or tool credentials. */
export {
  compute,
  type ComputeStatus,
  type ComputeTask,
  type ComputeAction,
  type ModuleAccess,
} from "./compute.js";
export {
  appUpdates,
  limitsRequest,
  type Invocation,
  type Transition,
  type ViewModel,
} from "./program.js";
export {
  background,
  type BackgroundMode,
  type BackgroundTarget,
  type BackgroundLimits,
  type BackgroundActivity,
  type LifecycleEvent,
} from "./background.js";
export { capture, captureScope } from "./capture.js";
export {
  attachmentAccess,
  type AttachmentGrant,
  type AttachmentPolicy,
} from "./attachment-access.js";
export { clipboard } from "./clipboard.js";
export { location, locationVisibility } from "./location.js";
export { net } from "./network.js";
export type { EffectiveLimits } from "./policy.js";
export { notifications } from "./push.js";
export { dreamMembers, type DreamMember, type MemberPage } from "./members.js";
export { recordCache, type CachedEntry } from "./record-cache.js";
export { mls } from "./mls-guest.js";
export { sync } from "./sync-guest.js";
export { peers } from "./peer.js";

/** A frontend interaction supplies business intent only. Never include a
 * client credential, module id, permission decision or transport request. */
export function intent(
  name: string,
  input: Record<string, unknown> = {},
): import("./program.js").Invocation {
  return { name, version: 1, input };
}
