import type { Transport } from "./host.js";
import type { Invocation } from "./program.js";
import type { RecordContext } from "./records.js";
export type NotificationKind = "instant" | "scheduled" | "remote";
export type PushChannel = "hotel" | "system" | "selfHosted";
export type NotificationCategory = {
  id: string;
  label: string;
  path: string;
  kinds: NotificationKind[];
  layers: string[];
};
export type NotificationState = Partial<Record<NotificationKind, string>>;
export type NotificationPreference = {
  /** Long-term allows. A mode in neither list is eligible for an on-demand prompt. */
  kinds: NotificationKind[];
  /** An explicit refusal also takes precedence over an interactive login preset. */
  denied?: NotificationKind[];
  muted: boolean;
  from: number;
  to: number;
  utcOffset: number;
  perHour: number;
  /** Pseudonymous member IDs in the current dream only. */
  senders: string[];
};
export type NotificationSettings = {
  category: NotificationCategory;
  preference?: NotificationPreference;
  state: NotificationState;
  /** Present on save. Only these modes of this category were cleared. */
  cleared?: NotificationKind[];
};
export type PushDevice = {
  selected: PushChannel | null;
  channels: { channel: PushChannel; enabled: boolean; configured: boolean }[];
};
export type PushItem = Pick<RecordContext, "dream" | "digest" | "epoch"> & {
  id: string;
  category: string;
};

/** Only the trusted host may supply identity, change preferences and redeem
 * wake signals. These RPCs are never exposed as guest invocations. */
export function notificationPreferences(call: Transport, ctx: RecordContext) {
  return {
    list: () =>
      call<{ items: NotificationSettings[] }>("notifications", { ...ctx, op: "settings" }),
    save: (category: string, preference: NotificationPreference) =>
      call<NotificationSettings>("notifications", { ...ctx, op: "save", category, preference }),
  };
}
export function pushDelivery(call: Transport) {
  return {
    device: () => call<PushDevice>("pushDevice", { op: "list" }),
    local: () => call<{ channel: "hotel" }>("pushDevice", { op: "bind", channel: "hotel" }),
    forget: () => call("pushDevice", { op: "forget" }),
    pull: () => call<{ items: PushItem[] }>("pushInbox", { op: "pull" }),
    click: (id: string) => call<PushItem>("pushInbox", { op: "click", id }),
    read: (id: string) => call("pushInbox", { op: "ack", id }),
  };
}
function action(op: string, input: Record<string, unknown>): Invocation {
  return { name: `notifications.${op}`, version: 1, input };
}
/** Guest descriptors reference a signed category, never a provider, arbitrary
 * URL, raw account identifier or preview body. A schedule requires a receipt
 * from the host operating system. */
export const notifications = {
  status: (category: string) => action("status", { category }),
  send: (category: string, member?: string) =>
    action("send", { category, ...(member ? { member } : {}) }),
  schedule: (category: string, at: number) => action("schedule", { category, at }),
  cancel: (id: string, category?: string) =>
    action("cancel", { id, ...(category ? { category } : {}) }),
  listScheduled: (category?: string) => action("listScheduled", category ? { category } : {}),
};
