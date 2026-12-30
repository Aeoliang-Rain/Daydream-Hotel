import { type Account, context } from "../../../platform/sdk/src/client";

const devicePermissions = new Set([
  "foregroundCamera",
  "foregroundMicrophone",
  "singleLocation",
  "continuousLocation",
  "clipboardWrite",
]);

function scope(me: Account) {
  if (
    me.product !== "traveler" ||
    !me.instance ||
    !me.id ||
    !me.context ||
    me.context !== context()
  )
    return;
  return JSON.stringify([me.product, me.instance, me.id, me.context]);
}

function selected(items: unknown): string[] {
  if (!Array.isArray(items)) return [];
  return [...new Set(items.filter((key) => devicePermissions.has(key)))];
}

// One active login per tab. Use the same channel for sending and receiving so
// the tab that completed the review does not receive its own notification.
let active: { key: string; channel: BroadcastChannel } | undefined;

export function watchDeviceWithdrawals(me: Account) {
  const key = scope(me);
  if (!key) return;
  const channel = new BroadcastChannel(`ddh:device-withdrawal:${key}`);
  const subscription = { key, channel };
  active = subscription;
  channel.onmessage = ({ data }) => {
    if (active !== subscription || key !== scope(me)) return;
    const revoked = selected(data?.revoked);
    if (revoked.length)
      window.dispatchEvent(new CustomEvent("hotel-device-revoked", { detail: { revoked } }));
  };
  return () => {
    if (active === subscription) active = undefined;
    channel.close();
  };
}

// The management response and a fresh account read must agree. Broadcasts
// can only stop an automatic device operation. They never update permissions.
export function announceDeviceWithdrawals(me: Account, items: unknown) {
  if (!active || active.key !== scope(me)) return;
  const choices: (Account["loginChoices"] & { localDenied?: unknown }) | undefined =
    me.loginChoices;
  const denied = selected(choices?.localDenied);
  const allowed = choices?.localAllowed;
  if (!Array.isArray(allowed)) return;
  const revoked = selected(items).filter((key) => denied.includes(key) && !allowed.includes(key));
  if (revoked.length) active.channel.postMessage({ revoked });
}
