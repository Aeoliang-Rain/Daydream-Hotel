import type { Account } from "../../../platform/sdk/src/client";
import type { Invocation } from "../../../platform/sdk/src/program";
import type {
  NotificationCategory,
  NotificationState,
  PushItem,
} from "../../../platform/sdk/src/push";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { native, post, rpc } from "./connection";

export const changed = "daydream-notifications";
type Notice = {
  account: string;
  instance: string;
  dream: string;
  digest: string;
  epoch: number;
  category: string;
};
const routes = new Map<string, string>();
function key(item: Notice) {
  return JSON.stringify([item.account, item.instance, item.dream, item.digest, item.epoch]);
}
export function enter(me: Account, item: PushItem) {
  const k = key({ ...item, account: me.id, instance: me.instance });
  routes.set(k, item.category);
  window.dispatchEvent(new Event("hotel-notification"));
  window.setTimeout(() => {
    if (routes.get(k) === item.category) routes.delete(k);
  }, 15000);
}
export function route(me: Account, ctx: RecordContext, categories?: NotificationCategory[]) {
  const k = key({ ...ctx, account: me.id, instance: me.instance, category: "" });
  const id = routes.get(k);
  routes.delete(k);
  const path = categories?.find((c) => c.id === id)?.path;
  return path ? { path, category: id } : undefined;
}
export function systemPermission() {
  return typeof Notification === "undefined"
    ? "UNAVAILABLE"
    : Notification.permission === "granted"
      ? "AUTHORIZED"
      : Notification.permission === "denied"
        ? "SYSTEM_DENIED"
        : "SYSTEM_PROMPT";
}
export function localSignal(account: Account, title: string, onOpen: () => void) {
  if (systemPermission() !== "AUTHORIZED") return false;
  try {
    const alert = new Notification("白日梦酒店 · 新提醒", {
      body: `${account.instance.slice(0, 8)} · ${account.name} · ${title}`,
    });
    alert.onclick = () => {
      alert.close();
      window.focus();
      onOpen();
    };
    return true;
  } catch {
    return false;
  }
}
export async function invokeNotification(
  account: Account,
  title: string,
  scope: RecordContext,
  source: string,
  call: Invocation,
) {
  const request = call.input as Record<string, unknown>;
  const category = request.category;
  const action = call.name.slice("notifications.".length);
  const state = async () =>
    rpc<NotificationState>("notifications", { ...scope, source, category, op: "status" });
  const local = (op: string, extra: Record<string, unknown> = {}) =>
    post("reminders", { ...scope, source, op, category, ...extra });
  if (action === "status") {
    const info = await state();
    const device = native
      ? await local("status").catch(() => ({ instant: "UNSUPPORTED", scheduled: "UNSUPPORTED" }))
      : { instant: systemPermission(), scheduled: "UNSUPPORTED" };
    return Object.fromEntries(
      Object.entries(info).map(([k, v]) => [k, v !== "AUTHORIZED" ? v : (device[k] ?? v)]),
    );
  }
  if (action === "cancel" || action === "listScheduled") {
    if (!native) throw Error("DEVICE_UNSUPPORTED");
    return local(action, { id: request.id });
  }
  if (action !== "send" && action !== "schedule") throw Error("OPERATION_DENIED");
  const kind =
    action === "schedule" ? "scheduled" : request.member !== undefined ? "remote" : "instant";
  if (kind === "scheduled" && !native) throw Error("DEVICE_UNSUPPORTED");
  if (kind !== "remote" && native) {
    const at =
      request.at ??
      (typeof request.delay === "number"
        ? Math.floor(Date.now() / 1000) + request.delay
        : undefined);
    return local(kind, { at });
  }
  if (kind === "instant" && systemPermission() !== "AUTHORIZED")
    throw Error("SYSTEM_PERMISSION_REQUIRED");
  const reply = await rpc<{ accepted?: boolean; authorized?: boolean }>("notifications", {
    ...scope,
    category,
    source,
    op: "send",
    kind,
    request: crypto.randomUUID(),
    member: request.member,
  });
  if (kind === "remote") return reply;
  if (!reply.authorized) throw Error("OPERATION_DENIED");
  const sent = localSignal(account, title, () => {
    void state()
      .then((s) => {
        if (s.instant === "AUTHORIZED")
          enter(account, { ...scope, id: "", category: String(category) });
      })
      .catch(() => {});
  });
  if (!sent) throw Error("SYSTEM_DENIED");
  return { sent: true };
}
