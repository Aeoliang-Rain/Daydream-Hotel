import type { Account } from "../../../platform/sdk/src/client";
import type { Invocation } from "../../../platform/sdk/src/program";
import type {
  NotificationCategory,
  NotificationKind,
  NotificationSettings,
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
export function signalOwner(account: Account) {
  return JSON.stringify([account.instance, account.id, account.context]);
}
export type NoticeChange = {
  dream: string;
  category: string;
  kinds: NotificationKind[];
  owner?: string;
};
type SignalScope = Pick<NoticeChange, "dream" | "category"> & {
  kind: NotificationKind;
  login?: boolean;
};
type OwnedSignal = SignalScope & { owner: string };
const alerts = new Map<Notification, OwnedSignal>();
// A withdrawal can arrive while an authorization or click check is in flight.
// Track pending work as well as visible alerts, with identical scope matching.
const pending = new Set<OwnedSignal & { live: boolean }>();
function closeAlert(alert: Notification) {
  alerts.delete(alert);
  alert.onclick = null;
  alert.close();
}
export function clearSignals(change?: NoticeChange, loginOnly = false, owner = change?.owner) {
  const matches = (scope: OwnedSignal) =>
    (!owner || owner === scope.owner) &&
    (!loginOnly || scope.login) &&
    (!change ||
      (change.dream === scope.dream &&
        change.category === scope.category &&
        change.kinds.includes(scope.kind)));
  for (const job of pending) if (matches(job)) job.live = false;
  for (const [alert, scope] of alerts) if (matches(scope)) closeAlert(alert);
}
export function preferenceChanged(detail: NoticeChange) {
  clearSignals(detail);
  window.dispatchEvent(new CustomEvent(changed, { detail }));
}
export function localSignal(
  account: Account,
  title: string,
  onOpen: () => void,
  scope?: SignalScope,
) {
  if (systemPermission() !== "AUTHORIZED") return false;
  try {
    const alert = new Notification("白日梦酒店 · 新提醒", {
      body: `${account.instance.slice(0, 8)} · ${account.name} · ${title}`,
    });
    if (scope) {
      alerts.set(alert, { ...scope, owner: signalOwner(account) });
      alert.onclose = () => {
        alerts.delete(alert);
      };
    }
    alert.onclick = () => {
      closeAlert(alert);
      window.focus();
      onOpen();
    };
    return true;
  } catch {
    return false;
  }
}
export type NoticeDecision = "once" | "always" | "deny" | "system";
export type ApprovalRequest = {
  label: string;
  kind: NotificationKind;
  at?: number;
  systemOnly?: boolean;
  requestSystem?: () => Promise<void>;
};
export type AskNotice = (request: ApprovalRequest) => Promise<NoticeDecision>;

function statusOf(
  state: NotificationState,
  device: { instant: string; scheduled: string; automaticDevice?: boolean },
): NotificationState {
  const out: NotificationState = {};
  for (const kind of ["instant", "scheduled", "remote"] as const) {
    const status = state[kind];
    if (!status) continue;
    if (kind !== "remote" && device[kind] === "UNSUPPORTED") {
      out[kind] = "UNSUPPORTED";
      continue;
    }
    const preapproved = status === "CONSENT_REQUIRED" && device.automaticDevice;
    out[kind] =
      kind === "remote" || (!preapproved && status !== "AUTHORIZED") ? status : device[kind];
  }
  return out;
}

export async function invokeNotification(
  account: Account,
  title: string,
  scope: RecordContext & { dreamCall?: string },
  source: string,
  call: Invocation,
  ask?: AskNotice,
  isOpen: () => boolean = () => true,
) {
  const { dreamCall, ...identity } = scope;
  const request = call.input;
  const category = request.category;
  const action = call.name.slice("notifications.".length);
  if (!isOpen() || call.version !== 1) throw Error("SESSION_CLOSED");
  const local = (op: string, extra: Record<string, unknown> = {}) =>
    post("reminders", { ...identity, source, op, category, ...extra });
  if (action === "cancel" || action === "listScheduled") {
    if (!native) throw Error("DEVICE_UNSUPPORTED");
    return local(action, { id: request.id, dreamCall });
  }
  if (typeof category !== "string") throw Error("INVALID_NOTIFICATION");
  const state = (receipt?: string) =>
    rpc<NotificationState>("notifications", {
      ...identity,
      source,
      category,
      op: "status",
      receipt,
    });
  const permission = async () => {
    if (native) {
      return local("status").catch(() => ({ instant: "UNSUPPORTED", scheduled: "UNSUPPORTED" }));
    }
    // The browser worker or compatibility service rechecks login grants
    // on both issuance and use. This read only decides which UI to show.
    const me = await rpc<Account>("me");
    if (me.id !== account.id || me.instance !== account.instance || me.context !== account.context)
      throw Error("ACCOUNT_CHANGED");
    return {
      instant: systemPermission(),
      scheduled: "UNSUPPORTED",
      automaticDevice: me.loginChoices?.localAllowed?.includes("notifications") === true,
    };
  };
  if (action === "status") return statusOf(await state(), await permission());
  if (action !== "send" && action !== "schedule") throw Error("OPERATION_DENIED");
  const kind =
    action === "schedule" ? "scheduled" : request.member !== undefined ? "remote" : "instant";
  if (
    Object.keys(request).some(
      (key) =>
        !(kind === "scheduled" ? ["category", "at", "delay"] : ["category", "member"]).includes(
          key,
        ),
    ) ||
    (kind === "scheduled" && (request.at === undefined) === (request.delay === undefined)) ||
    (kind === "remote" && typeof request.member !== "string")
  )
    throw Error("INVALID_NOTIFICATION");
  if (kind === "scheduled" && !native) throw Error("DEVICE_UNSUPPORTED");
  const at =
    kind === "scheduled"
      ? typeof request.delay === "number" && Number.isSafeInteger(request.delay)
        ? Math.floor(Date.now() / 1000) + request.delay
        : request.at
      : undefined;
  if (
    kind === "scheduled" &&
    (typeof at !== "number" ||
      !Number.isSafeInteger(at) ||
      at < Math.floor(Date.now() / 1000) + 10 ||
      at > Math.floor(Date.now() / 1000) + 365 * 86400)
  )
    throw Error("INVALID_NOTIFICATION");
  const query = {
    ...identity,
    source,
    category,
    kind,
    request: crypto.randomUUID(),
    ...(kind === "remote" ? { member: request.member } : {}),
    ...(typeof at === "number" ? { at } : {}),
  };
  const job: OwnedSignal & { live: boolean } = {
    owner: signalOwner(account),
    dream: scope.dream,
    category,
    kind,
    login: false,
    live: true,
  };
  const current = () => isOpen() && job.live;
  pending.add(job);
  try {
    const info = await state();
    if (!current()) throw Error("SESSION_CLOSED");
    if (info[kind] !== "AUTHORIZED" && info[kind] !== "CONSENT_REQUIRED")
      throw Error("NOTIFICATION_DENIED");
    const device = kind === "remote" ? undefined : await permission();
    const system = kind !== "remote" && device?.[kind] === "SYSTEM_PROMPT";
    if (kind !== "remote" && !system && !["AUTHORIZED", "SYSTEM_MANAGED"].includes(device?.[kind]))
      throw Error("SYSTEM_PERMISSION_REQUIRED");
    // Called synchronously from the hotel's own trusted button. No guest
    // descriptor, preapproval, polling loop or background task can prompt the OS.
    const requestSystem = async () => {
      if (!current()) throw Error("SESSION_CLOSED");
      if (!native) {
        if ((await Notification.requestPermission()) !== "granted")
          throw Error("SYSTEM_PERMISSION_REQUIRED");
        return;
      }
      let state = await local("permission");
      for (let i = 0; i < 150 && current() && state[kind] === "SYSTEM_PENDING"; i++) {
        await new Promise<void>((done) => setTimeout(done, 400));
        state = await local("status");
      }
      if (!current() || !["AUTHORIZED", "SYSTEM_MANAGED"].includes(state[kind]))
        throw Error("SYSTEM_PERMISSION_REQUIRED");
    };
    const prompt = async (systemOnly = false) => {
      if (!ask || !current()) throw Error("CONSENT_REQUIRED");
      const settings = await rpc<{ items: NotificationSettings[] }>("notifications", {
        ...identity,
        op: "settings",
      });
      const item = settings.items.find((i) => i.category.id === category);
      if (!current() || !item || item.state[kind] !== info[kind]) throw Error("PUSH_CHANGED");
      const decision = await ask({
        label: item.category.label,
        kind,
        at: query.at,
        ...(system ? { systemOnly, requestSystem } : {}),
      });
      if (!current()) throw Error("SESSION_CLOSED");
      if (systemOnly !== (decision === "system")) throw Error("NOTIFICATION_DENIED");
      if (
        system &&
        decision !== "deny" &&
        !["AUTHORIZED", "SYSTEM_MANAGED"].includes((await permission())[kind])
      )
        throw Error("SYSTEM_PERMISSION_REQUIRED");
      return decision;
    };
    const automatic = kind !== "remote" && device?.automaticDevice === true;
    job.login = automatic && info[kind] === "CONSENT_REQUIRED";
    if (!current()) throw Error("SESSION_CLOSED");
    if (system && (automatic || info[kind] === "AUTHORIZED")) await prompt(true);
    let proof: { decision?: "login" | "once"; receipt?: string } = {};
    if (info[kind] === "CONSENT_REQUIRED") {
      const decision = automatic ? "login" : await prompt();
      if (decision === "system" || (kind === "remote" && decision === "once"))
        throw Error("NOTIFICATION_DENIED");
      if (!current()) throw Error("SESSION_CLOSED");
      const consent = await rpc<{ authorized?: boolean; receipt?: string }>("notifications", {
        ...query,
        dreamCall,
        decision,
        op: "consent",
      });
      if (decision === "deny") {
        preferenceChanged({
          owner: signalOwner(account),
          dream: scope.dream,
          category,
          kinds: [kind],
        });
        throw Error("NOTIFICATION_DENIED");
      }
      if (consent.authorized !== true) throw Error("NOTIFICATION_DENIED");
      if (decision === "always") {
        preferenceChanged({ owner: signalOwner(account), dream: scope.dream, category, kinds: [] });
      } else {
        if (!consent.receipt) throw Error("NOTIFICATION_DENIED");
        proof = { decision, receipt: consent.receipt };
      }
    }
    if (!current()) throw Error("SESSION_CLOSED");
    if (kind !== "remote" && native) return local(kind, { ...query, ...proof, dreamCall });
    const reply = await rpc<{ accepted?: boolean; authorized?: boolean; request?: string }>(
      "notifications",
      {
        ...query,
        ...proof,
        dreamCall,
        op: "send",
      },
    );
    if (kind === "remote") return reply;
    if (!current() || !reply.authorized || reply.request !== query.request)
      throw Error("OPERATION_DENIED");
    const sent = localSignal(
      account,
      title,
      () => {
        pending.add(job);
        void state(proof.receipt)
          .then((s) => {
            if (s.instant === "AUTHORIZED" && current())
              enter(account, { ...identity, id: "", category });
          })
          .catch(() => {})
          .finally(() => pending.delete(job));
      },
      { dream: scope.dream, category, kind, login: proof.decision === "login" },
    );
    if (!sent) throw Error("SYSTEM_DENIED");
    return { sent: true };
  } finally {
    pending.delete(job);
  }
}
