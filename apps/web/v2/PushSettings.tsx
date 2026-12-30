import { Button, Field, Input, Select, Switch } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import type { Account } from "../../../platform/sdk/src/client";
import {
  type NotificationKind,
  type NotificationPreference,
  type NotificationSettings,
  type PushDevice,
  notificationPreferences,
  pushDelivery,
} from "../../../platform/sdk/src/push";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { changed, preferenceChanged, signalOwner, systemPermission } from "./PushBridge";
import { native, post, rpc } from "./connection";

const kinds = { instant: "运行中通知", scheduled: "本地定时提醒", remote: "远程推送" };
const channels = { hotel: "酒店自有连接", system: "系统推送", selfHosted: "自托管推送" };
const update = () => window.dispatchEvent(new Event(changed));
function clock(n: number) {
  return [Math.floor(n / 60), n % 60].map((i) => String(i).padStart(2, "0")).join(":");
}
function minutes(s: string) {
  const [h = 0, m = 0] = s.split(":").map(Number);
  return h * 60 + m;
}
function Category({
  item,
  ctx,
  owner,
}: { item: NotificationSettings; ctx: RecordContext; owner: string }) {
  const [p, set] = useState<NotificationPreference>(
    item.preference ?? {
      kinds: [],
      muted: false,
      from: 0,
      to: 0,
      perHour: 6,
      senders: [],
      utcOffset: -new Date().getTimezoneOffset(),
    },
  );
  const [target, targets] = useState(p.senders.join(", "));
  const [message, report] = useState("");
  const [saving, wait] = useState(false);
  function select(k: NotificationKind, state: string) {
    const kinds = p.kinds.filter((i) => i !== k);
    const denied = (p.denied ?? []).filter((i) => i !== k);
    if (state === "allow") kinds.push(k);
    if (state === "deny") denied.push(k);
    set({ ...p, kinds, denied });
  }
  async function save() {
    wait(true);
    report("");
    try {
      const senders = target.split(/[,，\s]+/).filter(Boolean);
      const pref = { ...p, senders, utcOffset: -new Date().getTimezoneOffset() };
      const saved = await notificationPreferences(rpc, ctx).save(item.category.id, pref);
      if (!saved.cleared || !saved.preference) throw Error("PUSH_CHANGED");
      set(saved.preference);
      report("已保存，已清理本类别中受影响的提醒。");
      preferenceChanged({
        owner,
        dream: ctx.dream,
        category: item.category.id,
        kinds: saved.cleared,
      });
    } catch {
      report("未能完成保存或清理，请检查会员标识、酒店权限与系统提醒。");
    } finally {
      wait(false);
    }
  }
  return (
    <fieldset disabled={saving} className="stack">
      <legend>{item.category.label}</legend>
      {item.category.kinds.map((k) => {
        const enabled = ["AUTHORIZED", "MUTED", "DENIED", "CONSENT_REQUIRED"].includes(
          item.state[k] ?? "",
        );
        return (
          <Field
            key={k}
            label={
              kinds[k] +
              (!enabled ? "（酒店已限制）" : k === "scheduled" && !native ? "（需原生客户端）" : "")
            }
          >
            <Select
              value={p.kinds.includes(k) ? "allow" : p.denied?.includes(k) ? "deny" : "ask"}
              onChange={(_, d) => select(k, d.value)}
            >
              <option value="ask">按需申请</option>
              <option value="allow" disabled={!enabled}>
                长期允许此类
              </option>
              <option value="deny">拒绝此类</option>
            </Select>
          </Field>
        );
      })}
      <small>按需申请时，已确认的本次登录预允许仍有效。拒绝优先于预允许。</small>
      <Switch checked={p.muted} onChange={(_, d) => set({ ...p, muted: d.checked })} label="静音" />
      <div className="row">
        {(["from", "to"] as const).map((k) => (
          <Field key={k} label={k === "from" ? "免打扰开始" : "结束"}>
            <Input
              type="time"
              value={clock(p[k])}
              onChange={(_, d) => {
                if (d.value) set({ ...p, [k]: minutes(d.value) });
              }}
            />
          </Field>
        ))}
        <Field label="每小时上限">
          <Input
            type="number"
            min={1}
            max={60}
            value={String(p.perHour)}
            onChange={(_, d) => set({ ...p, perHour: Number(d.value) })}
          />
        </Field>
      </div>
      <small>时间相同表示全天接收。使用保存时的本地时区。</small>
      {item.category.id !== "secure" && p.kinds.includes("remote") && (
        <Field
          label="可发送协作提醒的成员"
          hint="仅填本梦境成员标识，以逗号分隔。留空仅接收自己的提醒。"
        >
          <Input value={target} onChange={(_, d) => targets(d.value)} />
        </Field>
      )}
      <div>
        <Button onClick={save}>保存并清理本类提醒</Button>
      </div>
      <output>{message}</output>
    </fieldset>
  );
}
export function PushCategories({ ctx, account }: { ctx: RecordContext; account: Account }) {
  const [items, list] = useState<NotificationSettings[]>();
  const [failed, fail] = useState(false);
  const [open, expand] = useState(false);
  useEffect(() => {
    if (!open) return;
    let live = true;
    let sequence = 0;
    const refresh = () => {
      const current = ++sequence;
      void notificationPreferences(rpc, ctx)
        .list()
        .then(
          (x) => {
            if (live && current === sequence) {
              list(x.items);
              fail(false);
            }
          },
          () => {
            if (live && current === sequence) fail(true);
          },
        );
    };
    refresh();
    window.addEventListener(changed, refresh);
    return () => {
      live = false;
      window.removeEventListener(changed, refresh);
    };
  }, [open, ctx]);
  return (
    <details onToggle={(e) => expand(e.currentTarget.open)}>
      <summary>通知偏好</summary>
      {failed && <p>未能读取通知权限。</p>}
      {items?.map((i) => (
        <Category
          owner={signalOwner(account)}
          key={JSON.stringify([ctx.dream, ctx.digest, i.category.id, i.preference])}
          ctx={ctx}
          item={i}
        />
      ))}
    </details>
  );
}
export function PushSettings({ account }: { account: Account }) {
  const admin = account.product === "admin";
  const [info, set] = useState<PushDevice>();
  const [msg, report] = useState("");
  const [busy, wait] = useState(false);
  const [pairing, pair] = useState<"system" | "selfHosted">();
  const [code, type] = useState("");
  const closePairing = () => {
    pair(undefined);
    type("");
  };
  const error = () => report("未能更新。请检查连接和管理员配置。");
  useEffect(() => {
    void pushDelivery(rpc)
      .device()
      .then(set)
      .catch(() => report("未能读取通知设置。"));
  }, []);
  async function execute(run: () => Promise<unknown>) {
    wait(true);
    report("");
    closePairing();
    try {
      await run();
      set(await pushDelivery(rpc).device());
      report("已更新");
      update();
    } catch {
      error();
    } finally {
      wait(false);
    }
  }
  return (
    <section className="stack">
      <h2>{admin ? "推送通道" : "通知与提醒"}</h2>
      <p>
        {admin
          ? "额外通道需先在酒店配置服务凭据。关闭后会解除已有绑定。"
          : "在各梦境内分别授权。本设备按当前登录选择通道，断开时不会自动切换到第三方。锁屏隐藏消息正文。"}
      </p>
      {info?.channels.map((c) => {
        const external = c.channel !== "hotel";
        const current = admin ? c.enabled : info.selected === c.channel;
        return (
          <Switch
            key={c.channel}
            checked={current}
            label={
              channels[c.channel] +
              (!c.configured
                ? "（未配置）"
                : !admin && !c.enabled
                  ? "（酒店未开放）"
                  : !admin && external && !current
                    ? "（需设备配对码）"
                    : "")
            }
            disabled={busy || (!current && (!c.configured || (!admin && !c.enabled)))}
            onChange={(_, d) => {
              if (!admin && c.channel !== "hotel" && d.checked) {
                type("");
                pair(c.channel);
                return;
              }
              void execute(() =>
                admin
                  ? rpc("pushChannel", { channel: c.channel, enabled: d.checked })
                  : d.checked
                    ? pushDelivery(rpc).local()
                    : pushDelivery(rpc).forget(),
              );
            }}
          />
        );
      })}
      {!admin && pairing && (
        <fieldset className="stack" disabled={busy}>
          <legend>{channels[pairing]} · 绑定此设备</legend>
          <Field
            label="设备配对码"
            hint="由本设备的推送适配器提供。请勿输入酒店令牌、服务密钥或密码。绑定成功将替换此登录原有的推送通道。"
          >
            <Input
              type="password"
              autoComplete="off"
              value={code}
              onChange={(_, d) => type(d.value.trim())}
              maxLength={512}
            />
          </Field>
          <div className="row">
            <Button
              appearance="primary"
              disabled={!/^[A-Za-z0-9_-]{32,512}$/.test(code)}
              onClick={() =>
                execute(() =>
                  rpc("pushDevice", { op: "bind", channel: pairing, registration: code }),
                )
              }
            >
              绑定
            </Button>
            <Button onClick={closePairing}>取消</Button>
          </div>
        </fieldset>
      )}
      {!admin && (
        <div>
          <Button
            disabled={busy || (!native && systemPermission() === "UNAVAILABLE")}
            onClick={() =>
              execute(async () => {
                if (native) {
                  await post("reminders", { op: "permission" });
                  return;
                }
                if ((await Notification.requestPermission()) !== "granted")
                  throw Error("SYSTEM_DENIED");
              })
            }
          >
            检查系统通知权限
          </Button>
        </div>
      )}
      <output>{msg}</output>
    </section>
  );
}
