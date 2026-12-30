import { Button } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import type { Account } from "../../../platform/sdk/src/client";
import { useDecision } from "./Decision";
import { NativeAccounts } from "./NativeAccounts";
import { endWebSession, native, post } from "./connection";
import { watchDeviceWithdrawals } from "./webDeviceRevocation";
import { watchWebVisit } from "./webVisit";
type List = {
  current: string | null;
  context: string;
  selected?: string | null;
  canReconfigure?: boolean;
  others: { name: string; id: string; requiresLogin?: boolean; hasRoute: boolean }[];
};
const notify = () => {
  const channel = new BroadcastChannel("ddh-session");
  channel.postMessage("check");
  channel.close();
};
export function syncAccount(me: Account | null) {
  if (native) return;
  const active = me?.context;
  const channel = new BroadcastChannel("ddh-session");
  let live = true;
  function changed() {
    if (!live) return;
    if (active) endWebSession(active);
    location.reload();
  }
  async function check() {
    if (!live) return;
    try {
      if (!active) {
        const res = await fetch("./client/info", {
          redirect: "error",
          credentials: "same-origin",
          cache: "no-store",
        });
        if (res.ok) {
          const info = await res.json();
          if (!live) return;
          if (info.authenticated === true) {
            location.reload();
            return;
          }
          if (info.authenticated === false && info.hasAccounts === false) {
            window.dispatchEvent(new CustomEvent("ddh-accounts", { detail: null }));
            return;
          }
        }
      }
      const state: List = await post("accounts", { action: "list" });
      if (live && (active ? active !== state.context : state.current !== null)) changed();
      else if (live) window.dispatchEvent(new CustomEvent("ddh-accounts", { detail: state }));
    } catch (e) {
      if (live && active && e instanceof Error && e.message === "SIGNED_OUT") changed();
    }
  }
  channel.onmessage = check;
  const stopWithdrawals = me ? watchDeviceWithdrawals(me) : undefined;
  const stopVisit =
    active && !me?.disconnected && me?.loginChoices?.retention?.keepLoggedIn === false
      ? watchWebVisit(active, changed)
      : undefined;
  if (active) notify();
  const resume = (e: PageTransitionEvent) => {
    if (e.persisted) void check();
  };
  addEventListener("pageshow", resume);
  addEventListener("focus", check);
  document.addEventListener("visibilitychange", check);
  const timer = setInterval(check, 60000);
  return () => {
    live = false;
    stopWithdrawals?.();
    stopVisit?.();
    clearInterval(timer);
    channel.close();
    removeEventListener("pageshow", resume);
    removeEventListener("focus", check);
    document.removeEventListener("visibilitychange", check);
  };
}
export function Accounts({
  me,
  hasAccounts,
  infoLoaded,
}: { me?: Account; hasAccounts?: boolean; infoLoaded?: boolean }) {
  const { ask, dialog } = useDecision();
  const [list, set] = useState<List>();
  const [err, fail] = useState("");
  const [busy, wait] = useState(false);
  useEffect(() => {
    let live = true;
    if (native) return () => {};
    if (!me && infoLoaded === false) return () => {};
    if (!me && hasAccounts === false) {
      set(undefined);
      return () => {};
    }
    post("accounts", { action: "list" })
      .then((v: List) => {
        if (live && v.current === (me?.id ?? null)) set(v);
      })
      .catch(() => {});
    function refresh(event: Event) {
      const state = (event as CustomEvent<List | null>).detail;
      if (!state) {
        if (live && !me) set(undefined);
        return;
      }
      if (live && state.current === (me?.id ?? null) && (!me || me.context === state.context))
        set(state);
    }
    window.addEventListener("ddh-accounts", refresh);
    return () => {
      live = false;
      window.removeEventListener("ddh-accounts", refresh);
    };
  }, [me, hasAccounts, infoLoaded]);
  if (native) return <NativeAccounts signed={Boolean(me)} me={me} />;
  if (!list || (!me && !list.others.length)) return null;
  const selected = list.others.find((a) => a.id === list.selected);
  async function act(action: string, target?: string) {
    if (!list || busy) return;
    if (
      !(await ask(
        action === "forget"
          ? "退出所选账号并从本浏览器移除？"
          : action === "reconfigure"
            ? "请先保存工作。将返回登录页核对新的酒店连接。只有重新认证同一账号并确认后，才会替换原连接。"
            : action === "clear"
              ? "退出本浏览器中的所有账号？"
              : "请先保存所有标签页里的工作。切换后将重新打开酒店，继续吗？",
      ))
    )
      return;
    wait(true);
    try {
      const state = await post("accounts", { action, target }, undefined, list.context);
      notify();
      if (action === "forget" && state.context === list.context) {
        set(state);
        fail("");
        wait(false);
      } else location.reload();
    } catch {
      fail("账号状态已变化或连接中断，请刷新后重试。");
      wait(false);
    }
  }
  return (
    <section className="stack panel">
      {dialog}
      <h2>账号管理</h2>
      <p>本浏览器同时使用一个账号。切换会同步到其他标签页。暂存的账号在会话到期后需重新登录。</p>
      {selected && (
        <div>
          <p>
            请用 <bdi>{selected.name}</bdi>（{selected.id.slice(0, 8)}）重新认证。
            {selected.hasRoute
              ? "默认沿用该账号的酒店连接。需要调整时，请先修改连接设置或粘贴邀请。"
              : "上次的连接参数未保留。默认使用站点连接。如需代理、请求头或路由 Cookie，请先填写连接设置或粘贴邀请。"}
            登录其他账号前，请先取消选择。
          </p>
          <Button disabled={busy} onClick={() => void act("deselect")}>
            取消选择
          </Button>
        </div>
      )}
      {me && (
        <div>
          <Button disabled={busy || list.others.length >= 7} onClick={() => void act("add")}>
            添加账号
          </Button>
          {list.canReconfigure && (
            <Button disabled={busy} onClick={() => void act("reconfigure", me.id)}>
              修改本账号的酒店连接
            </Button>
          )}
        </div>
      )}
      {list.others.map((x) => (
        <div className="row" key={x.id}>
          {x.name} · {x.id.slice(0, 8)}
          <Button
            disabled={busy || selected?.id === x.id}
            onClick={() => void act(x.requiresLogin ? "reenter" : "switch", x.id)}
          >
            {x.requiresLogin ? "重新登录此账号" : "切换至此账号"}
          </Button>
          <Button disabled={busy} onClick={() => void act("forget", x.id)}>
            退出此账号
          </Button>
        </div>
      ))}
      {list.others.length > 0 && (
        <Button disabled={busy} onClick={() => void act("clear")}>
          全部退出
        </Button>
      )}
      {err && <p role="alert">{err}</p>}
    </section>
  );
}
export function accountSignedOut() {
  if (!native) notify();
}
