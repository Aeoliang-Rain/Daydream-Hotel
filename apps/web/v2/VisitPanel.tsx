import { Button, Spinner } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import type { Account, LoginChoices } from "../../../platform/sdk/src/client";
import { native, rpc } from "./connection";

const presetLabels: Record<string, string> = {
  personal: "个人",
  temporary: "临时",
  incognito: "无痕",
  script: "脚本（含 AI）",
  custom: "自定义",
};

const cloudPermissions: ReadonlyArray<readonly [string, string, boolean?]> = [
  ["cloudPrivacyRead", "云端隐私读取（高风险）"],
  ["payment", "付费与扣费（高风险）"],
  ["destructiveDelete", "不可逆删除（高风险）"],
  ["outboundSend", "代为对外发送（高风险）"],
  ["crossDreamDelegation", "跨梦境委托（高风险）"],
  ["studioPublish", "造梦空间发布与上架（高风险）", true],
];

const localPermissions: ReadonlyArray<readonly [string, string]> = [
  ["notifications", "通知（普通）"],
  ["backgroundRun", "后台运行（普通）"],
  ["foregroundCamera", "前台摄像（普通）"],
  ["foregroundMicrophone", "前台麦克风（普通）"],
  ["singleLocation", "单次定位（普通）"],
  ["clipboardWrite", "写入剪贴板（普通）"],
  ["localPrivacyRead", "本地隐私读取（高风险）"],
  ["backgroundCamera", "后台摄像（高风险）"],
  ["backgroundMicrophone", "后台麦克风（高风险）"],
  ["screenCapture", "屏幕采集（高风险）"],
  ["continuousLocation", "连续定位（高风险）"],
  ["clipboardRead", "读取剪贴板（高风险）"],
  ["lanAndLocalhost", "局域网与本机服务（高风险）"],
  ["plaintextNetwork", "明文 HTTP/WS 网络（高风险）"],
  ["outboundNetwork", "对外联网（高风险）"],
  ["keyExport", "密钥导出（高风险）"],
];

const retentionLabels: ReadonlyArray<
  readonly [keyof NonNullable<LoginChoices["retention"]>, string]
> = [
  ["rememberAccount", "记住账号"],
  ["retainLocalData", "保留本地数据"],
  ["keepLoggedIn", "保持登录"],
  ["autoLogin", "自动登录"],
  ["backgroundOnline", "后台在线"],
  ["retainDeviceKeys", "保留设备密钥"],
];

export type CloudManageTask = {
  id: string;
  url?: string;
  mode: "external" | "internal";
  expires?: number;
  popupBlocked?: boolean;
};

export async function startCloudManage(params: { kind: "login" | "privacy"; object?: string }) {
  const reply = await rpc<{
    state: string;
    id: string;
    url: string;
    mode: "external" | "internal";
    transport: "direct" | "tunnel";
    expires?: number;
  }>("openCloudManage", params);
  if (reply.state !== "pending" || !reply.id || !reply.url) throw Error("PRIVACY_LOGIN_REQUIRED");
  let popupBlocked = false;
  if (!native) {
    const r = await fetch("./client/info", {
      redirect: "error",
      credentials: "same-origin",
      cache: "no-store",
    });
    if (!r.ok) throw Error("PRIVACY_LOGIN_REQUIRED");
    const info = await r.json();
    const target = new URL(reply.url);
    if (
      reply.mode !== "external" ||
      reply.transport !== "direct" ||
      target.protocol !== "https:" ||
      target.origin === location.origin ||
      info.approvalOrigin !== target.origin ||
      !/^[0-9a-f-]{36}$/.test(reply.id) ||
      target.href !== `${target.origin}/_ddh/manage/${reply.id}`
    )
      throw Error("PRIVACY_LOGIN_REQUIRED");
    const opened = window.open(target.href, "_blank", "noopener,noreferrer");
    popupBlocked = opened === null;
  }
  return {
    id: reply.id,
    url: reply.mode === "external" ? reply.url : undefined,
    mode: reply.mode,
    expires: reply.expires,
    popupBlocked,
  } satisfies CloudManageTask;
}

export function PendingManage({
  task,
  onDone,
  onClose,
}: {
  task: CloudManageTask;
  onDone: (note: string) => void;
  onClose: () => void;
}) {
  const [note, setNote] = useState("");
  const [checking, setChecking] = useState(false);
  const [remaining, setRemaining] = useState<number | undefined>(() =>
    task.expires ? Math.max(0, Math.ceil(task.expires - Date.now() / 1000)) : undefined,
  );

  useEffect(() => {
    if (!task.expires) {
      setRemaining(undefined);
      return;
    }
    const target = task.expires;
    const update = () => setRemaining(Math.max(0, Math.ceil(target - Date.now() / 1000)));
    update();
    const timer = window.setInterval(update, 1000);
    return () => window.clearInterval(timer);
  }, [task.expires]);

  async function verifyStatus() {
    if (checking) return;
    setChecking(true);
    try {
      const r = await rpc<{ state: string; discardSyncKey?: boolean }>("checkManagePrompt", {
        prompt: task.id,
      });
      if (r.state === "completed") {
        onDone(
          r.discardSyncKey
            ? "已在独立管理页完成撤销并轮换同步密钥，状态已刷新。"
            : "已在独立管理页完成权限更新，状态已刷新。",
        );
      } else if (r.state === "cancelled") {
        onDone("已在独立管理页取消本次修改。");
      } else if (r.state === "expired") {
        onDone("本次管理页已超时失效，请重新发起。");
      } else {
        setNote("尚未收到独立管理页的提交结果，请先完成确认后再核验。");
      }
    } catch {
      setNote("暂无法核验管理状态，请稍后重试。");
    } finally {
      setChecking(false);
    }
  }

  async function copyLink() {
    if (!task.url) return;
    try {
      await navigator.clipboard.writeText(task.url);
      setNote("已复制独立管理页链接。");
    } catch {
      setNote("无法自动复制，请手动打开独立管理页链接。");
    }
  }

  return (
    <section aria-label="等待独立云端权限管理" className="stack">
      <output>
        请在独立高一级酒店管理页完成撤销或清除（普通业务前端无权直接修改权限）。
        {remaining !== undefined &&
          (remaining > 0 ? ` 剩余 ${remaining} 秒。` : " 已超时，请关闭后重新发起。")}
      </output>
      {task.popupBlocked && (
        <p role="alert">
          浏览器拦截了弹出窗口，请点击下方「重新打开管理页」或复制链接在独立窗口打开。
        </p>
      )}
      <div className="row">
        {task.url && (
          <>
            <a
              href={task.url}
              target="_blank"
              rel="noopener noreferrer"
              referrerPolicy="no-referrer"
            >
              重新打开管理页
            </a>
            <Button size="small" onClick={() => void copyLink()}>
              复制管理链接
            </Button>
          </>
        )}
        <Button
          size="small"
          appearance="primary"
          disabled={checking}
          onClick={() => void verifyStatus()}
        >
          已在独立页完成？点此核验状态
        </Button>
        <Button size="small" appearance="subtle" onClick={onClose}>
          关闭等待
        </Button>
      </div>
      {note && <output>{note}</output>}
    </section>
  );
}

export function VisitPanel({ account }: { account: Account }) {
  const [choices, setChoices] = useState<LoginChoices>();
  const [tool, setTool] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState(false);
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState("");
  const [manageTask, setManageTask] = useState<CloudManageTask>();
  const [revision, change] = useState(0);
  const version = useRef(0);

  useEffect(() => {
    const refresh = () => change((n) => n + 1);
    window.addEventListener("hotel-login-tool", refresh);
    return () => window.removeEventListener("hotel-login-tool", refresh);
  }, []);

  useEffect(() => {
    if (busy) return;
    const seq = revision;
    version.current = seq;
    const guard = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    setLoading(true);
    async function load() {
      try {
        const me = await rpc<Account & { loginTool?: string }>("me", {}, guard.signal);
        if (guard.signal.aborted || seq !== version.current) return;
        if (me.id !== account.id || me.instance !== account.instance || !me.loginChoices)
          throw Error("UNVERIFIED_SESSION");
        setLoading(false);
        setProblem(false);
        setChoices(me.loginChoices);
        setTool(native && typeof me.loginTool === "string" ? me.loginTool : undefined);
        if (me.loginChoices.pending) timer = setTimeout(load, 1200);
        else if (native && me.loginTool) timer = setTimeout(load, 7500);
      } catch {
        if (guard.signal.aborted || seq !== version.current) return;
        setLoading(false);
        setChoices(undefined);
        setProblem(true);
        setTool(undefined);
      }
    }
    void load();
    return () => {
      clearTimeout(timer);
      guard.abort();
    };
  }, [busy, revision, account.id, account.instance]);

  async function openLocalManager() {
    if (!native || busy) return;
    setBusy(true);
    setStatusMsg("");
    try {
      const res = await rpc<{ changed?: boolean; revoked?: string[]; clearedLocal?: string[] }>(
        "manageLocalPermissions",
        {},
      );
      if (res.changed) {
        window.dispatchEvent(new Event("hotel-device-revoked"));
        setStatusMsg("已在独立本机管理弹窗完成撤销，状态已刷新。");
      } else {
        setStatusMsg("未修改本机权限。");
      }
      change((n) => n + 1);
    } catch {
      setStatusMsg("无法打开独立本机权限管理界面，请重试。");
    } finally {
      setBusy(false);
    }
  }

  async function openCloudManager() {
    if (busy) return;
    setBusy(true);
    setStatusMsg("");
    try {
      const task = await startCloudManage({ kind: "login" });
      setManageTask(task);
    } catch {
      setStatusMsg("无法启动独立云端权限管理页，请确认当前为有效交互登录。");
    } finally {
      setBusy(false);
    }
  }

  const activePreset = !choices
    ? "未核验"
    : (presetLabels[choices.preset ?? "personal"] ?? choices.preset ?? "个人");
  const cloudSet = new Set(choices?.cloudAllowed ?? []);
  if (choices?.cloudPrivacy) cloudSet.add("cloudPrivacyRead");
  const localSet = new Set(choices?.localAllowed ?? []);
  if (choices?.localPrivacy) localSet.add("localPrivacyRead");
  const visibleCloud = cloudPermissions.filter(
    ([, , studioOnly]) => !studioOnly || account.product === "studio",
  );
  const hasActiveCloud = cloudSet.size > 0;
  const hasActiveLocal = localSet.size > 0 || Boolean(choices?.pending);
  const expiryText = !choices
    ? "未核验"
    : choices.expires
      ? `仅限本次交互登录（有效期至 ${new Date(choices.expires * 1000).toLocaleString()}，退出或重启不继承）`
      : "仅限本次交互登录（退出或重启后不继承）";
  const retentionText = choices?.retention
    ? retentionLabels
        .map(([k, lbl]) => `${lbl}${choices.retention?.[k] ? "开启" : "关闭"}`)
        .join(" · ")
    : !choices
      ? "未核验"
      : native
        ? "由本机账号策略管理"
        : "由当前浏览器独立会话管理";

  return (
    <section className="visitOptions" aria-label="本次登录的自动允许（只读状态）">
      <h3>本次登录的自动允许</h3>
      <p>
        与账号保留方式合一选定（个人 / 临时 / 无痕 / 脚本 /
        自定义）。普通业务前端仅提供只读状态摘要，禁止直接修改或撤销权限；如需撤销或调整，请点击下方入口拉起独立更高层级管理界面。
      </p>
      {loading && !choices && <Spinner size="small" label="正在核验本次登录状态" />}
      <output aria-live="polite" aria-label={`当前预设：${activePreset}`}>
        当前预设：<strong>{activePreset}</strong>
      </output>
      <fieldset className="visitGroup" aria-label={`本次登录期限：${expiryText}`}>
        本次登录期限：{expiryText}
      </fieldset>
      <fieldset className="visitGroup" aria-label="本次登录的账号保留方式">
        保留方式：{retentionText}
      </fieldset>
      {choices &&
        (tool ? (
          <p>
            本次登录已选 <bdi>{tool}</bdi>。仍需分别授予操作范围，其他工具不会继承。
          </p>
        ) : (
          <p>当前未包含 AI。</p>
        ))}

      <fieldset className="stack visitGroup" aria-label="云端逐项权限状态">
        <strong>
          云端权限（酒店服务端鉴权 · {choices ? `已开启 ${cloudSet.size} 项` : "未核验"}）
        </strong>
        {visibleCloud.map(([cap, label]) => {
          const enabled = cloudSet.has(cap);
          const state = !choices ? "未核验" : enabled ? "已开启" : "已关闭";
          return (
            <fieldset key={cap} className="visitOption" aria-label={`${label}：${state}`}>
              <span>{label}</span>
              <span>{state}</span>
            </fieldset>
          );
        })}
      </fieldset>

      <fieldset className="stack visitGroup" aria-label="本机逐项权限状态">
        <strong>
          本机权限（酒店本地后端鉴权 ·{" "}
          {!native ? "仅本机客户端" : choices ? `已开启 ${localSet.size} 项` : "未核验"}）
        </strong>
        {localPermissions.map(([cap, label]) => {
          const state = !native
            ? "仅本机客户端"
            : !choices
              ? "未核验"
              : choices.pending
                ? "等待本机确认"
                : localSet.has(cap)
                  ? "已开启"
                  : "已关闭";
          return (
            <fieldset key={cap} className="visitOption" aria-label={`${label}：${state}`}>
              <span>{label}</span>
              <span>{state}</span>
            </fieldset>
          );
        })}
      </fieldset>

      {problem && <p role="alert">暂时无法核验本次登录的选择。</p>}
      {statusMsg && <output>{statusMsg}</output>}
      {manageTask && (
        <PendingManage
          task={manageTask}
          onDone={(msg) => {
            setManageTask(undefined);
            setStatusMsg(msg);
            change((n) => n + 1);
          }}
          onClose={() => setManageTask(undefined)}
        />
      )}
      <div className="row">
        {native && (
          <Button
            appearance={hasActiveLocal ? "primary" : "secondary"}
            disabled={busy || !choices}
            onClick={() => void openLocalManager()}
          >
            管理本机权限
          </Button>
        )}
        <Button
          appearance={hasActiveCloud ? "primary" : "secondary"}
          disabled={busy || !choices}
          onClick={() => void openCloudManager()}
        >
          {native ? "管理云端权限" : "在酒店独立页管理云端权限"}
        </Button>
        <Button appearance="subtle" disabled={busy} onClick={() => change(revision + 1)}>
          重新核验
        </Button>
      </div>
    </section>
  );
}
