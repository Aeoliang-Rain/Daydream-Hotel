import {
  Button,
  Badge as FluentBadge,
  Spinner,
  makeStyles,
  tokens,
} from "@fluentui/react-components";
import {
  ArrowSyncRegular,
  CheckmarkCircleRegular,
  ChevronDownRegular,
  ChevronRightRegular,
  InfoRegular,
} from "@fluentui/react-icons";
import { useCallback, useEffect, useRef, useState } from "react";
import type { Account, LoginChoices } from "../../../platform/sdk/src/client";
import { checkManagePrompt, openCloudManage } from "../../../platform/sdk/src/privacy";
import { type CloudManageTask, presentCloudManage } from "./PersonalConfirmation";
import { native, rpc } from "./connection";
import { startVisiblePoll } from "./useVisiblePoll";
import { announceDeviceWithdrawals } from "./webDeviceRevocation";

const useStyles = makeStyles({
  sectionCard: {
    display: "flex",
    flexDirection: "column",
    gap: "8px",
    padding: "12px",
    borderRadius: tokens.borderRadiusLarge,
    backgroundColor: tokens.colorNeutralBackground2,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    margin: 0,
    minInlineSize: 0,
  },
  sectionTitle: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "8px",
    flexWrap: "wrap",
  },
  infoBar: {
    display: "flex",
    alignItems: "center",
    gap: "8px",
    padding: "10px 12px",
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorNeutralBackground1,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    color: tokens.colorNeutralForeground2,
    fontSize: tokens.fontSizeBase200,
    lineHeight: tokens.lineHeightBase200,
  },
  chipGrid: {
    display: "flex",
    flexWrap: "wrap",
    gap: "6px",
    marginTop: "2px",
    marginBottom: 0,
    padding: 0,
    listStyleType: "none",
  },
  permRow: {
    display: "flex",
    flexWrap: "wrap",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "8px",
    minHeight: "36px",
    paddingTop: "6px",
    paddingBottom: "6px",
    paddingLeft: "8px",
    paddingRight: "8px",
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.colorNeutralStroke2,
    borderTopWidth: 0,
    borderLeftWidth: 0,
    borderRightWidth: 0,
    margin: 0,
    minInlineSize: 0,
  },
  permRowHighEnabled: {
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorStatusDangerBackground1,
    borderBottomColor: tokens.colorStatusDangerBorder1,
  },
  permRowNormalEnabled: {
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorBrandBackground2,
    borderBottomColor: tokens.colorBrandStroke2,
  },
  disclosure: {
    marginTop: "4px",
  },
  disclosureSummary: {
    display: "flex",
    width: "100%",
    boxSizing: "border-box",
    alignItems: "center",
    gap: "8px",
    minHeight: "36px",
    paddingTop: "6px",
    paddingBottom: "6px",
    paddingLeft: "8px",
    paddingRight: "8px",
    borderRadius: tokens.borderRadiusMedium,
    cursor: "pointer",
    color: tokens.colorNeutralForeground2,
    fontSize: tokens.fontSizeBase200,
    fontWeight: tokens.fontWeightSemibold,
    listStyleType: "none",
    "&:hover": {
      backgroundColor: tokens.colorNeutralBackground1Hover,
    },
    "&::-webkit-details-marker": {
      display: "none",
    },
  },
  statusBanner: {
    display: "flex",
    alignItems: "center",
    gap: "8px",
    padding: "10px 12px",
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorStatusSuccessBackground1,
    border: `1px solid ${tokens.colorStatusSuccessBorder1}`,
    color: tokens.colorStatusSuccessForeground1,
    fontSize: tokens.fontSizeBase300,
    fontWeight: tokens.fontWeightSemibold,
  },
  disclosureBody: {
    display: "flex",
    flexDirection: "column",
    gap: "4px",
    marginTop: "6px",
  },
  emptyHint: {
    fontSize: tokens.fontSizeBase200,
    color: tokens.colorNeutralForeground3,
  },
  inlineSpinner: {
    display: "inline-flex",
    alignItems: "center",
    gap: "6px",
    minHeight: "32px",
    fontSize: tokens.fontSizeBase200,
    color: tokens.colorNeutralForeground2,
  },
  actionButton: {
    minHeight: "36px",
    minWidth: "32px",
  },
});

const presetLabels: Record<string, string> = {
  personal: "个人",
  temporary: "临时",
  incognito: "无痕",
  script: "脚本（含 AI）",
  custom: "自定义",
};

type Risk = "normal" | "high";
type PermissionSpec = readonly [cap: string, label: string, risk: Risk, studioOnly?: boolean];

const cloudPermissions: ReadonlyArray<PermissionSpec> = [
  ["cloudPrivacyRead", "云端隐私读取（高风险）", "high"],
  ["payment", "付费与扣费（高风险）", "high"],
  ["destructiveDelete", "不可逆删除（高风险）", "high"],
  ["outboundSend", "代为对外发送（高风险）", "high"],
  ["crossDreamDelegation", "跨梦境委托（高风险）", "high"],
  ["studioPublish", "造梦空间发布与上架（高风险）", "high", true],
];

const localPermissions: ReadonlyArray<PermissionSpec> = [
  ["notifications", "通知（普通）", "normal"],
  ["backgroundRun", "后台运行（普通）", "normal"],
  ["foregroundCamera", "前台摄像（普通）", "normal"],
  ["foregroundMicrophone", "前台麦克风（普通）", "normal"],
  ["singleLocation", "单次粗略定位（普通）", "normal"],
  ["clipboardWrite", "写入剪贴板（普通）", "normal"],
  ["localPrivacyRead", "本地隐私读取（高风险）", "high"],
  ["backgroundCamera", "后台摄像（高风险）", "high"],
  ["backgroundMicrophone", "后台麦克风（高风险）", "high"],
  ["screenCapture", "屏幕采集（高风险）", "high"],
  ["continuousLocation", "前台连续粗略定位（高风险）", "high"],
  ["clipboardRead", "读取剪贴板（高风险）", "high"],
  ["lanAndLocalhost", "局域网与本机服务（高风险）", "high"],
  ["plaintextNetwork", "明文 HTTP/WS 网络（高风险）", "high"],
  ["outboundNetwork", "对外联网（高风险）", "high"],
  ["keyExport", "密钥导出（高风险）", "high"],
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

export type { CloudManageTask } from "./PersonalConfirmation";

type ManageRequest = { kind: "login" | "privacy"; object?: string };

export async function startCloudManage(params: ManageRequest, signal?: AbortSignal) {
  const reply = await openCloudManage(rpc, params);
  return presentCloudManage(reply, signal);
}

// Keep one in-flight request per management panel.
// An abandoned request must not open a new tab after its panel has unmounted.
export function useCloudManagement() {
  const [task, setTask] = useState<CloudManageTask>();
  const pending = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => pending.current?.abort(), []);
  async function start(params: ManageRequest) {
    if (task || pending.current) return;
    const current = new AbortController();
    pending.current = current;
    try {
      const next = await startCloudManage(params, current.signal);
      if (!current.signal.aborted) setTask(next);
    } catch (error) {
      if (!current.signal.aborted) throw error;
    } finally {
      pending.current = undefined;
    }
  }
  return { task, start, clear: () => setTask(undefined) };
}

export function PendingManage({
  task,
  onDone,
  onClose,
}: {
  task: CloudManageTask;
  onDone: (note: string, state: "completed" | "cancelled" | "expired") => void;
  onClose: () => void;
}) {
  const styles = useStyles();
  const [note, setNote] = useState("");
  const [collapsed, collapse] = useState(false);
  const [unavailable, markUnavailable] = useState(false);
  const [checking, setChecking] = useState(false);
  const checkingRef = useRef(false);
  const mountedRef = useRef(true);
  const onDoneRef = useRef(onDone);
  onDoneRef.current = onDone;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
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

  const verifyStatus = useCallback(
    async (auto = false) => {
      if (checkingRef.current) return;
      checkingRef.current = true;
      setChecking(true);
      try {
        const r = await checkManagePrompt(rpc, task.id);
        if (!mountedRef.current) return;
        markUnavailable(false);
        if (r.state === "completed") {
          onDoneRef.current(
            r.discardSyncKey
              ? "已在独立管理页完成撤销并轮换同步密钥。"
              : "已在独立管理页完成权限更新。",
            "completed",
          );
        } else if (r.state === "cancelled") {
          onDoneRef.current("已在独立管理页取消，本次操作没有修改权限或提醒偏好。", "cancelled");
        } else if (r.state === "expired") {
          onDoneRef.current("本次管理页已超时失效，请重新发起。", "expired");
        } else if (!auto) {
          setNote("尚未收到独立管理页的提交结果，请先完成确认后再核验。");
        }
      } catch {
        if (mountedRef.current) {
          markUnavailable(true);
          if (!auto) setNote("暂无法核验管理状态，请稍后重试。");
        }
      } finally {
        checkingRef.current = false;
        if (mountedRef.current) setChecking(false);
      }
    },
    [task.id],
  );

  const expired = remaining === 0;

  useEffect(() => {
    // A local countdown cannot decide the final state, even when a check is in flight.
    if (expired) void verifyStatus(false);
    let debounceTimer: number | undefined;
    const scheduleVerify = () => {
      if (debounceTimer !== undefined) window.clearTimeout(debounceTimer);
      debounceTimer = window.setTimeout(() => {
        debounceTimer = undefined;
        void verifyStatus(true);
      }, 400);
    };
    const onFocus = () => {
      scheduleVerify();
    };
    const onVisibility = () => {
      if (document.visibilityState === "visible") scheduleVerify();
    };
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisibility);
    const poll = window.setInterval(() => {
      if (document.visibilityState !== "hidden") void verifyStatus(true);
    }, 3000);
    return () => {
      if (debounceTimer !== undefined) window.clearTimeout(debounceTimer);
      window.clearInterval(poll);
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [verifyStatus, expired]);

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
        请在独立管理页确认或取消本次修改。
        {remaining !== undefined &&
          (remaining > 0 ? ` 剩余 ${remaining} 秒。` : " 倒计时已结束，正在核对处理结果。")}
      </output>
      {!collapsed && task.url && !task.popupBlocked && !expired && (
        <p>若未看到独立窗口，请用下方链接继续同一次管理，无需再次申请。</p>
      )}
      {!collapsed && task.popupBlocked && !expired && (
        <p role="alert">
          未能自动打开管理页。如果浏览器拦截了弹出窗口，请选择「重新打开管理页」或复制链接继续。
        </p>
      )}
      <div className="row">
        {!collapsed && task.url && !expired && (
          <>
            <a
              href={task.url}
              target="_blank"
              rel="noopener noreferrer"
              referrerPolicy="no-referrer"
            >
              重新打开管理页
            </a>
            <Button className={styles.actionButton} onClick={() => void copyLink()}>
              复制管理链接
            </Button>
          </>
        )}
        <Button
          className={styles.actionButton}
          appearance="primary"
          disabled={checking}
          onClick={() => void verifyStatus(false)}
        >
          已在独立页完成？点此核验状态
        </Button>
        {expired && unavailable ? (
          <Button
            disabled={checking}
            className={styles.actionButton}
            appearance="subtle"
            onClick={onClose}
          >
            结束等待
          </Button>
        ) : !expired && task.url ? (
          <Button
            className={styles.actionButton}
            appearance="subtle"
            aria-expanded={!collapsed}
            onClick={() => collapse(!collapsed)}
          >
            {collapsed ? "展开管理选项" : "收起管理选项"}
          </Button>
        ) : null}
      </div>
      {note && <output>{note}</output>}
    </section>
  );
}

function PermissionGroup({
  title,
  ariaLabel,
  items,
  enabledSet,
  verified,
  pending,
  emptyLabel,
}: {
  title: string;
  ariaLabel: string;
  items: ReadonlyArray<PermissionSpec>;
  enabledSet: Set<string>;
  verified: boolean;
  pending?: boolean;
  emptyLabel: string;
}) {
  const styles = useStyles();
  const [expanded, setExpanded] = useState(false);

  const enabledItems =
    verified && !pending
      ? items
          .filter(([cap]) => enabledSet.has(cap))
          .sort((a, b) => (a[2] === b[2] ? 0 : a[2] === "high" ? -1 : 1))
      : [];
  const disabledItems = verified && !pending ? items.filter(([cap]) => !enabledSet.has(cap)) : [];

  return (
    <fieldset className={styles.sectionCard} aria-label={ariaLabel}>
      <div className={styles.sectionTitle}>
        <strong>{title}</strong>
        {verified && !pending && (
          <FluentBadge
            appearance="tint"
            color={
              enabledItems.some(([, , risk]) => risk === "high")
                ? "danger"
                : enabledItems.length > 0
                  ? "brand"
                  : "subtle"
            }
          >
            已开启 {enabledItems.length} / {items.length}
          </FluentBadge>
        )}
      </div>

      {!verified ? (
        <span className={styles.emptyHint}>等待核验当前会话权限状态…</span>
      ) : pending ? (
        <>
          <output className={styles.infoBar}>
            <FluentBadge appearance="tint" color="warning">
              等待本机确认
            </FluentBadge>
            <span>请在独立本机确认窗口中完成本次权限选择。</span>
          </output>
          <details
            className={styles.disclosure}
            open={expanded}
            onToggle={(e) => setExpanded(e.currentTarget.open)}
          >
            <summary className={styles.disclosureSummary} data-has-chevron="true">
              {expanded ? <ChevronDownRegular aria-hidden /> : <ChevronRightRegular aria-hidden />}
              <span>查看其余 {items.length} 项待确认权限</span>
            </summary>
            <div className={styles.disclosureBody}>
              {items.map(([cap, label]) => (
                <fieldset
                  key={cap}
                  className={styles.permRow}
                  aria-label={`${label}：等待本机确认`}
                >
                  <span>{label}</span>
                  <FluentBadge appearance="tint" color="warning">
                    等待本机确认
                  </FluentBadge>
                </fieldset>
              ))}
            </div>
          </details>
        </>
      ) : (
        <>
          {enabledItems.length > 0 ? (
            enabledItems.map(([cap, label, risk]) => (
              <fieldset
                key={cap}
                className={`${styles.permRow} ${risk === "high" ? styles.permRowHighEnabled : styles.permRowNormalEnabled}`}
                aria-label={`${label}：已开启`}
              >
                <span>{label}</span>
                <FluentBadge appearance="tint" color={risk === "high" ? "danger" : "brand"}>
                  已开启
                </FluentBadge>
              </fieldset>
            ))
          ) : (
            <span className={styles.emptyHint}>{emptyLabel}</span>
          )}

          {disabledItems.length > 0 && (
            <details
              className={styles.disclosure}
              open={expanded}
              onToggle={(e) => setExpanded(e.currentTarget.open)}
            >
              <summary className={styles.disclosureSummary} data-has-chevron="true">
                {expanded ? (
                  <ChevronDownRegular aria-hidden />
                ) : (
                  <ChevronRightRegular aria-hidden />
                )}
                <span>查看其余 {disabledItems.length} 项未开启权限</span>
              </summary>
              <div className={styles.disclosureBody}>
                {disabledItems.map(([cap, label]) => (
                  <fieldset key={cap} className={styles.permRow} aria-label={`${label}：已关闭`}>
                    <span>{label}</span>
                    <FluentBadge appearance="outline" color="subtle">
                      已关闭
                    </FluentBadge>
                  </fieldset>
                ))}
              </div>
            </details>
          )}
        </>
      )}
    </fieldset>
  );
}

export function VisitPanel({ account }: { account: Account }) {
  const key = JSON.stringify([account.instance, account.id, account.context]);
  return <AccountVisitPanel key={key} account={account} />;
}

function AccountVisitPanel({ account }: { account: Account }) {
  const styles = useStyles();
  const [choices, setChoices] = useState<LoginChoices>();
  const [tool, setTool] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState(false);
  const [localManaging, setLocalManaging] = useState(false);
  const [localPage, showLocalPage] = useState<string>();
  const localPending = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => localPending.current?.abort(), []);
  const [cloudOpening, setCloudOpening] = useState(false);
  const [statusMsg, setStatusMsg] = useState<{
    text: string;
    state: "completed" | "cancelled" | "expired" | "error";
  }>();
  const { task: manageTask, start, clear } = useCloudManagement();
  const [revision, change] = useState(0);
  const version = useRef(0);
  const busy = localManaging || cloudOpening;

  useEffect(() => {
    const refresh = () => change((n) => n + 1);
    window.addEventListener("hotel-login-tool", refresh);
    return () => window.removeEventListener("hotel-login-tool", refresh);
  }, []);

  useEffect(() => {
    if (busy) return;
    const seq = revision;
    version.current = seq;
    setLoading(true);
    const poller = startVisiblePoll(
      async (signal) => {
        try {
          const me = await rpc<Account & { loginTool?: string }>("me", {}, signal);
          if (signal.aborted || seq !== version.current) return false;
          if (
            me.id !== account.id ||
            me.instance !== account.instance ||
            me.context !== account.context ||
            !me.loginChoices
          )
            throw Error("UNVERIFIED_SESSION");
          setLoading(false);
          setProblem(false);
          setChoices(me.loginChoices);
          setTool(native && typeof me.loginTool === "string" ? me.loginTool : undefined);
          if (me.loginChoices.pending) return 1200;
          if (native && me.loginTool) return 7500;
          return false;
        } catch {
          if (signal.aborted || seq !== version.current) return false;
          setLoading(false);
          setChoices(undefined);
          setProblem(true);
          setTool(undefined);
          return false;
        }
      },
      { intervalMs: 7500, immediate: true },
    );
    return () => poller.stop();
  }, [busy, revision, account.id, account.instance, account.context]);

  async function openLocalManager() {
    if (busy || localPending.current) return;
    const pending = new AbortController();
    localPending.current = pending;
    setLocalManaging(true);
    setStatusMsg(undefined);
    type Status = {
      changed?: boolean;
      revoked?: string[];
      url?: string;
      state?: "pending" | "completed" | "cancelled";
      reminders?: string;
    };
    try {
      let res = await rpc<Status>("manageLocalPermissions", {}, pending.signal);
      pending.signal.throwIfAborted();
      if (!native) {
        if (res.url !== "./client/permissions") throw Error("LOCAL_UNAVAILABLE");
        const url = new URL(res.url, location.href);
        if (url.origin !== location.origin) throw Error("LOCAL_UNAVAILABLE");
        const info = await fetch("./client/info", {
          signal: pending.signal,
          redirect: "error",
          credentials: "same-origin",
          cache: "no-store",
        });
        if (!info.ok) throw Error("LOCAL_UNAVAILABLE");
        const config = await info.json();
        pending.signal.throwIfAborted();
        if (config.webIsolation === "firefox-container" && config.approvalOrigin === url.origin) {
          const login = await import("./web-login");
          pending.signal.throwIfAborted();
          await login.openIsolatedPrompt(url);
        } else if (
          config.webIsolation === "separate-origin" &&
          new URL(config.approvalOrigin).hostname !== url.hostname
        ) {
          showLocalPage(url.href);
          try {
            window.open(url.href, "_blank", "noopener,noreferrer");
          } catch {
            // The link below opens this same server-rendered page.
          }
        } else throw Error("LOCAL_UNAVAILABLE");
        const end = Date.now() + 120_000;
        while (!res.changed && (!res.state || res.state === "pending") && Date.now() < end) {
          await new Promise((resolve) => window.setTimeout(resolve, 1000));
          pending.signal.throwIfAborted();
          res = await rpc<Status>("manageLocalPermissions", { status: true }, pending.signal);
        }
      }
      pending.signal.throwIfAborted();
      if (res.changed) {
        if (!native) {
          const me = await rpc<Account>("me", {}, pending.signal);
          pending.signal.throwIfAborted();
          if (
            me.id !== account.id ||
            me.instance !== account.instance ||
            me.product !== account.product ||
            me.context !== account.context
          )
            throw Error("UNVERIFIED_SESSION");
          announceDeviceWithdrawals(me, res.revoked);
          setChoices(me.loginChoices);
        }
        window.dispatchEvent(
          new CustomEvent("hotel-device-revoked", { detail: { revoked: res.revoked ?? [] } }),
        );
        setStatusMsg(
          res.reminders === "SYSTEM_CLEANUP_REQUIRED"
            ? { state: "error", text: "权限已撤销。系统提醒清理失败，请在系统通知设置中检查。" }
            : { state: "completed", text: "已在独立本机管理弹窗完成撤销。" },
        );
      } else if (!native && res.state === "pending") {
        setStatusMsg({ state: "expired", text: "本次权限管理已超时，正在刷新当前状态。" });
      } else {
        setStatusMsg({ state: "cancelled", text: "未修改本机权限。" });
      }
    } catch {
      if (!pending.signal.aborted)
        setStatusMsg({ state: "error", text: "无法打开独立本机权限管理界面，请重试。" });
    } finally {
      showLocalPage(undefined);
      localPending.current = undefined;
      setLocalManaging(false);
      change((n) => n + 1);
    }
  }

  async function openCloudManager() {
    if (busy || manageTask) return;
    setCloudOpening(true);
    setStatusMsg(undefined);
    try {
      await start({ kind: "login" });
    } catch (error) {
      const expired =
        error instanceof Error &&
        ["PRIVACY_LOGIN_REQUIRED", "SIGNED_OUT", "LOGIN_EXPIRED"].includes(error.message);
      setStatusMsg(
        expired
          ? {
              state: "expired",
              text: `若仍在本页，请先保存${native ? "当前窗口" : "各标签页"}的工作，再在本页底部选择「退出登录」。重新登录当前账号（${account.name} · ${account.id.slice(0, 8)}）后，打开「旅者档案」→「账号与连接」，重新发起云端权限管理。`,
            }
          : { state: "error", text: "暂时无法打开独立管理页。请核对连接后重试。" },
      );
    } finally {
      setCloudOpening(false);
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
    ([, , , studioOnly]) => !studioOnly || account.product === "studio",
  );
  const hasActiveCloud = cloudSet.size > 0;
  const hasActiveLocal = localSet.size > 0 || Boolean(choices?.pending);
  const expiryText = !choices
    ? "未核验"
    : choices.expires
      ? `仅限本次登录（有效期至 ${new Date(choices.expires * 1000).toLocaleString("zh-CN", { hour12: false })}，退出或重启不继承）`
      : "仅限本次登录（退出或重启后不继承）";

  return (
    <section className="visitOptions" aria-label="本次登录的自动允许（只读状态）">
      <h3>本次登录的自动允许</h3>
      <p>
        这里只显示本次登录预先允许的权限。未开启的项目仍可按需申请，已单独授予的权限继续有效。
        要撤销预允许，请用下方的管理按钮，在独立窗口中确认。
        {!native && "网页版也可分别管理云端和本机权限。浏览器和站点策略仍会限制可用能力。"}
      </p>
      {loading && !choices && <Spinner size="small" label="正在核验本次登录状态" />}
      <output aria-live="polite" aria-label={`当前预设：${activePreset}`}>
        当前预设：<strong>{activePreset}</strong>
      </output>
      <fieldset className="visitGroup" aria-label={`本次登录期限：${expiryText}`}>
        本次登录期限：{expiryText}
      </fieldset>
      <fieldset className="visitGroup" aria-label="本次登录的账号保留方式">
        <span>保留方式：</span>
        {choices?.retention ? (
          <ul className={styles.chipGrid} aria-label="账号保留状态芯片">
            {retentionLabels.map(([k, lbl]) => {
              const on = Boolean(choices.retention?.[k]);
              return (
                <li key={k}>
                  <FluentBadge
                    appearance={on ? "tint" : "outline"}
                    color={on ? "brand" : "subtle"}
                    aria-label={`${lbl}：${on ? "开启" : "关闭"}`}
                  >
                    {lbl} · {on ? "开启" : "关闭"}
                  </FluentBadge>
                </li>
              );
            })}
          </ul>
        ) : (
          <span>
            {!choices ? "未核验" : native ? "由本机账号策略管理" : "由当前浏览器独立会话管理"}
          </span>
        )}
      </fieldset>
      {choices &&
        (tool ? (
          <p>
            本次登录已选 <bdi>{tool}</bdi>。仍需分别授予操作范围，其他工具不会继承。
          </p>
        ) : (
          <p>当前未包含 AI。</p>
        ))}

      <PermissionGroup
        title={choices ? "云端权限（在当前酒店生效）" : "云端权限（在当前酒店生效 · 未核验）"}
        ariaLabel="云端逐项权限状态"
        items={visibleCloud}
        enabledSet={cloudSet}
        verified={Boolean(choices)}
        emptyLabel="当前未开启任何云端高风险权限。"
      />

      <PermissionGroup
        title={choices ? "本机权限（仅在这台设备生效）" : "本机权限（仅在这台设备生效 · 未核验）"}
        ariaLabel="本机逐项权限状态"
        items={localPermissions}
        enabledSet={localSet}
        verified={Boolean(choices)}
        pending={Boolean(choices?.pending)}
        emptyLabel="当前未开启任何本机权限。"
      />

      {problem && <p role="alert">暂时无法核验本次登录的选择。</p>}
      {statusMsg && (
        <output
          className={statusMsg.state === "completed" ? styles.statusBanner : undefined}
          data-outcome={statusMsg.state}
          aria-live="polite"
        >
          {statusMsg.state === "completed" ? (
            <CheckmarkCircleRegular aria-hidden />
          ) : (
            <InfoRegular aria-hidden />
          )}
          <span>{statusMsg.text}</span>
        </output>
      )}
      {manageTask && (
        <PendingManage
          task={manageTask}
          onDone={(text, state) => {
            clear();
            setStatusMsg({ text, state });
            change((n) => n + 1);
          }}
          onClose={clear}
        />
      )}
      <div className="row">
        <Button
          className={styles.actionButton}
          appearance={hasActiveLocal ? "primary" : "secondary"}
          disabled={busy || !choices}
          onClick={() => void openLocalManager()}
        >
          管理本机权限
        </Button>
        {localPage && (
          <a
            href={localPage}
            target="_blank"
            rel="noopener noreferrer"
            referrerPolicy="no-referrer"
          >
            重新打开本机权限页
          </a>
        )}
        {localManaging && (
          <Button onClick={() => localPending.current?.abort()}>结束等待并刷新</Button>
        )}
        {localManaging && (
          <output className={styles.inlineSpinner} aria-live="polite">
            <Spinner size="tiny" />
            <span>等待独立窗口确认…</span>
          </output>
        )}
        <Button
          className={styles.actionButton}
          appearance={hasActiveCloud ? "primary" : "secondary"}
          disabled={busy || !choices || !!manageTask}
          onClick={() => void openCloudManager()}
        >
          {native ? "管理云端权限" : "在酒店独立页管理云端权限"}
        </Button>
        <Button
          className={styles.actionButton}
          appearance="outline"
          icon={<ArrowSyncRegular />}
          disabled={busy}
          onClick={() => change(revision + 1)}
        >
          重新核验
        </Button>
      </div>
    </section>
  );
}
