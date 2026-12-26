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
import { native, rpc } from "./connection";
import { startVisiblePoll } from "./useVisiblePoll";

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
  ["singleLocation", "单次定位（普通）", "normal"],
  ["clipboardWrite", "写入剪贴板（普通）", "normal"],
  ["localPrivacyRead", "本地隐私读取（高风险）", "high"],
  ["backgroundCamera", "后台摄像（高风险）", "high"],
  ["backgroundMicrophone", "后台麦克风（高风险）", "high"],
  ["screenCapture", "屏幕采集（高风险）", "high"],
  ["continuousLocation", "连续定位（高风险）", "high"],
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
  const styles = useStyles();
  const [note, setNote] = useState("");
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
        const r = await rpc<{ state: string; discardSyncKey?: boolean }>("checkManagePrompt", {
          prompt: task.id,
        });
        if (!mountedRef.current) return;
        if (r.state === "completed") {
          onDoneRef.current(
            r.discardSyncKey
              ? "已在独立管理页完成撤销并轮换同步密钥，状态已刷新。"
              : "已在独立管理页完成权限更新，状态已刷新。",
          );
        } else if (r.state === "cancelled") {
          onDoneRef.current("已在独立管理页取消本次修改。");
        } else if (r.state === "expired") {
          onDoneRef.current("本次管理页已超时失效，请重新发起。");
        } else if (!auto) {
          setNote("尚未收到独立管理页的提交结果，请先完成确认后再核验。");
        }
      } catch {
        if (mountedRef.current && !auto) setNote("暂无法核验管理状态，请稍后重试。");
      } finally {
        checkingRef.current = false;
        if (mountedRef.current) setChecking(false);
      }
    },
    [task.id],
  );

  const expired = remaining === 0;

  useEffect(() => {
    if (expired) return;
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
        <Button className={styles.actionButton} appearance="subtle" onClick={onClose}>
          关闭等待
        </Button>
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
  const styles = useStyles();
  const [choices, setChoices] = useState<LoginChoices>();
  const [tool, setTool] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState(false);
  const [localManaging, setLocalManaging] = useState(false);
  const [cloudOpening, setCloudOpening] = useState(false);
  const [statusMsg, setStatusMsg] = useState("");
  const [manageTask, setManageTask] = useState<CloudManageTask>();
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
          if (me.id !== account.id || me.instance !== account.instance || !me.loginChoices)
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
  }, [busy, revision, account.id, account.instance]);

  async function openLocalManager() {
    if (!native || busy) return;
    setLocalManaging(true);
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
      setLocalManaging(false);
    }
  }

  async function openCloudManager() {
    if (busy) return;
    setCloudOpening(true);
    setStatusMsg("");
    try {
      const task = await startCloudManage({ kind: "login" });
      setManageTask(task);
    } catch {
      setStatusMsg("无法启动独立云端权限管理页，请确认当前为有效交互登录。");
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
      ? `仅限本次交互登录（有效期至 ${new Date(choices.expires * 1000).toLocaleString("zh-CN", { hour12: false })}，退出或重启不继承）`
      : "仅限本次交互登录（退出或重启后不继承）";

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
        title={choices ? "云端权限（酒店服务端鉴权）" : "云端权限（酒店服务端鉴权 · 未核验）"}
        ariaLabel="云端逐项权限状态"
        items={visibleCloud}
        enabledSet={cloudSet}
        verified={Boolean(choices)}
        emptyLabel="当前未开启任何云端高风险权限。"
      />

      {!native ? (
        <div className={styles.infoBar} role="note" aria-label="本机逐项权限状态">
          <InfoRegular aria-hidden />
          <span>本机权限（16 项）仅适用于 Windows / Android 原生客户端</span>
        </div>
      ) : (
        <PermissionGroup
          title={choices ? "本机权限（酒店本地后端鉴权）" : "本机权限（酒店本地后端鉴权 · 未核验）"}
          ariaLabel="本机逐项权限状态"
          items={localPermissions}
          enabledSet={localSet}
          verified={Boolean(choices)}
          pending={Boolean(choices?.pending)}
          emptyLabel="当前未开启任何本机权限。"
        />
      )}

      {problem && <p role="alert">暂时无法核验本次登录的选择。</p>}
      {statusMsg && (
        <output className={styles.statusBanner}>
          <CheckmarkCircleRegular aria-hidden />
          <span>{statusMsg}</span>
        </output>
      )}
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
            className={styles.actionButton}
            appearance={hasActiveLocal ? "primary" : "secondary"}
            disabled={busy || !choices}
            onClick={() => void openLocalManager()}
          >
            管理本机权限
          </Button>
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
          disabled={busy || !choices}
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
