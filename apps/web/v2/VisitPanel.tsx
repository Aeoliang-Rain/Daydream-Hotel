import { Button } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import type { Account, LoginChoices } from "../../../platform/sdk/src/client";
import { native, rpc } from "./connection";

const options = [
  ["cloudPrivacy", "云端隐私数据读取"],
  ["localPrivacy", "本地隐私数据读取"],
  ["device", "设备权限"],
] as const;

const presetLabels: Record<string, string> = {
  personal: "个人",
  temporary: "临时",
  incognito: "无痕",
  script: "脚本（含 AI）",
  custom: "自定义",
};

const permissionLabels: Record<string, string> = {
  notifications: "通知（普通）",
  backgroundRun: "后台运行（普通）",
  foregroundCamera: "前台摄像（普通）",
  foregroundMicrophone: "前台麦克风（普通）",
  singleLocation: "单次定位（普通）",
  clipboardWrite: "写入剪贴板（普通）",
  cloudPrivacyRead: "云端隐私读取（高风险）",
  localPrivacyRead: "本地隐私读取（高风险）",
  backgroundCamera: "后台摄像（高风险）",
  backgroundMicrophone: "后台麦克风（高风险）",
  screenCapture: "屏幕采集（高风险）",
  continuousLocation: "连续定位（高风险）",
  clipboardRead: "读取剪贴板（高风险）",
  lanAndLocalhost: "局域网与本机服务（高风险）",
  plaintextNetwork: "明文 HTTP/WS 网络（高风险）",
  outboundNetwork: "对外联网（高风险）",
  keyExport: "密钥导出（高风险）",
  payment: "付费与扣费（高风险）",
  destructiveDelete: "不可逆删除（高风险）",
  outboundSend: "代为对外发送（高风险）",
  crossDreamDelegation: "跨梦境委托（高风险）",
  studioPublish: "造梦空间发布与上架（高风险）",
};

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
export function VisitPanel({ account }: { account: Account }) {
  const [choices, setChoices] = useState<LoginChoices>();
  const [tool, setTool] = useState<string>();
  const [problem, setProblem] = useState(false);
  const [busy, setBusy] = useState(false);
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
    async function load() {
      try {
        const me = await rpc<Account & { loginTool?: string }>("me", {}, guard.signal);
        if (guard.signal.aborted || seq !== version.current) return;
        if (me.id !== account.id || me.instance !== account.instance || !me.loginChoices)
          throw Error("UNVERIFIED_SESSION");
        setProblem(false);
        setChoices(me.loginChoices);
        setTool(native && typeof me.loginTool === "string" ? me.loginTool : undefined);
        if (me.loginChoices.pending) timer = setTimeout(load, 1200);
        else if (native && me.loginTool) timer = setTimeout(load, 7500);
      } catch {
        if (guard.signal.aborted || seq !== version.current) return;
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
  async function close(scope: string) {
    if (busy) return;
    version.current++;
    setBusy(true);
    setChoices(undefined);
    try {
      if (scope === "device" || scope === "all")
        window.dispatchEvent(new Event("hotel-device-revoked"));
      await rpc("closeLoginChoice", { scope });
    } catch {
      setProblem(true);
    } finally {
      setBusy(false);
    }
  }
  const activePreset = choices?.preset
    ? (presetLabels[choices.preset] ?? choices.preset)
    : undefined;
  const granular = Array.from(
    new Set([...(choices?.cloudAllowed ?? []), ...(choices?.localAllowed ?? [])]),
  );
  return (
    <section className="visitOptions" aria-label="本次登录的自动允许">
      <h3>本次登录的自动允许</h3>
      <p>
        与账号保留方式合一选定（个人 / 临时 / 无痕 / 脚本 /
        自定义）。此页仅展示当前状态并允许向下撤销关闭；新增或扩大权限须在独立更高层级登录/授权界面完成，系统权限仍需单独确认。
      </p>
      {activePreset && (
        <p aria-live="polite">
          当前预设：<strong>{activePreset}</strong>（仅限本次登录）
        </p>
      )}
      {choices?.retention && (
        <p aria-label="本次登录的账号保留方式">
          保留方式：
          {retentionLabels
            .map(([k, lbl]) => `${lbl}${choices.retention?.[k] ? "开启" : "关闭"}`)
            .join(" · ")}
        </p>
      )}
      {choices &&
        (tool ? (
          <p>
            本次登录已选 <bdi>{tool}</bdi>。仍需分别授予操作范围，其他工具不会继承。
          </p>
        ) : (
          <p>当前未包含 AI。</p>
        ))}
      {granular.length > 0 && (
        <div className="stack" aria-label="已预选权限清单">
          {granular.map((cap) => {
            const capLabel = permissionLabels[cap] ?? cap;
            return (
              <div key={cap} className="visitOption">
                <span>{capLabel}</span>
                <span>已开启</span>
                <Button
                  size="small"
                  aria-label={`关闭 ${capLabel}`}
                  onClick={() => void close(cap)}
                >
                  关闭
                </Button>
              </div>
            );
          })}
        </div>
      )}
      {options.map(([key, label]) => {
        const available = native || key === "cloudPrivacy";
        const pending = key !== "cloudPrivacy" && choices?.pending;
        const enabled = available && choices?.[key] === true;
        return (
          <div key={key} className="visitOption">
            <span>{label}</span>
            <span>
              {!available
                ? "仅本机客户端"
                : !choices
                  ? "未核验"
                  : pending
                    ? "等待本机确认"
                    : enabled
                      ? "已开启"
                      : "已关闭"}
            </span>
            {enabled && (
              <Button
                size="small"
                aria-label={`关闭${label}的自动允许`}
                onClick={() => void close(key)}
              >
                关闭
              </Button>
            )}
          </div>
        );
      })}
      {problem && <p role="alert">暂时无法核验本次登录的选择。</p>}
      <div>
        <Button
          disabled={busy || (!choices?.pending && !options.some(([k]) => choices?.[k] === true))}
          onClick={() => void close("all")}
        >
          全部关闭
        </Button>
        <Button appearance="subtle" disabled={busy} onClick={() => change(revision + 1)}>
          重新核验
        </Button>
      </div>
    </section>
  );
}
