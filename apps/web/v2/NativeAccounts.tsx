import { Button, Checkbox, Field, Select } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import type { Account } from "../../../platform/sdk/src/client";
import { useDecision } from "./Decision";
import { post, windowsClient } from "./connection";

export const normal = {
  remember: true,
  cache: true,
  stay: true,
  auto: true,
  keepOnline: true,
  keys: true,
};
const temporary = { ...normal, cache: false, stay: false, auto: false, keepOnline: false };
const privateMode = { ...temporary, remember: false, keys: false };
const presets = { normal, temporary, privateMode };
type Settings = typeof normal;
const captions: Record<keyof Settings, string> = {
  remember: "保留账号和酒店入口",
  cache: "保留本机数据与连接设置",
  stay: "保持登录",
  auto: "下次自动登录",
  keepOnline: "关窗后保持在线",
  keys: "保留设备身份与加密密钥",
};
const names = {
  normal: "个人",
  temporary: "临时",
  privateMode: "无痕",
  custom: "自定义",
};
const sessionPresetNames: Record<string, string> = {
  personal: "个人",
  normal: "个人",
  temporary: "临时",
  incognito: "无痕",
  privateMode: "无痕",
  script: "脚本（含 AI）",
  custom: "自定义",
};
function preset(v: Settings) {
  return (
    (Object.keys(presets) as (keyof typeof presets)[]).find((k) =>
      (Object.keys(normal) as (keyof Settings)[]).every((key) => v[key] === presets[k][key]),
    ) ?? "custom"
  );
}
export function Policy({
  value,
  onChange,
  disabled,
}: { value: Settings; onChange: (v: Settings) => void; disabled: boolean }) {
  const [chosen, setChosen] = useState<keyof typeof names | undefined>(undefined);
  const derived = preset(value);
  const selected =
    chosen === "custom"
      ? "custom"
      : chosen &&
          (Object.keys(normal) as (keyof Settings)[]).every(
            (key) => value[key] === presets[chosen][key],
          )
        ? chosen
        : derived;
  return (
    <div className="stack">
      <Field label="在这台设备上">
        <Select
          disabled={disabled}
          value={selected}
          onChange={(e) => {
            const name = e.target.value as keyof typeof names;
            setChosen(name);
            if (name !== "custom") onChange(presets[name]);
          }}
        >
          {Object.entries(names).map(([id, title]) => (
            <option key={id} value={id}>
              {title}
            </option>
          ))}
        </Select>
      </Field>
      {selected === "custom" &&
        (Object.keys(captions) as (keyof Settings)[]).map((key) => {
          if (!windowsClient && key === "keepOnline") return null;
          return (
            <Checkbox
              key={key}
              label={captions[key]}
              disabled={
                disabled ||
                (!value.stay && (key === "auto" || key === "keepOnline")) ||
                (!value.remember && key !== "remember")
              }
              checked={value[key]}
              onChange={(_, d) => {
                if (key === "remember" && !d.checked) {
                  onChange(privateMode);
                  return;
                }
                const next = { ...value, [key]: Boolean(d.checked) };
                if (!next.stay) {
                  next.auto = false;
                  next.keepOnline = false;
                }
                onChange(next);
              }}
            />
          );
        })}
      <small>
        {!value.remember
          ? "会话结束后不保留本次账号和密钥。系统和浏览器可能保留访问记录。"
          : value.stay
            ? "使用本机安全存储保存登录令牌及必要的连接参数。不会保存密码。"
            : value.cache
              ? "下次需要重新登录。将保留本机资料和连接设置。"
              : value.keys
                ? "结束后只保留账号标识、酒店入口和设备密钥。"
                : "结束后只保留账号标识和酒店入口。"}
      </small>
      {!value.keys && <small>不会覆盖已有密钥，无法使用原有设备解密历史。</small>}
    </div>
  );
}
type Row = {
  id: string;
  instance: string;
  user: string;
  name: string;
  entry: string;
  default: boolean;
  saved: boolean;
  policy: Settings;
};
const serviceLabels: Record<string, string> = {
  business: "酒店业务",
  delivery: "消息与更新",
  identity: "登录与审批",
  repository: "代码仓库",
};
const serviceProblems: Record<string, string> = {
  SERVICE_REVOKED: "酒店已撤销连接",
  SERVICE_EXPIRED: "连接配置已过期",
  CONNECTION_REVIEW_REQUIRED: "等待核对连接变更",
  ENTRY_CHANGED: "酒店入口已变化",
};
type Summary = {
  issues?: { service: string; reason: string }[];
  desktop?: boolean;
  windows?: Record<string, string>;
  profiles: Row[];
  current?: string;
  policy?: Settings;
  exit: string;
};
export function profileError(e: unknown) {
  if (e instanceof Error) {
    if (Object.hasOwn(serviceProblems, e.message))
      return serviceProblems[e.message] ?? "连接已暂停，请重新核对。";
    if (e.message === "OFFLINE_UNAVAILABLE")
      return "酒店暂时无法连接，当前账号没有可用的离线梦境。请重试或改选其他酒店。";
    if (e.message === "SIGNED_OUT" || e.message === "NATIVE_EXPIRED")
      return "登录已过期。请在账号列表中重新打开原账号，或返回酒店入口重新登录。";
    if (e.message === "ACCOUNT_OPEN") return "这个账号已打开。请先在对应窗口退出登录。";
    if (e.message === "ACCOUNT_CHANGED") return "账号或酒店身份已变化。请重新选择。";
    if (e.message === "PROFILES_UNAVAILABLE")
      return "本机账号目录暂时不可用。已停止写入，请检查可用空间和系统安全存储。";
  }
  return "暂时无法打开账号，请检查网络和酒店连接设置。";
}
export function NativeAccounts({
  signed,
  manager = false,
  me,
}: { signed: boolean; manager?: boolean; me?: Account }) {
  const [summary, set] = useState<Summary>();
  const [busy, wait] = useState(false);
  const [message, report] = useState("");
  const { dialog, ask } = useDecision();
  useEffect(() => {
    let active = true;
    let timer: number | undefined;
    const refresh = async () => {
      try {
        const view: Summary = await post("accounts", { action: "list" });
        if (!active) return;
        set(view);
        if (view.desktop) timer = window.setTimeout(refresh, 2500);
      } catch (e) {
        if (active) report(profileError(e));
      }
    };
    if (!busy) void refresh();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [busy]);
  async function run(requested: string, target?: string) {
    const action =
      summary?.desktop && (requested === "switch" || requested === "choose") ? "window" : requested;
    if (busy) return;
    if (
      action === "forget" &&
      !(await ask("移除所选账号和连接设置，并结束其保存的登录？设备密钥会保留。"))
    )
      return;
    if (action === "switch" && !(await ask("切换前请先保存工作。当前窗口和运行中的梦境将关闭。")))
      return;
    wait(true);
    report("");
    try {
      const result = await post("accounts", { action, target });
      if (result.boot) return;
      if (action === "reviewConnection")
        report(
          result.discovered !== true
            ? "暂时无法核对酒店入口。仅可继续使用仍有效的连接设置，请稍后重试。"
            : result.issues?.length
              ? "部分服务仍暂停，请查看连接状态。"
              : "已核对当前账号连接。",
        );
      if (result.revoked === false)
        report("已移除本机登录信息。酒店暂未确认会话撤销，请在酒店的会话管理中核对。");
    } catch (e) {
      report(profileError(e));
    } finally {
      wait(false);
    }
  }
  if (!manager && !signed && !summary?.profiles.length && !message) return null;
  const activePreset = me?.loginChoices?.preset
    ? (sessionPresetNames[me.loginChoices.preset] ?? me.loginChoices.preset)
    : undefined;
  const savePolicy = summary?.policy ? names[preset(summary.policy)] : undefined;
  return (
    <section className={signed ? "stack panel" : "stack"}>
      {dialog}
      {manager ? <h1>账号管理器</h1> : <h2>本机账号</h2>}
      {message && <output>{message}</output>}
      {(activePreset || savePolicy) && (
        <p>
          {activePreset && savePolicy
            ? `当前会话：${activePreset} · 账号保存：${savePolicy}`
            : activePreset
              ? `当前会话：${activePreset}`
              : `账号保存：${savePolicy}`}
        </p>
      )}
      {signed && (
        <div className="stack">
          {summary?.issues?.map(({ service, reason }) => (
            <small key={service}>
              {serviceLabels[service]} · {serviceProblems[reason] ?? "连接已暂停"}
            </small>
          ))}
          <Button disabled={busy} onClick={() => void run("reviewConnection")}>
            重新核对连接
          </Button>
        </div>
      )}
      {summary?.desktop && (
        <Field label="关闭最后一个窗口时">
          <Select
            disabled={busy}
            value={summary.exit}
            onChange={(e) => void run("exitSetting", e.target.value)}
          >
            <option value="ask">每次询问</option>
            <option value="stay">留在系统托盘</option>
            <option value="quit">完全退出</option>
          </Select>
        </Field>
      )}
      {summary?.profiles.map((p) => {
        const current = p.id === summary.current;
        return (
          <div className="stack panel" key={p.id}>
            <strong>
              {p.name}
              {current ? " · 当前" : ""}
              {p.default ? " · 默认" : ""}
              {summary.windows?.[p.id] === "open"
                ? " · 窗口已打开"
                : summary.windows?.[p.id] === "background"
                  ? " · 后台在线"
                  : ""}
            </strong>
            <small>
              {p.entry} · {p.user.slice(0, 8)}
            </small>
            <small>
              账号保存：{names[preset(p.policy)]} · {p.saved ? "已保存登录" : "需重新登录"}
            </small>
            {(!current || !p.default) && (
              <div className="row">
                {!current && (
                  <Button
                    disabled={busy}
                    onClick={() => void run(signed ? "switch" : "choose", p.id)}
                  >
                    {signed && !summary.desktop ? "切换" : "打开"}
                  </Button>
                )}
                {!p.default && (
                  <Button disabled={busy} onClick={() => void run("default", p.id)}>
                    设为默认
                  </Button>
                )}
                {!current && (
                  <Button disabled={busy} onClick={() => void run("forget", p.id)}>
                    移除
                  </Button>
                )}
              </div>
            )}
          </div>
        );
      })}
      {(signed || manager) && (
        <Button disabled={busy} onClick={() => void run(signed ? "switch" : "choose")}>
          添加账号
        </Button>
      )}
    </section>
  );
}
