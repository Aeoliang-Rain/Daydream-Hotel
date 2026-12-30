import { Button, Field, Input, Textarea } from "@fluentui/react-components";
import {
  ArrowSyncRegular,
  CheckmarkRegular,
  CopyRegular,
  ShieldCheckmarkRegular,
} from "@fluentui/react-icons";
import { useCallback, useEffect, useState } from "react";
import type { Account } from "../../../platform/sdk/src/client";
import { useDecision } from "./Decision";
import { copyText } from "./LegalNotice";
import { usePersonalConfirmation } from "./PersonalConfirmation";
import { native, rpc } from "./connection";
import {
  type Action,
  type Current,
  type Entry,
  type Identity,
  type Recovery,
  assertAccount,
  changeTrust,
  clearIdentity,
  createIdentity,
  fingerprint,
  status,
} from "./device-host";
import "./devices.css";

function errorText(e: unknown) {
  const messages: Record<string, string> = {
    PERSONAL_CONFIRMATION_CANCELLED: "已取消或已过期，设备状态未修改。",
    TEMPORARY_DEVICE: "本次登录未保留设备密钥，不能登记为长期可信设备。",
    DEVICE_CONFIRMATION_REQUIRED: "请在酒店独立页面确认本次设备操作。",
    DEVICE_UNAVAILABLE: "无法安全读写设备身份。请检查本机安全存储、剩余空间和连接。",
    DEVICE_CHANGED: "当前旅者或本机身份已发生变化。请刷新后再操作。",
    STALE_DEVICE_STATE: "本次确认已失效。请刷新，重新核对设备。",
    LAST_TRUSTED_DEVICE: "请先批准另一台设备，才能撤销最后一台可信设备。",
    REAUTH_REQUIRED: "安全操作需要在登录后两分钟内确认。请重新登录。",
    DEVICE_LIMIT: "待核验设备已满。请先处理旧申请，或在最早申请满 24 小时后重新登记。",
    TRUSTED_DEVICE_LIMIT: "已有 32 台可信设备。请先撤销不再使用的设备。",
    INDEPENDENT_REVIEW_REQUIRED: "本人不能审批自己的恢复申请。请联系另一位管理员或服务器所有者。",
    DEVICE_NOT_AUTHORIZED: "当前设备无权执行此操作。请刷新设备列表。",
    CONFLICT: "登记未完成。若已撤销本机，请核对记录，再清除本机密钥并重新登记。",
  };
  return (e instanceof Error && messages[e.message]) || "未能完成设备操作。请刷新后核对结果。";
}
function useTask() {
  const [busy, wait] = useState(false);
  const [notice, say] = useState("");
  const run = useCallback(async (fn: () => Promise<unknown>) => {
    wait(true);
    say("");
    try {
      const result = await fn();
      say(typeof result === "string" ? result : "");
    } catch (e) {
      say(errorText(e));
    } finally {
      wait(false);
    }
  }, []);
  return { busy, notice, run };
}
function Print({ value }: { value: string }) {
  const formatted = value.match(/.{1,8}/g)?.join(" ") ?? value;
  const [copied, setCopied] = useState<"idle" | "done" | "error">("idle");
  useEffect(() => {
    if (copied === "idle") return;
    const timer = window.setTimeout(() => setCopied("idle"), 2500);
    return () => window.clearTimeout(timer);
  }, [copied]);
  return (
    <div className="fingerprintRow">
      <code className="fingerprint fingerprintPill" dir="ltr">
        {formatted}
      </code>
      <Button
        className="fingerprintCopyBtn"
        appearance="outline"
        icon={copied === "done" ? <CheckmarkRegular /> : <CopyRegular />}
        onClick={async (event) => {
          try {
            if (typeof navigator.clipboard?.writeText === "function") {
              await navigator.clipboard.writeText(formatted);
            } else {
              await copyText(formatted, event);
            }
            setCopied("done");
          } catch {
            setCopied("error");
          }
        }}
      >
        {copied === "done" ? "已复制" : "复制指纹"}
      </Button>
      {copied === "error" && <output>无法自动复制，请手动选择上方指纹。</output>}
    </div>
  );
}
export function Devices({ account }: { account: Account }) {
  const { busy, notice, run } = useTask();
  const { ask, dialog } = useDecision();
  const { confirm, prompt } = usePersonalConfirmation();
  const keepKeys = account.loginChoices?.retention?.retainDeviceKeys === true;
  const [current, setCurrent] = useState<Current | null>(null);
  const [rows, setRows] = useState<Entry[]>([]);
  const [recovery, setRecovery] = useState("");
  const [localHash, setHash] = useState("");
  const [loaded, ready] = useState(false);
  const [confirmed, compare] = useState("");
  const refresh = useCallback(async () => {
    assertAccount(account);
    const { devices } = await rpc<{ devices: Entry[] }>("devices");
    const here = await status(account);
    const hash = here ? await fingerprint(here.device) : "";
    for (const row of devices) {
      if ((await fingerprint(row.device)) !== row.fingerprint) throw Error("DEVICE_CHANGED");
      if (here?.device.deviceId === row.device.deviceId && hash !== row.fingerprint)
        throw Error("DEVICE_CHANGED");
    }
    assertAccount(account);
    setRows(devices);
    setCurrent(here);
    setHash(hash);
    ready(true);
    compare("");
  }, [account]);
  useEffect(() => {
    void run(refresh);
  }, [refresh, run]);
  const local = rows.find((x) => x.device.deviceId === current?.device.deviceId);
  const others = rows.filter((x) => x.device.deviceId !== current?.device.deviceId);
  const trusted = local?.state === "trusted";
  const only = rows.filter((x) => x.state === "trusted").length === 1;
  function mutate(action: Action, description: string, target?: Identity) {
    void run(async () => {
      if (!(await ask(description))) return;
      const active = current ?? (await createIdentity(account));
      setCurrent(active);
      setRecovery("");
      setHash(await fingerprint(active.device));
      const result = await changeTrust(account, active, action, target ?? active.device, (nonce) =>
        confirm("device", nonce, () => rpc("openCloudManage", { kind: "device", nonce })),
      );
      window.dispatchEvent(new Event("hotel-device-changed"));
      await refresh();
      setRecovery(result.request ?? "");
      if (result.request)
        return "已提交恢复申请。请在 30 分钟内通过独立渠道联系管理员核对完整指纹。";
      if (action === "revoke") return "已撤销设备。已有的本地副本仍可能被读取。";
      return result.state === "pending" ? "等待另一台可信设备批准。" : "这台设备已被信任。";
    });
  }
  return (
    <section className="stack devicePanel" aria-busy={busy}>
      <div className="row">
        <h2>设备与加密</h2>
        <Button disabled={busy} icon={<ArrowSyncRegular />} onClick={() => run(refresh)}>
          刷新设备
        </Button>
      </div>
      <p>设备身份用于端到端加密，与登录验证方式分开管理。核对时请在两台设备上逐组比对完整指纹。</p>
      {prompt}
      {!keepKeys && (
        <p>
          本次登录使用临时设备身份和密钥，结束后清除。请在登录时选择保留设备密钥后再管理长期信任。
        </p>
      )}
      {loaded && keepKeys && (
        <div className="deviceEntry">
          <h3>
            {trusted
              ? "本机已受信任"
              : local
                ? "本机等待核验"
                : current
                  ? "本机尚未获得信任"
                  : native
                    ? "登记当前设备"
                    : "登记当前浏览器"}
          </h3>
          {localHash && <Print value={localHash} />}
          {trusted && local && (
            <div className="row">
              <Button
                disabled={busy || only}
                onClick={() =>
                  mutate(
                    "revoke",
                    "撤销本机的信任？撤销后本机不能继续收取新密钥。其他可信设备仍可使用。",
                    local.device,
                  )
                }
              >
                撤销设备
              </Button>
              {only && <small>最后一台可信设备不能撤销</small>}
            </div>
          )}
          {local && !trusted && recovery && (
            <div>
              <p>供服务器所有者核对的恢复申请</p>
              <p>申请编号 {recovery}</p>
              <p>酒店 {account.instance}</p>
              <p>旅者 {account.id}</p>
            </div>
          )}
          {!local && (
            <>
              <p>
                {native
                  ? "设备密钥受本机系统保护。删除应用数据、重置系统或卸载应用可能导致密钥丢失。"
                  : "密钥留在这个浏览器中。清除站点数据、使用隐私窗口或更换浏览器可能导致密钥丢失。"}
              </p>
              <Button
                appearance="primary"
                disabled={busy}
                icon={<ShieldCheckmarkRegular />}
                onClick={() =>
                  mutate(
                    "enroll",
                    "为当前旅者在本机登记长期设备身份？服务端仅接收设备标识、公钥和登记证明。首次登记将建立信任，新增设备需要单独批准。",
                  )
                }
              >
                登记本机
              </Button>
            </>
          )}
          {local && !trusted && (
            <>
              <p>请在可信设备上打开同一旅者的设备列表，核对指纹后批准，再在此处刷新。</p>
              <Button
                disabled={busy}
                onClick={() =>
                  mutate(
                    "requestRecovery",
                    "仅在全部可信设备丢失时申请恢复。审批后原设备将全部撤销。此操作无法找回已删除的密钥或未备份的历史。",
                  )
                }
              >
                所有可信设备均已丢失
              </Button>
            </>
          )}
          {current && !local && (
            <Button
              disabled={busy}
              onClick={() =>
                run(async () => {
                  if (
                    !current ||
                    !(await ask(
                      "永久删除本机此客户端内该旅者的设备密钥、会话状态和未确认的密文？未备份的数据可能永远无法再读。",
                    ))
                  )
                    return;
                  await clearIdentity(account, current, () =>
                    confirm("device", current.device.deviceId, () =>
                      rpc("openCloudManage", { kind: "clearDevice", target: current.device }),
                    ),
                  );
                  await refresh();
                  return "已清除本机密钥。";
                })
              }
            >
              清除本机密钥
            </Button>
          )}
        </div>
      )}
      {notice && <output>{notice}</output>}
      {loaded && others.length > 0 && <h3>{current ? "其他设备" : "此旅者的设备"}</h3>}
      {others.map(({ device, state, fingerprint: fp }) => {
        return (
          <div className="deviceEntry" key={device.deviceId}>
            <strong>{state === "trusted" ? "已信任" : "待核验"}</strong>
            <Print value={fp} />
            {trusted && state === "pending" && (
              <Field label="对照新设备，输入指纹最后 8 位">
                <Input
                  autoComplete="off"
                  maxLength={8}
                  value={confirmed.startsWith(`${fp}:`) ? confirmed.slice(fp.length + 1) : ""}
                  onChange={(_, v) => compare(`${fp}:${v.value.trim().toLowerCase()}`)}
                />
              </Field>
            )}
            {trusted && (
              <div className="row">
                {state === "pending" && (
                  <Button
                    disabled={busy || confirmed !== `${fp}:${fp.slice(-8)}`}
                    appearance="primary"
                    onClick={() =>
                      mutate(
                        "approve",
                        "已核对全部指纹并确认这是你的新设备？批准后该设备将能接收后续加密内容，也可以批准其他设备。",
                        device,
                      )
                    }
                  >
                    批准设备
                  </Button>
                )}
                <Button
                  disabled={busy}
                  onClick={() =>
                    mutate(
                      "revoke",
                      `撤销指纹末尾为 ${fp.slice(-8)} 的设备？停止后续访问无法收回已有副本。`,
                      device,
                    )
                  }
                >
                  撤销设备
                </Button>
              </div>
            )}
          </div>
        );
      })}
      {dialog}
    </section>
  );
}

export function DeviceRecovery({ account }: { account: Account }) {
  const { busy, notice, run } = useTask();
  const { ask, dialog } = useDecision();
  const { confirm, prompt } = usePersonalConfirmation();
  const [requests, list] = useState<Recovery[] | null>(null);
  const [selected, select] = useState("");
  const [suffix, setSuffix] = useState("");
  const [reason, note] = useState("");
  const refresh = async () => {
    assertAccount(account);
    list(await rpc<Recovery[]>("deviceRecoveries"));
    select("");
    setSuffix("");
    note("");
  };
  return (
    <section className="stack devicePanel">
      <h2>设备信任恢复</h2>
      {prompt}
      <p>
        先通过独立渠道确认旅者身份和新设备指纹。恢复将撤销原有设备。遗失的密钥和未备份的历史无法恢复。
      </p>
      <Button disabled={busy} onClick={() => run(refresh)}>
        查看恢复申请
      </Button>
      {requests?.length === 0 && <p>当前没有有效的恢复申请。</p>}
      {requests?.map((item) => (
        <div key={item.request} className="deviceEntry">
          <strong>
            {item.name} · {item.user}
          </strong>
          <span>设备指纹</span>
          <Print value={item.fingerprint} />
          <span>有效期至 {new Date(item.expires).toLocaleString("zh-CN", { hour12: false })}</span>
          {item.user === account.id ? (
            <p>请由其他管理员或服务器所有者处理本人申请。</p>
          ) : selected !== item.request ? (
            <Button
              disabled={busy}
              onClick={() => {
                select(item.request);
                setSuffix("");
                note("");
              }}
            >
              核对申请
            </Button>
          ) : (
            <>
              <Field label="对照旅者提供的完整指纹，输入最后 8 位">
                <Input
                  autoComplete="off"
                  maxLength={8}
                  value={suffix}
                  onChange={(_, v) => setSuffix(v.value.trim().toLowerCase())}
                />
              </Field>
              <Field label="核验方式与恢复原因（写入审计记录，请勿填写证件号码或凭据）">
                <Textarea maxLength={160} value={reason} onChange={(_, v) => note(v.value)} />
              </Field>
              <Button
                disabled={busy || reason.trim().length < 8 || suffix !== item.fingerprint.slice(-8)}
                onClick={() =>
                  run(async () => {
                    if (
                      !(await ask(
                        `确认已独立核验 ${item.name} 的身份，并撤销其余全部设备、仅信任本次申请中的新设备？`,
                      ))
                    )
                      return;
                    assertAccount(account);
                    const recovery = {
                      user: item.user,
                      request: item.request,
                      fingerprint: item.fingerprint,
                      reason: reason.trim(),
                      confirm: "RESET DEVICE TRUST",
                    };
                    await confirm("recovery", item.request, () =>
                      rpc("openCloudManage", { kind: "recovery", recovery }),
                    );
                    assertAccount(account);
                    await rpc("recoverDevice", recovery);
                    await refresh();
                    return "已重置设备信任并记录审核结果。";
                  })
                }
              >
                恢复设备信任
              </Button>
            </>
          )}
        </div>
      ))}
      {notice && <output>{notice}</output>}
      {dialog}
    </section>
  );
}
