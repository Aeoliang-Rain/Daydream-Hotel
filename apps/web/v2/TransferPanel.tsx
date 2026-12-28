import { Button, Field, Input, ProgressBar, Select, makeStyles } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import { bytes } from "./byteSize";
import { post, windowsClient } from "./connection";
import "./transfer.css";

const useStyles = makeStyles({
  controls: {
    "& .fui-Input": {
      minHeight: "36px",
    },
    "& .fui-Input__input": {
      minHeight: "32px",
    },
    "& .fui-Select": {
      maxWidth: "360px",
    },
    "& .fui-Select__select": {
      minHeight: "36px",
    },
    "& .fui-Button": {
      minHeight: "36px",
      minWidth: "32px",
    },
    "& summary": {
      minHeight: "36px",
      display: "inline-flex",
      alignItems: "center",
      gap: "6px",
      cursor: "pointer",
    },
  },
});

type Snapshot = {
  digest?: string;
  package: string;
  instance: string;
  checkpoints: number;
  oldest: string | null;
  newest: string | null;
  bytes: number;
  version: string;
  channel: string;
  started: number;
  protected?: boolean;
  reused?: number;
};
type Ticket = {
  action: "backup" | "restore" | "serve";
  host: string;
  port: number;
  instance: string;
  package: string;
  actor: string;
  target: string | null;
  expiresAt: number;
  fingerprint: string;
  source: string;
};
type Progress = {
  digest?: string;
  history?: boolean;
  phase: string;
  busy: boolean;
  done?: number;
  total?: number;
  free?: number;
  need?: number;
  error?: string;
  result?: Snapshot;
};
const label: Record<string, string> = {
  idle: "尚未选择任务",
  ready: "等待核对服务器身份",
  selected: "已选择副本，尚未完成校验",
  confirm: "请在 Windows 确认框中核对任务",
  connecting: "正在建立专用 SSH 通道",
  snapshot: "服务器正在生成一致副本",
  space: "正在核对磁盘空间",
  downloading: "正在保存密文块",
  uploading: "正在上传到隔离区",
  checking: "正在核对所有密文块",
  restoring: "目标机正在核验限制证明并隔离恢复",
  saved: "异机副本已保存并校验密文",
  verified: "签名和全部密文块均有效",
  quarantined: "恢复完成，目标机仍处于隔离状态",
  paused: "已暂停传输，服务器任务可能仍在继续",
  cancelled: "已取消本机操作",
  revoked: "服务器已撤销本次授权",
  failed: "操作未完成",
};
const problems: Record<string, string> = {
  TRANSFER_CANCELLED: "已取消选择。",
  TRANSFER_FORBIDDEN: "身份不匹配。备份时请使用本次授权对应的酒店管理员账号。",
  INVALID_TRANSFER_TICKET: "请核对授权文件、设备公钥和本次操作。",
  FINGERPRINT_MISMATCH: "SSH 主机指纹不匹配。请通过独立渠道核对。",
  BAD_SIGNATURE: "源签名无效，无法确认副本来源。",
  SSH_NOT_INSTALLED: "Windows 未安装 OpenSSH 客户端。",
  SSH_CONNECTION_FAILED:
    "未建立可信连接。请核对主机密钥、SSH 代理内的专用身份、网络和回环端口。断线后可手动续传。",
  TRANSFER_DISABLED_OR_EXPIRED: "授权已失效或远程功能已关闭。旧授权无法继续。",
  TRANSFER_INTEGRITY: "包、版本或密文摘要异常，已停止。",
  TRANSFER_IO: "无法读写所选位置，请检查文件、磁盘权限和剩余空间。",
  INSUFFICIENT_SPACE: "空间不足。请核对本机空间、目标机隔离区和数据卷。",
  TARGET_NOT_EMPTY: "拒绝覆盖已有资料。请选择全新隔离目标。",
  RECOVERY_KEY: "恢复材料无法解开此副本，请由目标机管理员核查。",
  STALE_WITNESS: "最新限制证明与副本不一致，已停止恢复。",
  VERSION_MISMATCH: "目标机部署的版本、渠道或提交与副本不一致。",
  DUPLICATE_PACKAGE: "此目录已有同一副本。请从保留记录中重新校验。",
  REVOKE_UNCONFIRMED: "未收到服务器确认。请在服务器端撤销票据并核查审计记录。",
  TRANSFER_BUSY: "任务尚未结束，请稍后再试。",
  LOCAL_DISK_REQUIRED: "请选择本机磁盘或移动硬盘。",
  REMOTE_FAILED: "服务器操作失败。请检查受保护的任务回执，隔离目标不可上线。",
};
const message = (code: string) =>
  problems[code] ?? "未收到完整回执。请检查服务器状态，再决定是否继续原任务。";
const stamp = (n: number) => new Date(n * 1000).toLocaleString("zh-CN", { hour12: false });
function Coverage({ item }: { item: Snapshot }) {
  return (
    <div className="transfer-coverage">
      <strong>
        {stamp(item.started)} · {bytes(item.bytes)}
      </strong>
      <span>
        {item.checkpoints} 个恢复点
        {item.oldest && item.newest ? ` · ${item.oldest} 至 ${item.newest}` : ""}
      </span>
      <small>
        {item.version} · {item.channel} · {item.package}
      </small>
      {Boolean(item.reused) && <small>已复用 {bytes(item.reused ?? 0)} 经校验的本机密文</small>}
    </div>
  );
}
export function TransferPanel({ offline = false }: { offline?: boolean }) {
  const styles = useStyles();
  const [opened, setOpened] = useState(false);
  if (!windowsClient)
    return (
      <section className={`panel stack ${styles.controls}`} aria-label="异机备份与接管">
        <h2>异机备份与接管</h2>
        <p>当前平台不支持此功能。请使用 Windows 版白日梦酒店后台。</p>
      </section>
    );
  return (
    <details
      className={`transfer ${styles.controls}`}
      onToggle={(e) => {
        if (e.currentTarget.open) setOpened(true);
      }}
    >
      <summary>异机备份与接管</summary>
      {opened && <Transport offline={offline} />}
    </details>
  );
}
function Transport({ offline }: { offline: boolean }) {
  const [device, setDevice] = useState("");
  const [ticket, select] = useState<Ticket>();
  const [folder, location] = useState("");
  const [archive, open] = useState<{ archive: string; summary: Snapshot; digest: string }>();
  const [available, space] = useState<number>();
  const [proof, enter] = useState("");
  const [error, fail] = useState("");
  const [selecting, pending] = useState(false);
  const [progress, show] = useState<Progress>({ phase: "idle", busy: false });
  const [history, list] = useState<{ list: Snapshot[]; total: number }>();
  const [keep, retain] = useState(3);
  const request = useRef(0);
  const busy = selecting || progress.busy;
  const receipt =
    progress.phase !== "verified" ||
    progress.history ||
    (archive?.digest &&
      archive.digest === progress.digest &&
      archive.summary.package === progress.result?.package);
  const verified = progress.phase === "verified" && receipt && !progress.history;
  const restore = ticket?.action === "restore";
  useEffect(() => {
    let live = true;
    const ticket = request.current;
    void post("transfer", { action: "status" })
      .then((v) => {
        if (live && ticket === request.current) show(v);
      })
      .catch(() => {
        if (live && ticket === request.current) fail("未能连接 Windows 本机模块。");
      });
    return () => {
      live = false;
    };
  }, []);
  useEffect(() => {
    if (!progress.busy || selecting) return;
    let live = true;
    const ticket = request.current;
    const timer = setTimeout(
      () =>
        void post("transfer", { action: "status" })
          .then((v) => {
            if (live && ticket === request.current) show(v);
          })
          .catch(() => {
            if (live && ticket === request.current)
              show({ phase: "failed", busy: false, error: "REMOTE_UNAVAILABLE" });
          }),
      550,
    );
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [progress, selecting]);
  async function invoke(action: string, params: Record<string, unknown> = {}) {
    const sequence = ++request.current;
    pending(true);
    fail("");
    if (action === "verify") show({ phase: "selected", busy: false });
    try {
      const result = await post("transfer", { action, ...params });
      if (request.current !== sequence) return;
      switch (action) {
        case "identity":
          setDevice(result.device);
          break;
        case "ticket":
          select(result);
          open(undefined);
          enter("");
          list(undefined);
          show({ phase: "ready", busy: false });
          break;
        case "folder":
          location(result.folder);
          space(result.free);
          list(undefined);
          break;
        case "history":
          list(result);
          space(result.free);
          break;
        case "import":
          show({ phase: "selected", busy: false });
          list(undefined);
          open(result);
          break;
        case "reset":
          select(undefined);
          enter("");
          location("");
          space(undefined);
          open(undefined);
          list(undefined);
          show({ phase: "idle", busy: false });
          break;
        default:
          show(result);
      }
    } catch (e) {
      if (request.current !== sequence) return;
      if (action === "verify") show({ phase: "failed", busy: false });
      fail(message(e instanceof Error ? e.message : ""));
    } finally {
      if (request.current === sequence) pending(false);
    }
  }
  const keyMatches = Boolean(proof.trim() && ticket && proof.trim() === ticket.fingerprint);
  const resume = progress.phase === "paused" || progress.phase === "failed";
  return (
    <div className="transfer-body">
      <p>
        {offline
          ? "原酒店无法连接时，可凭目标机独立授权恢复。"
          : "仅按需执行，重新上线时不会自动发起备份。"}{" "}
        最近一次成功校验后的改动可能丢失。
      </p>
      <section>
        <h3>服务器与设备</h3>
        <div className="row">
          <Button disabled={busy} onClick={() => void invoke("identity")}>
            查看设备公钥
          </Button>
          <Button disabled={busy} onClick={() => void invoke("ticket")}>
            {ticket ? "更换授权" : "添加服务器授权"}
          </Button>
          {(ticket || archive) && (
            <Button disabled={busy} onClick={() => void invoke("reset")}>
              清除本次选择
            </Button>
          )}
        </div>
        {device && (
          <Field label="将此设备公钥交给授权管理员">
            <Input readOnly value={device} onFocus={(e) => e.target.select()} />
          </Field>
        )}
        {ticket && (
          <>
            <p>
              <strong>
                {restore ? "接管目标" : "备份源"} · {ticket.host}:{ticket.port}
              </strong>{" "}
              · 授权至 {stamp(ticket.expiresAt)}
            </p>
            <small>
              酒店 {ticket.instance}
              <br />
              操作人 {ticket.actor}
              {ticket.target && (
                <>
                  <br />
                  目标 {ticket.target}
                </>
              )}
              <br />
              签名指纹 {ticket.source}
            </small>
            <Field
              label="从独立渠道取得的 SSH 主机指纹"
              validationState={proof && !keyMatches ? "error" : "none"}
              validationMessage={proof && !keyMatches ? "与所选授权不符" : undefined}
            >
              <Input
                disabled={busy}
                autoComplete="off"
                value={proof}
                placeholder="SHA256:…"
                onChange={(_, v) => enter(v.value)}
              />
            </Field>
          </>
        )}
      </section>
      <section>
        <h3>{restore ? "隔离恢复" : "本机副本"}</h3>
        <div className="row">
          {!restore && (
            <Button disabled={busy} onClick={() => void invoke("folder")}>
              选择保存目录
            </Button>
          )}
          <Button disabled={busy} onClick={() => void invoke("import")}>
            {restore ? "选择待恢复的整包" : "导入已有副本"}
          </Button>
          {archive && (
            <Button
              disabled={busy}
              onClick={() => void invoke("verify", { digest: archive.digest })}
            >
              校验此副本
            </Button>
          )}
        </div>
        {folder && !restore && (
          <p>
            {folder}
            {available !== undefined && ` · 可用 ${bytes(available)}`}
          </p>
        )}
        {archive && (
          <>
            <small>{archive.archive}</small>
            <span>{verified ? "当前副本已通过校验" : "当前副本无有效校验结果"}</span>
            <Coverage item={archive.summary} />
          </>
        )}
        {restore ? (
          <p>
            先在目标机配好恢复材料、最新限制证明与空卷。恢复后默认保持隔离，核验完成前不要切流。
          </p>
        ) : (
          <p>每一代都能独立恢复。实际空间按签名清单与已验证分块计算。</p>
        )}
        {ticket && (
          <div className="row">
            <Button
              appearance="primary"
              disabled={
                busy ||
                !keyMatches ||
                !(restore ? archive : folder) ||
                ["saved", "quarantined", "revoked"].includes(progress.phase)
              }
              onClick={() => void invoke("start", { fingerprint: proof })}
            >
              {resume
                ? "继续原任务"
                : restore
                  ? "上传并隔离恢复"
                  : ticket.action === "serve"
                    ? "接收已有备份"
                    : "发起异机备份"}
            </Button>
            {progress.busy && (
              <Button disabled={selecting} onClick={() => void invoke("pause")}>
                暂停传输
              </Button>
            )}
            {!["saved", "quarantined", "revoked"].includes(progress.phase) && (
              <Button
                disabled={selecting || !keyMatches}
                onClick={() => void invoke("cancel", { fingerprint: proof })}
              >
                取消并撤销授权
              </Button>
            )}
          </div>
        )}
        <div aria-live="polite" className="transfer-state">
          {progress.phase === "verified" && progress.history && "历史副本 · "}
          {label[receipt ? progress.phase : "selected"]}
          {progress.busy && (
            <ProgressBar
              aria-label="任务进度"
              value={progress.total ? (progress.done ?? 0) / progress.total : undefined}
            />
          )}
          {Boolean(progress.total) && (
            <small>
              {bytes(progress.done ?? 0)} / {bytes(progress.total ?? 0)}
            </small>
          )}
          {progress.need !== undefined && progress.free !== undefined && (
            <small>
              本次预计需 {bytes(progress.need)}，开始时可用 {bytes(progress.free)}
            </small>
          )}
          {receipt && progress.result && <Coverage item={progress.result} />}
        </div>
        {(error || progress.error) && <p role="alert">{error || message(progress.error ?? "")}</p>}
      </section>
      {folder && (ticket || archive) && !restore && (
        <section>
          <h3>保留记录</h3>
          <div className="row">
            <Field label="最少保留">
              <Select
                disabled={busy}
                value={String(keep)}
                onChange={(_, v) => {
                  retain(Number(v.value));
                  list(undefined);
                }}
              >
                {[1, 3, 5, 10, 30].map((n) => (
                  <option value={n} key={n}>
                    {n} 代
                  </option>
                ))}
              </Select>
            </Field>
            <Button disabled={busy} onClick={() => void invoke("history", { keep })}>
              读取签名清单
            </Button>
          </div>
          <p>按最近成功保存的副本排序。更早的副本可另存归档，本模块不会自动删除历史。</p>
          {history && (
            <small>
              共 {history.total} 份，显示最近 {history.list.length}{" "}
              份。可逐份复核密文，解密与业务完整性须在隔离机演练。
            </small>
          )}
          {history?.list.map((item) => (
            <div className="transfer-item" key={item.package}>
              <Coverage item={item} />
              <small>{item.protected ? "保留" : "可归档"}</small>
              <Button
                disabled={busy}
                onClick={() =>
                  void invoke("verify", { package: item.package, digest: item.digest })
                }
              >
                重新校验
              </Button>
            </div>
          ))}
        </section>
      )}
    </div>
  );
}
