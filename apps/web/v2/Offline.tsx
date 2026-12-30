import { Button, Field, Input, Select } from "@fluentui/react-components";
import { useCallback, useEffect, useState } from "react";
import { hotelReachable, rpc } from "./connection";

type Run = (fn: () => Promise<unknown>) => void;
type Status = {
  installed: boolean;
  hasSnapshot?: boolean;
  reason?: string;
  digest?: string;
  validUntil?: number | null;
};

export function OfflineDownload({
  identity,
  authorized,
  busy,
  run,
}: {
  identity: Record<string, unknown>;
  authorized: boolean;
  busy: boolean;
  run: Run;
}) {
  const [status, show] = useState<Status>();
  const [working, wait] = useState(false);
  const dream = identity.dream;
  useEffect(() => {
    let live = true;
    if (busy) return;
    run(async () => {
      const data = await rpc<Status>("offlineStatus", { dream });
      if (live) show(data);
    });
    return () => {
      live = false;
    };
  }, [run, dream, busy]);
  if (!status) return null;
  if (status.reason === "SHELL_UNAVAILABLE")
    return (
      <div className="stack">
        <h3>离线使用</h3>
        <p>浏览器未能保存启动文件。请允许本站使用本地存储和服务工作线程，联网刷新后再试。</p>
      </div>
    );
  if (status.reason === "CACHE_DISABLED")
    return (
      <div className="stack">
        <h3>离线使用</h3>
        <p>
          当前无法下载离线包。更改本机保留设置无需撤销已有的梦境授权。如果尚未开启离线所需的保留选项，请先保存未提交的内容，退出登录后重新登录。
        </p>
        <small>
          在「本次登录的本机权限确认」窗口找到「账号保留方式」，先确认已勾选「记住账号」，再启用保留本地数据和保持登录。请仅在可信设备上保留这些数据。
        </small>
      </div>
    );
  const same = status.installed && status.digest === identity.digest;
  const remove =
    status.installed ||
    status.reason === "OFFLINE_EXPIRED" ||
    status.reason === "OFFLINE_INTEGRITY" ||
    status.reason === "DREAM_TERMS_REQUIRED";
  function change(command: "open" | "removeDownload" | "clearCloudSnapshot") {
    wait(true);
    run(async () => {
      try {
        show(
          command === "open"
            ? await rpc<Status>("open", { ...identity, download: true })
            : await rpc<Status>(command, { dream }),
        );
      } finally {
        wait(false);
      }
    });
  }
  return (
    <div className="stack">
      <h3>离线使用</h3>
      <output>
        {status.installed
          ? (same ? "当前版本已下载" : "已下载其他版本") +
            (status.validUntil == null
              ? "，没有固定复验期限。"
              : `，请在 ${new Date(status.validUntil * 1000).toLocaleString("zh-CN", { hour12: false })} 前联网复验。`)
          : status.reason === "DREAM_TERMS_REQUIRED"
            ? "未能核对下载时的协议，请联网确认后重新下载。"
            : status.reason === "OFFLINE_EXPIRED"
              ? "离线授权已过期，请联网复验。"
              : status.reason === "OFFLINE_INTEGRITY"
                ? "离线包校验失败，请重新下载。"
                : authorized
                  ? "下载后可在本机运行，云端功能需要联网。"
                  : "请先授权并打开一次，再下载离线包。"}
      </output>
      <small>离线重启需要保持登录并保留本机数据。移除离线包会停止离线访问，保留本机记录。</small>
      {status.hasSnapshot && (
        <small>
          云端缓存只保留至授权到期，最长一小时。清除后须联网重新读取，本机笔记和未上传的修改会保留。
        </small>
      )}
      <div className="row">
        {status.hasSnapshot && (
          <Button disabled={busy || working} onClick={() => change("clearCloudSnapshot")}>
            清除云端缓存
          </Button>
        )}
        <Button
          disabled={!authorized || busy || working || hotelReachable() === false}
          onClick={() => change("open")}
        >
          {same ? "联网复验" : "下载离线包"}
        </Button>
        {remove && (
          <Button disabled={busy || working} onClick={() => change("removeDownload")}>
            移除离线包
          </Button>
        )}
      </div>
    </div>
  );
}
type Policy = { days: number; revision: number };
export function OfflinePolicy({ run }: { run: Run }) {
  const [current, set] = useState<Policy>();
  const [mode, select] = useState("limited");
  const [interval, days] = useState("7");
  const [busy, wait] = useState(false);
  const [message, say] = useState("");
  const read = useCallback(() => {
    run(async () => {
      wait(true);
      try {
        const v = await rpc<Policy>("offlinePolicy");
        set(v);
        select(v.days > 0 ? "limited" : String(v.days));
        days(v.days > 0 ? String(v.days) : "7");
        say("");
      } finally {
        wait(false);
      }
    });
  }, [run]);
  useEffect(() => read(), [read]);
  const value = mode === "limited" ? Number(interval) : Number(mode);
  const valid = mode !== "limited" || (/^[1-9][0-9]{0,3}$/.test(interval) && value <= 3650);
  function save() {
    if (!current || !valid) return;
    wait(true);
    say("");
    run(async () => {
      try {
        set(await rpc<Policy>("setOfflinePolicy", { days: value, revision: current.revision }));
        say("离线策略已保存。");
      } finally {
        wait(false);
      }
    });
  }
  return (
    <section className="panel stack" aria-labelledby="offline-title">
      <h2 id="offline-title">梦境离线策略</h2>
      <p>仅对声明支持离线的梦境生效。设备断网期间无法接收撤销和策略变更，重新连接时会核验授权。</p>
      <Field label="联网复验">
        <Select
          disabled={!current || busy}
          value={mode}
          onChange={(_, d) => {
            select(d.value);
            say("");
          }}
        >
          <option value="0">始终需要联网</option>
          <option value="limited">定期联网复验</option>
          <option value="-1">允许造梦者选择不限期</option>
        </Select>
      </Field>
      {mode === "limited" && (
        <Field
          label="最长间隔（天）"
          validationMessage={!valid ? "请输入 1 至 3650 的整数。" : undefined}
        >
          <Input
            inputMode="numeric"
            value={interval}
            disabled={busy}
            onChange={(_, d) => {
              days(d.value);
              say("");
            }}
          />
        </Field>
      )}
      {mode === "-1" && (
        <p>
          不限期的设备可能长期沿用旧授权。要求定期复验的梦境仍需每七天联网，强制更新截止时间始终生效。
        </p>
      )}
      <div className="row">
        <Button
          appearance="primary"
          onClick={save}
          disabled={!current || !valid || current.days === value || busy}
        >
          保存离线策略
        </Button>
        <Button onClick={read} disabled={busy}>
          重新读取
        </Button>
        <output>{message}</output>
      </div>
    </section>
  );
}
