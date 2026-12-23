import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Field,
  Select,
} from "@fluentui/react-components";
import { useState } from "react";
import {
  type ProtocolOperation,
  type ProtocolPolicy,
  type ProtocolReview,
  type ProtocolStatus,
  protocolPolicy,
} from "../../../platform/sdk/src/client";
import { rpc } from "./connection";
import { useDialogFocusRestore } from "./dialogFocus";

const states: Record<ProtocolStatus, string> = {
  default: "默认支持",
  configured: "部署配置保留",
  held: "安全停用",
  pinned: "手动保留",
  disabled: "未开启",
  unavailable: "当前宿主未提供适配器",
};
const titles: Record<ProtocolOperation, string> = {
  rollover: "预览下一代升级影响",
  pin: "保留此代协议",
  disable: "关闭此代协议",
  reset: "恢复部署默认值",
  hold: "安全停用",
  release: "解除安全停用",
};
const api = protocolPolicy(rpc);
type Props = { run: (fn: () => Promise<unknown>) => void; refresh: () => Promise<void> };
export function ProtocolPanel({ run, refresh }: Props) {
  const [policy, show] = useState<ProtocolPolicy>();
  const [value, select] = useState("");
  const [review, inspect] = useState<ProtocolReview>();
  const [busy, wait] = useState(false);
  const [msg, report] = useState("");
  useDialogFocusRestore(!!review);
  const row = policy?.items.find((x) => String(x.protocol) === value);
  function work(fn: () => Promise<void>) {
    if (busy) return;
    wait(true);
    report("");
    run(async () => {
      try {
        await fn();
      } catch (e) {
        inspect(undefined);
        if (e instanceof Error && e.message === "PROTOCOL_REVIEW_STALE") {
          show(undefined);
          select("");
        }
        throw e;
      } finally {
        wait(false);
      }
    });
  }
  function preview(op: ProtocolOperation, previous?: ProtocolReview) {
    if (!row || !policy) return;
    work(async () => {
      const next = await api.preview(row.protocol, op, policy.revision, previous?.items.length);
      if (previous && previous.confirmation !== next.confirmation)
        throw Error("PROTOCOL_REVIEW_STALE");
      inspect(previous ? { ...next, items: [...previous.items, ...next.items] } : next);
    });
  }
  function apply(r: ProtocolReview) {
    work(async () => {
      const saved = await api.confirm(r);
      show(saved);
      inspect(undefined);
      report(`协议 ${r.protocol} 已更新，当前状态为${states[r.to]}。`);
      await refresh();
    });
  }
  const ops: ProtocolOperation[] = [];
  if (row?.available) {
    if (row.status === "held") ops.push("release");
    else {
      if (row.rolling) ops.push("rollover");
      if (row.pin !== true) ops.push("pin");
      if (row.pin !== null) ops.push("reset");
      if (row.enabled) ops.push("disable");
      ops.push("hold");
    }
  }
  return (
    <section className="stack" aria-label="梦境通信协议">
      <h2>梦境通信协议</h2>
      <p>
        酒店默认支持当前和上一代协议。手动保留随升级延续，安全停用优先。协议代次与 SDK
        包版本、清单格式分别管理。
      </p>
      <div className="row">
        <Button
          disabled={busy}
          onClick={() =>
            work(async () => {
              show(await api.read());
              select("");
            })
          }
        >
          {policy ? "重新读取" : "查看协议范围"}
        </Button>
        {policy && <span>酒店当前使用协议 {policy.current}</span>}
      </div>
      {policy && (
        <Field label="协议代次">
          <Select
            disabled={busy}
            value={value}
            onChange={(_, v) => {
              select(v.value);
              report("");
            }}
          >
            <option value="">选择协议</option>
            {policy.items.map((x) => (
              <option key={x.protocol} value={String(x.protocol)}>
                协议 {x.protocol} · {states[x.status]}
              </option>
            ))}
          </Select>
        </Field>
      )}
      {row && !row.available && <p>请更新酒店服务，或请造梦者发布兼容版本。</p>}
      {row && (
        <div className="row">
          {ops.map((op) => (
            <Button disabled={busy} key={op} onClick={() => preview(op)}>
              {titles[op]}
            </Button>
          ))}
        </div>
      )}
      {msg && <output>{msg}</output>}
      <Dialog
        modalType="alert"
        inertTrapFocus
        open={!!review}
        onOpenChange={(_, v) => {
          if (!v.open && !busy) inspect(undefined);
        }}
      >
        <DialogSurface>
          {review && (
            <DialogBody>
              <DialogTitle>
                {titles[review.operation]} · 协议 {review.protocol}
              </DialogTitle>
              <DialogContent>
                <p>
                  {states[review.from]} → {states[review.to]}
                </p>
                {review.operation === "rollover" ? (
                  <p>
                    升级到下一代协议后，此代将退出默认支持范围。可提前手动保留。本次预览不会修改设置。
                  </p>
                ) : (
                  <p>
                    操作需要最近两分钟内重新验证身份。停用后，在线梦境的后续请求会被拒绝。离线副本在重新联网时复核，原有离线许可仍受有效期限制。
                  </p>
                )}
                <p>
                  涉及 {review.versions} 个仍有效的版本，覆盖 {review.travelers}{" "}
                  位已获打开权限的旅者。同一旅者在总数中只计一次。
                </p>
                <ul>
                  {review.items.map((x) => (
                    <li key={x.dream + x.digest}>
                      {x.title} · {x.version} · {x.current ? "当前发布" : "兼容期"} · {x.travelers}{" "}
                      人 · <code>{x.digest.slice(0, 12)}</code>
                    </li>
                  ))}
                </ul>
                {review.items.length < review.versions && (
                  <Button disabled={busy} onClick={() => preview(review.operation, review)}>
                    查看更多版本
                  </Button>
                )}
              </DialogContent>
              <DialogActions>
                <Button disabled={busy} onClick={() => inspect(undefined)}>
                  {review.operation === "rollover" ? "关闭" : "取消"}
                </Button>
                {review.operation !== "rollover" && (
                  <Button disabled={busy} appearance="primary" onClick={() => apply(review)}>
                    确认{titles[review.operation]}
                  </Button>
                )}
              </DialogActions>
            </DialogBody>
          )}
        </DialogSurface>
      </Dialog>
    </section>
  );
}
