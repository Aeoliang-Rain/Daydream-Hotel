import { Button } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import type { Account } from "../../../platform/sdk/src/client";
import { rpc } from "./connection";
import { startVisiblePoll } from "./useVisiblePoll";

type Notice = {
  revision: string;
  action:
    | "enroll"
    | "approve"
    | "revoke"
    | "requestRecovery"
    | "adminDeviceRecovery"
    | "ownerDeviceRecovery";
  device: string;
  state?: string;
  fingerprint: string;
  at: string;
};
function describe(row: Notice) {
  switch (row.action) {
    case "enroll":
      return row.state === "trusted" ? "首台设备已登记" : "新设备正在申请信任";
    case "approve":
      return "已批准新设备";
    case "revoke":
      return "设备信任已撤销";
    case "requestRecovery":
      return "有设备申请恢复信任";
    case "adminDeviceRecovery":
      return "管理员已重置设备信任";
    case "ownerDeviceRecovery":
      return "酒店所有者已重置设备信任";
  }
}

// Only remember dismissed notices in this login. A dismissal on a new device
// must never suppress the alert on an existing trusted device.
let dismissed: { login: string; revision: string } | undefined;
if (typeof window !== "undefined")
  window.addEventListener("ddh-session-ended", () => {
    dismissed = undefined;
  });

export function DeviceNotices({ account }: { account: Account }) {
  const login = JSON.stringify([account.instance, account.id, account.context]);
  const [rows, setRows] = useState<Notice[]>([]);
  useEffect(() => {
    let after = dismissed?.login === login ? dismissed.revision : undefined;
    const watch = startVisiblePoll(
      async (signal) => {
        const reply = await rpc<{ revision: string; notices: Notice[] }>(
          "deviceNotices",
          { after },
          signal,
        );
        if (signal.aborted) return;
        if (reply.notices.length) setRows((seen) => [...seen, ...reply.notices].slice(-32));
        after = reply.revision;
      },
      { intervalMs: 10_000 },
    );
    window.addEventListener("hotel-device-changed", watch.trigger);
    window.addEventListener("online", watch.trigger);
    window.addEventListener("focus", watch.trigger);
    return () => {
      watch.stop();
      window.removeEventListener("hotel-device-changed", watch.trigger);
      window.removeEventListener("online", watch.trigger);
      window.removeEventListener("focus", watch.trigger);
    };
  }, [login]);
  const latest = rows.at(-1);
  if (!latest) return null;
  return (
    <section aria-label="设备安全通知" className="stack">
      <div role="alert">
        <strong>
          {describe(latest)} · {latest.at}
        </strong>
      </div>
      <span>请在旅者档案的「设备与加密」核对完整指纹。如非本人操作，请尽快撤销。</span>
      <details>
        <summary>查看近期 {rows.length} 条变更</summary>
        <ul>
          {rows
            .slice()
            .reverse()
            .map((row) => (
              <li key={row.revision}>
                {describe(row)} · {row.at}
                <p>设备 {row.device}</p>
                <code style={{ overflowWrap: "anywhere" }}>{row.fingerprint}</code>
              </li>
            ))}
        </ul>
      </details>
      <div className="row">
        <Button
          onClick={() => {
            dismissed = { login, revision: latest.revision };
            setRows((current) => current.slice(current.indexOf(latest) + 1));
          }}
        >
          已查看
        </Button>
      </div>
    </section>
  );
}
