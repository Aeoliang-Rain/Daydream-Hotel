import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
} from "@fluentui/react-components";
import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import type { Account } from "../../../platform/sdk/src/client";
import type { Ask } from "./BackgroundBridge";
import { post, rpc, windowsClient } from "./connection";
import { useDialogFocusRestore } from "./dialogFocus";

export function useBackgroundApproval(title: string, account: Account) {
  const [pending, show] = useState<Ask>();
  const result = useRef<((ok: boolean) => void) | undefined>(undefined);
  const finish = useCallback((allowed: boolean) => {
    const reply = result.current;
    result.current = undefined;
    show(undefined);
    reply?.(allowed);
  }, []);
  const cancel = useCallback(() => finish(false), [finish]);
  useEffect(() => cancel, [cancel]);
  useEffect(() => {
    if (!pending) return;
    const timer = window.setTimeout(cancel, 90000);
    return () => window.clearTimeout(timer);
  }, [pending, cancel]);
  const ask = useCallback((item: Ask) => {
    if (result.current) return Promise.resolve(false);
    return new Promise<boolean>((resolve) => {
      result.current = resolve;
      show(item);
    });
  }, []);
  useDialogFocusRestore(!!pending);
  return {
    ask,
    cancel,
    dialog: (
      <Dialog
        modalType="alert"
        inertTrapFocus
        open={!!pending}
        onOpenChange={(_, v) => {
          if (!v.open) cancel();
        }}
      >
        <DialogSurface data-private="">
          {pending && (
            <DialogBody>
              <DialogTitle>
                {pending.spec.mode === "long" ? "允许本次长期后台计算？" : "允许本次限时后台计算？"}
              </DialogTitle>
              <DialogContent>
                <p>
                  <bdi>{title}</bdi> · <bdi>{account.name}</bdi>
                </p>
                <p>
                  模块 <bdi>{pending.spec.module}</bdi> · <bdi>{pending.spec.action}</bdi>
                </p>
                <p>
                  造梦者说明　<bdi>{pending.spec.purpose}</bdi>
                </p>
                <p>
                  {pending.limit.seconds === null
                    ? "本次运行不设固定结束时间"
                    : `本次最多运行 ${pending.limit.seconds} 秒`}
                  ，每步至少间隔 {pending.limit.intervalMs / 1000} 秒。切到其他梦境时仍可继续。
                </p>
                <p>
                  这项授权只允许在客户端后端计算。独立网页版会把输入交给部署该后端的服务方。酒店会核对执行次数及传输字节数。
                  {pending.keep
                    ? "关闭窗口后，只要此账号仍在线且客户端留在托盘，任务仍可继续。"
                    : "关闭梦境后停止。"}
                  断网、登出或退出客户端时停止，系统休眠也可能中断。
                </p>
              </DialogContent>
              <DialogActions>
                <Button onClick={cancel}>拒绝</Button>
                <Button appearance="primary" onClick={(e) => finish(e.nativeEvent.isTrusted)}>
                  仅允许本次任务
                </Button>
              </DialogActions>
            </DialogBody>
          )}
        </DialogSurface>
      </Dialog>
    ),
  };
}
type Active = { owner: Account; dream: string; title: string; id: string; stop: () => void };
let active: Active[] = [];
const listeners = new Set<() => void>();
function subscribe(f: () => void) {
  listeners.add(f);
  return () => {
    listeners.delete(f);
  };
}
function change(next: Active[]) {
  active = next;
  for (const f of listeners) f();
}
export function markBackground(task: Active) {
  change([...active, task]);
  return () => change(active.filter((item) => item !== task));
}
type Info = {
  dream: string;
  title: string;
  blocked: boolean;
  mode: "long" | "limited";
  action: string;
  steps: number;
  bytes: number;
  seconds: number;
  id: string | null;
};
const list = () => rpc<Info[]>("backgroundSettings", { op: "list" });
export function BackgroundIndicators({ account }: { account: Account }) {
  const items = useSyncExternalStore(subscribe, () => active);
  const mine = useMemo(
    () =>
      items.filter(
        ({ owner }) =>
          owner.id === account.id &&
          owner.instance === account.instance &&
          owner.context === account.context,
      ),
    [items, account.id, account.instance, account.context],
  );
  const [stats, set] = useState<Info[]>([]);
  const [problem, issue] = useState(false);
  const traveler = account.product !== "admin" && account.product !== "studio";
  useEffect(() => {
    if (!traveler || (!mine.length && !windowsClient)) return;
    let live = true;
    let busy = false;
    let poll: number | undefined;
    const stopTimer = () => {
      if (poll !== undefined) {
        window.clearInterval(poll);
        poll = undefined;
      }
    };
    const update = async () => {
      if (!live || busy) return;
      busy = true;
      try {
        const ids: string[] = windowsClient ? (await post("background", { op: "list" })).ids : [];
        if (!ids.length && !mine.length) {
          stopTimer();
          if (live) set([]);
          return;
        }
        const rows = (await list()).filter(
          (x) => x.id !== null && (ids.includes(x.id) || mine.some((local) => local.id === x.id)),
        );
        if (!live) return;
        set(rows);
        for (const item of mine) if (!rows.some((row) => row.id === item.id)) item.stop();
      } catch {
        if (live) {
          for (const item of mine) item.stop();
          set([]);
        }
      } finally {
        busy = false;
      }
    };
    poll = window.setInterval(update, 2500);
    void update();
    return () => {
      live = false;
      stopTimer();
    };
  }, [mine, traveler]);
  if (!traveler) return null;
  const shown = [...mine];
  if (windowsClient)
    for (const row of stats) {
      const id = row.id;
      if (!id || shown.some((item) => item.id === id)) continue;
      shown.push({
        owner: account,
        id,
        dream: row.dream,
        title: row.title,
        stop: () => {
          void post("background", { op: "stop", dream: row.dream, id }).catch(() => {});
          void rpc("backgroundSettings", { op: "stop", dream: row.dream, id })
            .then(() => change([...active]))
            .catch(() => issue(true));
        },
      });
    }
  if (!shown.length && !problem) return null;
  return (
    <section className="deviceBar" aria-label="后台计算" data-private="">
      {problem && (
        <span role="alert">
          酒店未确认操作。请联网后在梦境权限页重试。
          <Button onClick={() => issue(false)}>知道了</Button>
        </span>
      )}
      {shown.map((task) => {
        const record = stats.find((row) => row.id === task.id);
        return (
          <div key={task.id} className="deviceTask">
            <span>
              <bdi>{account.name}</bdi> · <bdi>{task.title}</bdi> ·{" "}
              {record
                ? `${record.mode === "long" ? "长期" : "限时"}计算 · ${record.action} · ${record.seconds} 秒 · ${record.steps} 步 · 输入输出 ${record.bytes} 字节`
                : "正在启动后台计算"}
            </span>
            <Button onClick={task.stop}>停止</Button>
            <Button
              onClick={(e) => {
                if (!e.nativeEvent.isTrusted) return;
                task.stop();
                void rpc("backgroundSettings", { op: "block", dream: task.dream })
                  .then(() => change([...active]))
                  .catch(() => issue(true));
              }}
            >
              停止并禁止
            </Button>
          </div>
        );
      })}
    </section>
  );
}
export function BackgroundPreference({ dream }: { dream: string }) {
  const [blocked, mark] = useState<boolean>();
  const [error, tell] = useState(false);
  const [busy, wait] = useState(false);
  const items = useSyncExternalStore(subscribe, () => active);
  useEffect(() => {
    let live = true;
    if (items.some((item) => item.dream === dream)) mark(false);
    else mark(undefined);
    tell(false);
    void list()
      .then((rows) => {
        if (live) mark(rows.some((row) => row.dream === dream && row.blocked));
      })
      .catch(() => {
        if (live) tell(true);
      });
    return () => {
      live = false;
    };
  }, [dream, items]);
  if (error) return <output>暂时无法核对后台计算设置，请联网后重试。</output>;
  if (blocked === undefined) return null;
  return (
    <div className="row" data-private="">
      <span>{blocked ? "已禁止后台计算" : "每次后台计算均需确认"}</span>
      <Button
        disabled={busy}
        onClick={async (e) => {
          if (!e.nativeEvent.isTrusted) return;
          wait(true);
          try {
            await rpc("backgroundSettings", { op: blocked ? "unblock" : "block", dream });
            mark(!blocked);
          } catch {
            tell(true);
          } finally {
            wait(false);
          }
        }}
      >
        {blocked ? "恢复逐次询问" : "禁止后台计算"}
      </Button>
    </div>
  );
}
