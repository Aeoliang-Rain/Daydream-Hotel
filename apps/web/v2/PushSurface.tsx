import "./PushSurface.css";
import { Button } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import { type Account, client } from "../../../platform/sdk/src/client";
import { type PushItem, pushDelivery } from "../../../platform/sdk/src/push";
import { revokedDevice } from "./DeviceGrant";
import {
  type NoticeChange,
  changed,
  clearSignals,
  enter,
  localSignal,
  signalOwner,
} from "./PushBridge";
import { native, notificationStream, post, rpc } from "./connection";

const delivery = pushDelivery(rpc);
export function PushSurface({
  account,
  open,
}: { account: Account; open: (item: PushItem) => Promise<void> }) {
  const [revision, reset] = useState(0);
  const [items, set] = useState<Array<PushItem & { title: string }>>([]);
  const [message, report] = useState("");
  const handler = useRef(open);
  handler.current = open;
  const select = useRef<(id: string) => void>(() => {});
  const owner = signalOwner(account);
  useEffect(() => {
    const revoke = (event: Event) => {
      if (revokedDevice(event, "notifications")) clearSignals(undefined, true, owner);
    };
    window.addEventListener("hotel-device-revoked", revoke);
    return () => {
      clearSignals(undefined, false, owner);
      window.removeEventListener("hotel-device-revoked", revoke);
    };
  }, [owner]);
  useEffect(() => {
    void revision;
    if (account.product !== "traveler" || account.disconnected) return;
    const stop = new AbortController();
    const { signal } = stop;
    let timer = 0;
    let failures = 0;
    set([]);
    async function visit(id: string) {
      try {
        const item = await delivery.click(id);
        if (signal.aborted) return;
        await handler.current(item);
        if (signal.aborted) return;
        enter(account, item);
        await delivery.read(id);
      } catch {
        if (!signal.aborted) report("此提醒已失效，或当前无法打开对应的梦境。");
      } finally {
        set((list) => list.filter((item) => item.id !== id));
      }
    }
    select.current = (id) => void visit(id);
    let serial = 0;
    const invalidated = new Map<string, number>();
    const key = (item: { dream: string; category: string }) =>
      JSON.stringify([item.dream, item.category]);
    const refresh = (event: Event) => {
      const scope = (event as CustomEvent<NoticeChange>).detail;
      if (!scope) {
        reset((v) => v + 1);
        return;
      }
      if (scope.owner && scope.owner !== signalOwner(account)) return;
      if (scope.kinds.includes("remote")) {
        invalidated.set(key(scope), ++serial);
        set((rows) =>
          rows.filter((row) => row.dream !== scope.dream || row.category !== scope.category),
        );
      }
    };
    async function collect() {
      if (signal.aborted) return;
      const before = serial;
      const { items } = await delivery.pull();
      if (!items.length || signal.aborted) return;
      const apps = await client(<T,>(command: string, data?: unknown) =>
        rpc<T>(command, data, signal),
      ).listings(items.map((item) => item.dream));
      for (const item of items) {
        if (signal.aborted) return;
        const app = apps.find((a) => a.id === item.dream && a.digest === item.digest);
        if (!app || (invalidated.get(key(item)) ?? 0) > before) continue;
        set((old) =>
          [...old.filter((n) => n.id !== item.id), { ...item, title: app.title }].slice(-24),
        );
        if (native) {
          await post("reminders", { op: "wake", ...item }, signal).catch(() => {});
        } else
          localSignal(
            account,
            app.title,
            () => {
              if (!signal.aborted) void visit(item.id);
            },
            { dream: item.dream, category: item.category, kind: "remote" },
          );
      }
    }
    let adapter = false;
    let inFlight = false;
    const wake = () => {
      if (!adapter || inFlight || signal.aborted) return;
      inFlight = true;
      void collect()
        .catch(() => {
          if (!signal.aborted) report("未能取回提醒，请检查连接或推送设置。");
        })
        .finally(() => {
          inFlight = false;
        });
    };
    async function listen() {
      let wait = 1000;
      try {
        const { selected } = await delivery.device();
        if (!selected || signal.aborted) return;
        if (selected !== "hotel") {
          adapter = true;
          wake();
          return;
        }
        const stream = await notificationStream(signal);
        let buffer = "";
        const reader = stream.pipeThrough(new TextDecoderStream()).getReader();
        try {
          while (!signal.aborted) {
            const chunk = await reader.read();
            if (chunk.done) break;
            failures = 0;
            buffer += chunk.value.replaceAll("\r", "");
            if (buffer.length > 2048) throw Error("PUSH_OVERFLOW");
            const events = buffer.split("\n\n");
            buffer = events.pop() ?? "";
            if (events.some((s) => /^event: ?wake\ndata: ?1$/.test(s))) await collect();
          }
        } finally {
          await reader.cancel().catch(() => {});
        }
      } catch {
        wait = Math.min(60000, 1000 * 2 ** Math.min(6, failures++));
      }
      if (!signal.aborted) timer = window.setTimeout(listen, wait);
    }
    void listen();
    // External transports can only request a fresh, authenticated pull.
    // No wake payload, target or redirect from the adapter is accepted.
    window.addEventListener("daydream-push-wake", wake);
    window.addEventListener("focus", wake);
    window.addEventListener(changed, refresh);
    window.addEventListener("online", refresh);
    return () => {
      stop.abort();
      window.clearTimeout(timer);
      window.removeEventListener("daydream-push-wake", wake);
      window.removeEventListener("focus", wake);
      window.removeEventListener(changed, refresh);
      window.removeEventListener("online", refresh);
    };
  }, [account, revision]);
  if (!items.length && !message) return null;
  const recent = items.at(-1);
  return (
    <aside className="push-notice row" aria-live="polite">
      {recent && (
        <Button onClick={() => select.current(recent.id)}>
          {account.name} · {recent.title} · 查看提醒（{items.length}）
        </Button>
      )}
      {message && <output>{message}</output>}
      <Button
        onClick={() => {
          report("");
          set((old) => old.slice(0, -1));
        }}
      >
        收起
      </Button>
    </aside>
  );
}
