import { Button, Field, Input, Textarea } from "@fluentui/react-components";
import { useCallback, useEffect, useRef, useState } from "react";
import type { Account } from "../../../platform/sdk/src/client";
import type { Policy as PublishedPolicy } from "./LegalView";
import { NativeAccounts, normal, profileError } from "./NativeAccounts";
import { initialAccount, post, rpc } from "./connection";
import { LoginMethods, methods } from "./modes";

type SavedConnection =
  | { kind: "connect"; entry: string; proxy: FormDataEntryValue | null; headers: unknown }
  | { kind: "account"; action: "restore" | "select"; target: string };

export function NativeEntry({
  onChange,
  onChannel,
}: { onChange: (a: Account) => void; onChannel?: (channel?: string) => void }) {
  const [entry, edit] = useState("");
  const [agreement, receive] = useState<PublishedPolicy>();
  const [available, set] = useState<ReturnType<typeof methods>>();
  const [error, fail] = useState("");
  const [busy, wait] = useState(true);
  const [manager, show] = useState(false);
  const savedTarget = useRef<SavedConnection | null>(null);
  const reopenConnection = useCallback(async () => {
    const saved = savedTarget.current;
    if (!saved) return;
    if (saved.kind === "connect") {
      const info = await post("connect", {
        entry: saved.entry,
        proxy: saved.proxy,
        headers: saved.headers,
        policy: normal,
      });
      receive(info.legal);
      set(methods(info.modes));
      onChannel?.(typeof info.channel === "string" ? info.channel : undefined);
      return;
    }
    const r = await post("accounts", { action: saved.action, target: saved.target });
    if (r.entry) edit(r.entry);
    receive(r.legal);
    set(methods(r.modes));
    onChannel?.(typeof r.channel === "string" ? r.channel : undefined);
  }, [onChannel]);
  useEffect(() => {
    let live = true;
    const resume = async () => {
      let target = await initialAccount();
      if (!live || target === "new") return;
      if (target === "live") {
        try {
          const me = await rpc<Account>("me");
          if (live) onChange(me);
          return;
        } catch (error) {
          if (!(error instanceof Error && error.message === "SIGNED_OUT")) throw error;
          target = await initialAccount();
          if (!live || target === "new" || target === "live") throw error;
          fail("上次登录已过期，请重新验证此账号。");
        }
      }
      if (target === "manager") {
        show(true);
        return;
      }
      const action = target === "restore" ? "restore" : "select";
      const r = await post("accounts", { action, target });
      if (!live || !r.entry) return;
      // The default can change while we are checking the restored profile.
      const chosen =
        typeof r.profile === "string" && r.profile
          ? { action: "select" as const, target: r.profile }
          : ({ action, target } as const);
      savedTarget.current = { kind: "account", ...chosen };
      edit(r.entry);
      if (r.signed) {
        try {
          const account = await rpc<Account>("me");
          if (live) onChange(account);
          return;
        } catch (e) {
          if (!(e instanceof Error) || e.message !== "SIGNED_OUT") throw e;
          const again = await post("accounts", chosen);
          if (!live || !again.entry) return;
          fail("上次登录已过期，请重新验证。");
          receive(again.legal);
          set(methods(again.modes));
          onChannel?.(typeof again.channel === "string" ? again.channel : undefined);
          return;
        }
      }
      receive(r.legal);
      set(methods(r.modes));
      onChannel?.(typeof r.channel === "string" ? r.channel : undefined);
    };
    void resume()
      .catch((e) => {
        if (live) fail(profileError(e));
      })
      .finally(() => {
        if (live) wait(false);
      });
    return () => {
      live = false;
    };
  }, [onChange, onChannel]);
  if (manager) return <NativeAccounts manager signed={false} />;
  if (available)
    return (
      <>
        <h1>登录酒店</h1>
        <p>{entry}</p>
        {error && <output>{error}</output>}
        <LoginMethods
          policy={agreement}
          available={available}
          onChange={onChange}
          onCancelLogin={reopenConnection}
          reset={() => {
            savedTarget.current = null;
            onChannel?.(undefined);
            set(undefined);
            fail("");
          }}
        />
      </>
    );
  return (
    <>
      <form
        className="stack"
        onSubmit={async (e) => {
          e.preventDefault();
          wait(true);
          fail("");
          try {
            const values = new FormData(e.currentTarget);
            const headers = JSON.parse(String(values.get("headers") || "{}"));
            if (typeof headers !== "object" || headers === null || Array.isArray(headers))
              throw Error("HEADERS");
            const proxy = values.get("proxy");
            const info = await post("connect", {
              entry,
              proxy,
              headers,
              policy: normal,
            });
            savedTarget.current = { kind: "connect", entry, proxy, headers };
            receive(info.legal);
            set(methods(info.modes));
            onChannel?.(typeof info.channel === "string" ? info.channel : undefined);
          } catch (e) {
            if (e instanceof Error && e.message === "IDENTITY_TRANSPORT_UNAVAILABLE") {
              fail("这家酒店要求通过专用通道登录。请更新客户端和系统 WebView 后重新连接。");
              return;
            }
            fail(
              e instanceof SyntaxError
                ? "请检查请求头的 JSON 格式。"
                : "连接未完成。请检查酒店地址、网络配置和软件支持范围。",
            );
          } finally {
            wait(false);
          }
        }}
      >
        <h1>连接酒店</h1>
        <p>
          酒店入口会收到网络地址、请求时间和客户端连接信息。首次连接仅读取酒店公开信息。自定义代理、请求头和
          Cookie 也会按你的设置发送，请先确认目标可信。
        </p>
        <Field label="酒店服务入口">
          <Input
            disabled={busy}
            required
            value={entry}
            onChange={(e) => edit(e.target.value)}
            placeholder="https://hotel.example"
            type="url"
          />
        </Field>
        <details key={entry}>
          <summary>高级连接设置</summary>
          <Field label="代理地址">
            <Input type="url" name="proxy" autoComplete="off" />
          </Field>
          <Field label="自定义请求头与 Cookie（JSON）">
            <Textarea name="headers" autoComplete="off" spellCheck={false} />
          </Field>
          <p>仅向上方酒店发送。更换酒店时请重新检查。</p>
        </details>
        {error && <p role="alert">{error}</p>}
        <Button type="submit" disabled={busy} appearance="primary">
          {busy ? "正在连接…" : "连接酒店"}
        </Button>
      </form>
      {!busy && <NativeAccounts signed={false} />}
    </>
  );
}
