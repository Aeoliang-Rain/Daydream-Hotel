import { Button, Field, Input, Textarea } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import type { Account } from "../../../platform/sdk/src/client";
import { NativeAccounts, Policy, normal, profileError } from "./NativeAccounts";
import { initialAccount, post, rpc } from "./connection";
import { LoginMethods, methods } from "./modes";
export function NativeEntry({ onChange }: { onChange: (a: Account) => void }) {
  const [entry, edit] = useState("");
  const [available, set] = useState<ReturnType<typeof methods>>();
  const [error, fail] = useState("");
  const [busy, wait] = useState(true);
  const [policy, choose] = useState(normal);
  const [manager, show] = useState(false);
  useEffect(() => {
    let live = true;
    const resume = async () => {
      const target = await initialAccount();
      if (!live || target === "new") return;
      if (target === "live") {
        const me = await rpc<Account>("me");
        if (live) onChange(me);
        return;
      }
      if (target === "manager") {
        show(true);
        return;
      }
      const r = await post("accounts", {
        action: target === "restore" ? "restore" : "select",
        target,
      });
      if (!live || !r.entry) return;
      edit(r.entry);
      if (r.signed) {
        try {
          const account = await rpc<Account>("me");
          if (live) onChange(account);
          return;
        } catch (e) {
          if (!(e instanceof Error) || e.message !== "SIGNED_OUT") throw e;
          const again = await post("accounts", {
            action: target === "restore" ? "restore" : "select",
            target,
          });
          if (!live || !again.entry) return;
          fail("上次登录已过期，请重新验证。");
          set(methods(again.modes));
          return;
        }
      }
      set(methods(r.modes));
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
  }, [onChange]);
  if (manager) return <NativeAccounts manager signed={false} />;
  if (available)
    return (
      <>
        <h1>登录酒店</h1>
        <p>{entry}</p>
        {error && <output>{error}</output>}
        <LoginMethods
          available={available}
          onChange={onChange}
          reset={() => {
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
            const info = await post("connect", {
              entry,
              proxy: values.get("proxy"),
              headers,
              policy,
            });
            set(methods(info.modes));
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
        <Policy value={policy} onChange={choose} disabled={busy} />
        {error && <p role="alert">{error}</p>}
        <Button type="submit" disabled={busy} appearance="primary">
          {busy ? "正在连接…" : "连接酒店"}
        </Button>
      </form>
      {!busy && <NativeAccounts signed={false} />}
    </>
  );
}
