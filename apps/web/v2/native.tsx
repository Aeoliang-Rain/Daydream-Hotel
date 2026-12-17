import { Button, Field, Input, Textarea } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import type { Account } from "../../../platform/sdk/src/client";
import { post, rpc } from "./connection";
export function NativeEntry({ onChange }: { onChange: (a: Account) => void }) {
  const [entry, edit] = useState("");
  const [url, set] = useState("");
  const [error, fail] = useState("");
  const [busy, wait] = useState(false);
  useEffect(() => {
    if (!url) return;
    const controller = new AbortController();
    const deadline = Date.now() + 300000;
    let timer: number;
    async function check() {
      try {
        const a = await rpc<Account>("me", {}, controller.signal);
        if (!controller.signal.aborted) onChange(a);
      } catch {
        if (controller.signal.aborted) return;
        if (Date.now() >= deadline) {
          set("");
          fail("认证已超时，请重新连接。");
          return;
        }
        timer = window.setTimeout(check, 1800);
      }
    }
    void check();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [url, onChange]);
  if (url)
    return (
      <>
        <h1>登录酒店</h1>
        <p>在系统浏览器完成认证后，回到这里继续。请核对认证页面的地址。</p>
        <a href={url} target="_blank" rel="noreferrer">
          在浏览器登录或注册
        </a>
        <Button
          onClick={async () => {
            set("");
            await post("logout").catch(() => {});
          }}
        >
          取消
        </Button>
      </>
    );
  return (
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
          await post("connect", { entry, proxy: values.get("proxy"), headers });
          const result = await post("login");
          set(result.authorize);
        } catch (e) {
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
      {error && <p role="alert">{error}</p>}
      <Button type="submit" disabled={busy} appearance="primary">
        {busy ? "正在连接…" : "连接酒店"}
      </Button>
    </form>
  );
}
