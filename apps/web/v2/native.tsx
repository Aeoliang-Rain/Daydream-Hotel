import { Button, Field, Input, Textarea } from "@fluentui/react-components";
import { useState } from "react";
import type { Account } from "../../../platform/sdk/src/client";
import { post } from "./connection";
import { LoginMethods, methods } from "./modes";
export function NativeEntry({ onChange }: { onChange: (a: Account) => void }) {
  const [entry, edit] = useState("");
  const [available, set] = useState<ReturnType<typeof methods>>();
  const [error, fail] = useState("");
  const [busy, wait] = useState(false);
  if (available)
    return (
      <>
        <h1>登录酒店</h1>
        <p>{entry}</p>
        <LoginMethods available={available} onChange={onChange} reset={() => set(undefined)} />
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
          const info = await post("connect", { entry, proxy: values.get("proxy"), headers });
          set(methods(info.modes));
        } catch (e) {
          if (e instanceof Error && e.message === "IDENTITY_TRANSPORT_UNAVAILABLE") {
            fail(
              "这家酒店要求通过专用通道登录。当前设备不支持该通道，请使用 Windows 客户端或联系酒店管理员。",
            );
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
      {error && <p role="alert">{error}</p>}
      <Button type="submit" disabled={busy} appearance="primary">
        {busy ? "正在连接…" : "连接酒店"}
      </Button>
    </form>
  );
}
