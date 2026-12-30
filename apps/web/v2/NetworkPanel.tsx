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
  Textarea,
} from "@fluentui/react-components";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  type NetworkRoute,
  type NetworkSettings,
  networkSettings,
} from "../../../platform/sdk/src/network";
import type { Entity } from "../../../platform/sdk/src/policy";
import { rpc } from "./connection";
import { useDialogFocusRestore } from "./dialogFocus";

type Prompt = { route: NetworkRoute; answer: (ok: boolean) => void };
const protocols = {
  request: "普通请求",
  stream: "流式传输",
  sse: "服务器发送事件",
  socket: "WebSocket 双向消息",
};
const source = { developer: "造梦者提供", instance: "酒店提供", traveler: "我的设置" };
const zones = { netPublic: "公网", netLan: "局域网", netLocal: "本机" };
export function useNetworkPrompt() {
  const [pending, set] = useState<Prompt>();
  const active = useRef<Prompt | undefined>(undefined);
  const answer = useCallback((ok: boolean) => {
    active.current?.answer(ok);
    active.current = undefined;
    set(undefined);
  }, []);
  const ask = useCallback((route: NetworkRoute) => {
    if (active.current) return Promise.resolve(false);
    return new Promise<boolean>((finish) => {
      const current = { route, answer: finish };
      active.current = current;
      set(current);
    });
  }, []);
  const cancel = useCallback(() => answer(false), [answer]);
  const r = pending?.route;
  useDialogFocusRestore(!!r);
  return {
    ask,
    cancel,
    dialog: (
      <Dialog
        open={!!r}
        modalType="alert"
        inertTrapFocus
        onOpenChange={(_, v) => {
          if (!v.open) cancel();
        }}
      >
        <DialogSurface>
          {r && (
            <DialogBody>
              <DialogTitle>允许梦境在本次运行中连接此服务吗？</DialogTitle>
              <DialogContent>
                {r.dreamName && (
                  <p>
                    梦境「<bdi>{r.dreamName}</bdi>」
                  </p>
                )}
                <p>
                  {source[r.provider]} · {zones[r.zone]} · {protocols[r.protocol]}
                </p>
                <p style={{ overflowWrap: "anywhere" }}>
                  <strong>{r.method}</strong> <bdi>{r.url}</bdi>
                </p>
                <p>
                  用途为「<bdi>{r.purpose}</bdi>」。造梦者声明的数据包括
                  <bdi>{r.data.join("、")}</bdi>。
                </p>
                {r.cleartext && (
                  <p role="alert">此连接使用明文，传输内容可能被窃取或篡改。请勿发送私密内容。</p>
                )}
                {r.zone !== "netPublic" && <p>请确认当前网络与此服务的提供者可信。</p>}
                <small>仅限本次运行和此目标。在梦境的联网设置中可随时断开。</small>
              </DialogContent>
              <DialogActions>
                <Button onClick={cancel}>取消</Button>
                <Button appearance="primary" onClick={() => answer(true)}>
                  允许本次运行
                </Button>
              </DialogActions>
            </DialogBody>
          )}
        </DialogSurface>
      </Dialog>
    ),
  };
}
type Product = "admin" | "studio" | "traveler";
function List({ product, dream }: { product: Product; dream: string }) {
  const api = useMemo(() => networkSettings(rpc, dream), [dream]);
  const [options, show] = useState<NetworkSettings>();
  const [busy, lock] = useState(false);
  const [message, report] = useState("");
  const read = useCallback(async () => show(await api.list()), [api]);
  useEffect(() => {
    void read().catch(() => report("暂时无法读取当前发布版本的服务。"));
  }, [read]);
  async function update(command: () => Promise<unknown>, done: string) {
    lock(true);
    try {
      await command();
      await read();
      report(done);
    } catch {
      report("提交未完成，请核对完整地址、当前版本和权限后重新读取。");
    } finally {
      lock(false);
    }
  }
  return (
    <fieldset className="stack" disabled={busy} style={{ border: 0, padding: 0, minWidth: 0 }}>
      {product === "traveler" ? (
        <div className="row">
          <Button
            onClick={() =>
              void update(async () => {
                window.dispatchEvent(
                  new CustomEvent("hotel-network-disconnect", { detail: dream }),
                );
                await api.disconnect();
              }, "当前账号在此梦境中的连接已停用。")
            }
          >
            断开本梦境的所有连接
          </Button>
          <small>
            浏览器仅直连允许跨域的公网 HTTPS 服务，地址须使用
            IP。局域网、本机和明文服务需要在原生客户端单独确认。
          </small>
        </div>
      ) : (
        <small>
          每行填写一个完整地址，包含协议、域名或 IP、端口和路径。无需账号凭据、参数或片段。
          {product === "admin" && "第一行同时用作酒店提供的地址。"}
          保存后仅允许清单内地址，保存空清单将停用此服务。
        </small>
      )}
      {message && <output>{message}</output>}
      {options && !options.items.length && <small>当前发布版本未声明联网服务。</small>}
      {options?.items.map(({ service: s, revision, urls }) => (
        <form
          key={`${s.id}-${revision}`}
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            const items = String(new FormData(e.currentTarget).get("urls") ?? "")
              .split(/\r?\n/)
              .map((v) => v.trim())
              .filter(Boolean);
            void update(
              () => api.save(options.digest, s.id, revision, items),
              "地址已更新。新连接会重新核对目标和权限。",
            );
          }}
        >
          <strong>
            {s.id} · {protocols[s.protocol]} · {s.method}
          </strong>
          <small>
            {s.purpose} · {s.data.join("、")}
          </small>
          {s.url && (
            <small style={{ overflowWrap: "anywhere" }}>
              造梦者提供的服务位于 <bdi>{s.url}</bdi>
            </small>
          )}
          {(product !== "traveler" || s.providers.includes("traveler")) && (
            <>
              <Field
                label={product === "traveler" ? "我的服务地址" : "允许访问的地址"}
                hint={
                  product === "traveler"
                    ? "只填一个完整地址，清空即可移除。不会复用酒店凭据。"
                    : revision
                      ? "已限制目标范围"
                      : "尚未配置此层清单。内网、本机和明文服务必须由酒店明确批准，明文服务还须造梦者批准。"
                }
              >
                <Textarea
                  name="urls"
                  rows={product === "traveler" ? 2 : 4}
                  spellCheck={false}
                  maxLength={product === "traveler" ? 512 : 8208}
                  defaultValue={urls.join("\n")}
                />
              </Field>
              <div>
                <Button type="submit">保存地址</Button>
              </div>
            </>
          )}
        </form>
      ))}
      <Button onClick={() => void update(async () => {}, "已更新显示。")}>重新读取服务</Button>
    </fieldset>
  );
}
export function NetworkPanel({
  product,
  dream,
  dreams,
}: { product: Product; dream?: string; dreams?: Entity[] }) {
  const [scope, choose] = useState("");
  const [open, toggle] = useState(false);
  const id = dream ?? scope;
  return (
    <details onToggle={(e) => toggle(e.currentTarget.open)}>
      <summary>梦境联网设置</summary>
      {open && (
        <div className="stack">
          {product === "admin" && (
            <Field label="配置联网服务的梦境">
              <Select value={scope} onChange={(e) => choose(e.target.value)}>
                <option value="">选择梦境</option>
                {dreams?.map((x) => (
                  <option key={x.id} value={x.id}>
                    {x.name ?? x.id}
                  </option>
                ))}
              </Select>
            </Field>
          )}
          {id && <List product={product} key={id} dream={id} />}
        </div>
      )}
    </details>
  );
}
