import { Button } from "@fluentui/react-components";
import { useState } from "react";
import type { Access, dream } from "../../../platform/sdk/src/index";
type Api = ReturnType<typeof dream>["e2ee"];
/** Local test fixture. Only uses the public SDK. No access to host RPC or device keys. */
export function EncryptionDemo({ api }: { api: () => Api | undefined }) {
  const [message, set] = useState("");
  const [active, save] = useState<Record<Access, string>>({ send: "", view: "", read: "" });
  const [busy, wait] = useState(false);
  async function act(run: (v: Api) => Promise<string>) {
    const v = api();
    if (!v || busy) return;
    wait(true);
    set("");
    try {
      set(await run(v));
    } catch (e) {
      set(e instanceof Error ? e.message : "ERROR");
    } finally {
      wait(false);
    }
  }
  function open(access: Access) {
    void act(async (v) => {
      const { ref } = await v.sessions.open("加密内容验收", access);
      save({ ...active, [access]: ref });
      return "授权完成";
    });
  }
  return (
    <details className="sealedDemo">
      <summary>加密能力验收</summary>
      <div className="row">
        <Button disabled={busy} onClick={() => open("send")}>
          申请发送
        </Button>
        <Button disabled={busy} onClick={() => open("view")}>
          申请展示
        </Button>
        <Button
          disabled={busy || !active.send}
          onClick={() =>
            void act(async (v) =>
              (await v.attachments.prepare(active.send)) ? "已发送附件" : "未发送",
            )
          }
        >
          发送加密附件
        </Button>
        <Button
          disabled={busy || !active.view}
          onClick={() =>
            void act(async (v) => {
              const file = (await v.messages.list(active.view)).find((x) => x.attachment);
              if (!file) return "暂无附件";
              return (await v.attachments.open(active.view, file.id)).completed
                ? "完成预览"
                : "已停止";
            })
          }
        >
          预览加密附件
        </Button>
        <Button disabled={busy} onClick={() => open("read")}>
          申请读取
        </Button>
        <Button
          disabled={busy || !active.send}
          onClick={() =>
            void act(async (v) =>
              (await v.view.compose(active.send)).completed ? "已发送" : "未发送",
            )
          }
        >
          受保护输入
        </Button>
        <Button
          disabled={busy || !active.view}
          onClick={() =>
            void act(async (v) =>
              (await v.view.mount(active.view)).completed ? "完成展示" : "已停止",
            )
          }
        >
          受保护展示
        </Button>
        <Button
          disabled={busy || !active.view}
          onClick={() =>
            void act(async (v) => {
              const items = await v.messages.list(active.view);
              if (!items[0]) return "暂无消息";
              if (
                items.some((x) =>
                  Object.keys(x).some(
                    (k) => !["id", "state", "sequence", "own", "attachment"].includes(k),
                  ),
                )
              )
                return "多余字段";
              await v.messages.read(active.view, items[0].id);
              return "错误放行";
            })
          }
        >
          检查展示权限
        </Button>
        <Button
          disabled={busy || !active.read}
          onClick={() =>
            void act(async (v) => {
              const [entry] = await v.messages.list(active.read);
              if (!entry) return "暂无消息";
              return (await v.messages.read(active.read, entry.id)).text ? "读取成功" : "无内容";
            })
          }
        >
          检查读取权限
        </Button>
      </div>
      <output>{message}</output>
    </details>
  );
}
