import { Button } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import { buildIssue } from "./BuildPolicy";
import { useDecision } from "./Decision";
import { explain } from "./StudioSession";
import { hash, validateSource } from "./StudioValidation";
import { post } from "./connection";

type Tool = { id: string; caller: string; expiresIn: number; approval?: { digest: string } };
type Local = Awaited<ReturnType<typeof validateSource>>;
const errors: Record<string, string> = {
  RUST_KIT: "未找到匹配的只读编译工具包。请安装离线工具包，或选择预编译运行包。",
  RUST_ISOLATION: "Windows 未能建立隔离编译环境。请检查本地工具包和临时目录。",
  RUST_BUSY: "另一项编译正在运行，请稍后重试。",
  RUST_SOURCE_LIMIT: "单个 Rust 模块的源码封装不能超过 192 KiB。",
  CANCELLED: "已停止编译。",
};
function reason(e: unknown) {
  if (e instanceof Error) return errors[e.message] ?? buildIssue(e.message) ?? explain(e);
  return "未能完成操作。";
}
export function StudioCompile({
  onBuilt,
}: { onBuilt: (value: Local, inputSha256: string) => void }) {
  const [input, set] = useState<{ source: string; name: string; digest: string }>();
  const [out, save] = useState("");
  const [busy, wait] = useState(false);
  const [message, tell] = useState("");
  const [tools, list] = useState<Tool[]>([]);
  const { ask, dialog } = useDecision();
  const controller = useRef<AbortController | undefined>(undefined);
  const file = useRef<HTMLInputElement>(null);
  useEffect(() => () => controller.current?.abort(), []);
  async function select(f: File) {
    set(undefined);
    save("");
    tell("");
    wait(true);
    try {
      if (f.size > 768 * 1024 || !f.name.endsWith(".json")) throw Error("INVALID_PACKAGE");
      const source = await f.text();
      if (JSON.parse(source)?.format !== "daydream.dream/1") throw Error("INVALID_PACKAGE");
      set({ name: f.name, source, digest: await hash(new TextEncoder().encode(source)) });
    } catch (e) {
      tell(reason(e));
    } finally {
      wait(false);
    }
  }
  async function compile() {
    if (!input || busy) return;
    wait(true);
    tell("在本机编译并检查模块接口…");
    save("");
    const c = new AbortController();
    controller.current = c;
    try {
      const result = await post("studio-build", { op: "compile", source: input.source }, c.signal);
      if (result.source !== input.digest || typeof result.package !== "string")
        throw Error("INVALID_PACKAGE");
      const local = await validateSource(result.package);
      if (c.signal.aborted) return;
      save(result.package);
      onBuilt(local, input.digest);
      tell("编译通过，已在本地调试会话中加载。");
    } catch (e) {
      tell(c.signal.aborted ? "已停止编译。" : reason(e));
    } finally {
      wait(false);
      controller.current = undefined;
    }
  }
  function download() {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([out], { type: "application/json" }));
    link.download = "dream.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  }
  async function manage(tool?: Tool) {
    if (busy) return;
    wait(true);
    try {
      if (tool?.approval) await post("studio-build", { op: "revoke", id: tool.id });
      else if (
        tool &&
        input &&
        (await ask(
          `确定允许 ${tool.caller} 对所选文件编译或试跑一次？请核对配对码 ${tool.id}。工具必须自行提供同一份源码。授权不会允许上传或上架。`,
        ))
      )
        await post("studio-build", { op: "allow", id: tool.id, digest: input.digest });
      list((await post("studio-build", { op: "list" })).tools);
    } catch (e) {
      tell(reason(e));
    } finally {
      wait(false);
    }
  }
  return (
    <section className="stack" aria-label="Windows 本地编译">
      {dialog}
      <h3>编译并试跑</h3>
      <p>
        选择 daydream source 生成的
        dream.json。编译与试跑只使用本机资源，不会上传文件或覆盖已上架的版本。
      </p>
      <div className="row">
        <input
          hidden
          type="file"
          accept=".json"
          ref={file}
          aria-label="选择 Rust 构建输入"
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (f) void select(f);
          }}
        />
        <Button disabled={busy} onClick={() => file.current?.click()}>
          选择构建输入
        </Button>
        <Button appearance="primary" disabled={!input || busy} onClick={() => void compile()}>
          本机编译并试跑
        </Button>
        {busy && controller.current && (
          <Button onClick={() => controller.current?.abort()}>取消编译</Button>
        )}
        {out && <Button onClick={download}>保存运行包</Button>}
      </div>
      {input && (
        <code>
          <bdi>{input.name}</bdi> · {input.digest}
        </code>
      )}
      <output>{message}</output>
      <details>
        <summary>授权 AI 工具</summary>
        <p>仅接受本机配对。核对工具显示的配对码与输入摘要，授权仅一次，最长十分钟。</p>
        <code>{location.origin}/agent/v1/studio-build</code>
        <div className="row">
          <Button disabled={busy} onClick={() => void manage()}>
            读取配对请求
          </Button>
        </div>
        {tools.map((t) => (
          <div key={t.id} className="row">
            <span>
              <bdi>{t.caller}</bdi> · {t.expiresIn} 秒内有效
            </span>
            <code>{t.id}</code>
            {t.approval && <code>{t.approval.digest}</code>}
            <Button disabled={busy || (!t.approval && !input)} onClick={() => void manage(t)}>
              {t.approval ? "撤销授权" : "允许一次"}
            </Button>
          </div>
        ))}
      </details>
    </section>
  );
}
