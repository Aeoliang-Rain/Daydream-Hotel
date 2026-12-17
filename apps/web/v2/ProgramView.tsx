import { Button, Field, Select, Spinner } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import type { Listing } from "../../../platform/sdk/src/client";
import { type Layer, type Program, type ViewModel, bytes } from "../../../platform/sdk/src/program";
import { rpc } from "./connection";
import { environment } from "./environment";

export class ModuleChannel {
  private worker = new Worker(new URL("./program.worker.ts", import.meta.url), { type: "module" });
  private closed = false;
  private sequence = 0;
  private pending?: {
    id: number;
    timeout: number;
    resolve: (v: unknown) => void;
    reject: (e: Error) => void;
  };
  constructor() {
    this.worker.onmessage = ({ data }) => {
      const p = this.pending;
      if (!p || p.id !== data.id || this.closed) return;
      if (data.error) {
        this.close(data.error);
        return;
      }
      window.clearTimeout(p.timeout);
      this.pending = undefined;
      p.resolve(data.result);
    };
    this.worker.onerror = (e) => {
      e.preventDefault();
      this.close("SCRIPT_ERROR");
    };
    this.worker.onmessageerror = () => this.close("INVALID_OUTPUT");
  }
  async load(layer: Layer) {
    if (layer.kind !== "js" || layer.role === "cloud") throw Error("UNSUPPORTED_MODULE");
    const source = new TextDecoder("utf-8", { fatal: true }).decode(bytes(layer));
    await this.run("init", [source], 12000);
  }
  run(method: string, args: unknown[], timeout = 1000) {
    if (this.closed) return Promise.reject(Error("CLOSED"));
    if (this.pending) return Promise.reject(Error("BUSY"));
    const id = ++this.sequence;
    return new Promise<unknown>((resolve, reject) => {
      this.pending = {
        id,
        resolve,
        reject,
        timeout: window.setTimeout(() => this.close("EXECUTION_TIMEOUT"), timeout),
      };
      try {
        this.worker.postMessage({ id, method, args });
      } catch {
        this.close("INVALID_INPUT");
      }
    });
  }
  close(error = "CLOSED") {
    if (this.closed) return;
    this.closed = true;
    this.worker.terminate();
    if (this.pending) {
      window.clearTimeout(this.pending.timeout);
      this.pending.reject(Error(error));
      this.pending = undefined;
    }
  }
}
function view(v: unknown): ViewModel {
  const m = v as ViewModel;
  if (
    !m ||
    typeof m.title !== "string" ||
    m.title.length > 140 ||
    typeof m.text !== "string" ||
    m.text.length > 16384 ||
    !Array.isArray(m.actions) ||
    m.actions.length > 32 ||
    m.actions.some(
      (a) =>
        !a ||
        typeof a.id !== "string" ||
        !/^[a-zA-Z0-9.-]{1,64}$/.test(a.id) ||
        typeof a.label !== "string" ||
        a.label.length > 80,
    ) ||
    new Set(m.actions.map((a) => a.id)).size !== m.actions.length
  )
    throw Error("INVALID_OUTPUT");
  return m;
}
type Props = {
  entry: Listing;
  program: Program;
  identity: Record<string, unknown>;
  quit: () => void;
  renew: () => Promise<void>;
};
export function ProgramView({ entry, program, identity, quit, renew }: Props) {
  const surface = useRef<HTMLElement>(null);
  const [selected, select] = useState(program.defaultFrontend);
  const [screen, show] = useState<ViewModel>();
  const [error, report] = useState("");
  const [busy, wait] = useState(true);
  const [update, offer] = useState("");
  const [retry, reset] = useState(0);
  const actions = useRef({ identity, quit, renew });
  actions.current = { identity, quit, renew };
  const active = useRef<((id: string) => Promise<void>) | undefined>(undefined);
  const choices = Object.entries(program.layers).filter(([, layer]) => layer.role === "frontend");
  useEffect(() => {
    let live = true;
    const node = surface.current;
    const layer = selected && program.layers[selected];
    wait(true);
    show(undefined);
    report("");
    offer("");
    if (!node || !layer || layer.role !== "frontend") {
      report("此梦境没有可用的界面。");
      return;
    }
    const info = environment(node);
    void retry;
    const frontend = new ModuleChannel();
    let state: unknown = {};
    let blocked = false;
    let running = false;
    let dirty = false;
    let forced: number | undefined;
    function fail(e: unknown) {
      if (!live) return;
      frontend.close();
      report(
        e instanceof Error && e.message === "EXECUTION_TIMEOUT"
          ? "梦境响应超时，已停止当前界面。"
          : "无法运行这个界面，请检查版本或联系造梦者。",
      );
      wait(false);
    }
    async function check() {
      if (blocked || !live) return;
      try {
        const result = await rpc<{ state: string }>("check", actions.current.identity);
        if (!live) return;
        if (result.state === "UPDATE_AVAILABLE") offer("有新版本");
        if (result.state === "VERSION_REVOKED") actions.current.quit();
      } catch (e) {
        if (!live) return;
        const code = e instanceof Error ? e.message : "";
        if (code === "UPDATE_REQUIRED") {
          if (!blocked)
            forced = window.setTimeout(() => {
              if (live) void actions.current.renew().catch(fail);
            }, 30000);
          blocked = true;
          offer("需要更新，30 秒后重新打开");
          return;
        }
        if (
          [
            "DENIED",
            "POLICY_DENIED",
            "CAPABILITY_DISABLED",
            "SIGNED_OUT",
            "INVALID_PACKAGE",
            "UNVERIFIED_BUILD",
            "VERSION_REVOKED",
          ].includes(code)
        )
          actions.current.quit();
      }
    }
    async function draw(id?: string) {
      if (!live || blocked) return;
      if (running) {
        if (!id) dirty = true;
        return;
      }
      running = true;
      wait(true);
      try {
        if (id) {
          const response = (await frontend.run("interact", [id, state, info.current()])) as {
            state?: unknown;
          };
          if (!live || blocked) return;
          if (!response || typeof response !== "object") throw Error("INVALID_OUTPUT");
          if ("state" in response) state = response.state;
        }
        const model = view(await frontend.run("view", [state, info.current()]));
        if (live && !blocked) show(model);
      } catch (e) {
        fail(e);
      } finally {
        running = false;
        if (live) wait(false);
        if (live && dirty) {
          dirty = false;
          void draw();
        }
      }
    }
    let stop: (() => void) | undefined;
    const start = async () => {
      await frontend.load(layer);
      if (!live) return;
      active.current = draw;
      stop = info.listen(() => void draw());
      await draw();
    };
    void start().catch(fail);
    const timer = window.setInterval(check, 30000);
    return () => {
      live = false;
      active.current = undefined;
      stop?.();
      frontend.close();
      window.clearInterval(timer);
      window.clearTimeout(forced);
    };
  }, [program, selected, retry]);
  return (
    <article tabIndex={-1} className="library stack" ref={surface}>
      <small>
        {entry.title} · {entry.version}
      </small>
      {choices.length > 1 && (
        <Field label="使用的前端">
          <Select value={selected} onChange={(e) => select(e.target.value)}>
            {choices.map(([id]) => (
              <option key={id} value={id}>
                {id}
              </option>
            ))}
          </Select>
        </Field>
      )}
      {update && (
        <div className="row">
          <output>{update}</output>
          <Button onClick={() => void renew().catch(() => report("更新尚未完成。"))}>
            重新打开
          </Button>
        </div>
      )}
      {error ? (
        <>
          <p role="alert">{error}</p>
          <Button onClick={() => reset(retry + 1)}>重试</Button>
        </>
      ) : screen ? (
        <>
          <h2>{screen.title}</h2>
          <p style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{screen.text}</p>
          <div className="row">
            {screen.actions.map((a) => (
              <Button
                key={a.id}
                disabled={busy || update.startsWith("需要")}
                onClick={() => void active.current?.(a.id)}
              >
                {a.label}
              </Button>
            ))}
          </div>
        </>
      ) : (
        <Spinner label="正在打开梦境" />
      )}
    </article>
  );
}
