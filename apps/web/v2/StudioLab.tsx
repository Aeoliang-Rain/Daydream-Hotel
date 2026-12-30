import { Button } from "@fluentui/react-components";
import { useCallback, useEffect, useRef, useState } from "react";
import { type Job, ManifestReview } from "./CreatorRelease";
import type { Current } from "./CreatorSource";
import { StudioComparison } from "./StudioComparison";
import { StudioCompile } from "./StudioCompile";
import { StudioFrame } from "./StudioFrame";
import { StudioKits } from "./StudioKits";
import { explain } from "./StudioSession";
import { hash, validateSource } from "./StudioValidation";
import { windowsClient } from "./connection";
import "./Studio.css";
type LocalHandle = { getFile: () => Promise<File> };
type Picker = () => Promise<LocalHandle[]>;
type Local = Awaited<ReturnType<typeof validateSource>> & {
  inputSha256: string;
  compiled?: boolean;
};
const readBuild = async (f: File) => {
  if (f.size > 768 * 1024) throw Error("INVALID_PACKAGE");
  // The builder records the original input bytes, before decoding or parsing JSON.
  const bytes = new Uint8Array(await f.arrayBuffer());
  return {
    raw: new TextDecoder("utf-8", { fatal: true }).decode(bytes),
    inputSha256: await hash(bytes),
  };
};
const source = async (f: File, lock?: File) => {
  if (lock && lock.size > 128 * 1024) throw Error("INVALID_PACKAGE");
  const { raw, inputSha256 } = await readBuild(f);
  return { ...(await validateSource(raw, await lock?.text())), inputSha256 };
};
export function StudioLab({ project, candidate }: { project?: Current; candidate?: Job }) {
  const picker = (window as Window & { showOpenFilePicker?: Picker }).showOpenFilePicker;
  const [data, load] = useState<Local>();
  const [watch, follow] = useState<LocalHandle>();
  const [note, say] = useState("");
  const [problem, tell] = useState("");
  const epoch = useRef(0);
  const [reading, busy] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  useEffect(
    () => () => {
      epoch.current++;
    },
    [],
  );
  const update = useCallback((result: Local, locked = false) => {
    // Formatting can change the build input without changing the package or its test session.
    load((prior) =>
      prior?.digest === result.digest ? { ...result, program: prior.program } : result,
    );
    busy(false);
    say(
      `加载于 ${new Date().toLocaleTimeString("zh-CN", { hour12: false })} · ${locked ? "锁文件与摘要一致" : "模块摘要一致，未提供锁文件"}`,
    );
    tell("");
  }, []);
  async function choose(files: File[]) {
    const n = ++epoch.current;
    follow(undefined);
    busy(false);
    const lock = files.find((f) => f.name === "dream.lock.json");
    const input = files.filter((f) => f !== lock);
    if (input.length !== 1 || !input[0]?.name.endsWith(".json")) {
      tell("请选一份 dream.json，可同时选择对应的 dream.lock.json。");
      return;
    }
    try {
      busy(true);
      const result = await source(input[0], lock);
      if (n === epoch.current) update(result, !!lock);
    } catch (e) {
      if (n === epoch.current) tell(explain(e));
    } finally {
      if (n === epoch.current) busy(false);
    }
  }
  async function link() {
    if (!picker) return;
    const requested = epoch.current;
    try {
      const [file] = await picker.call(window);
      if (!file || requested !== epoch.current) return;
      const check = await file.getFile();
      if (requested !== epoch.current) return;
      if (check.name !== "dream.json") {
        tell("请选择构建输出 dream.json。");
        return;
      }
      ++epoch.current;
      busy(true);
      follow(file);
    } catch (e) {
      if (requested === epoch.current && !(e instanceof Error && e.name === "AbortError"))
        tell("未获得本地文件读取权限。");
    }
  }
  useEffect(() => {
    if (!watch) return;
    const n = epoch.current;
    let active = true;
    let timer: number;
    let last = "";
    const current = () => active && n === epoch.current;
    async function scan() {
      if (!watch || !current()) return;
      try {
        const f = await watch.getFile();
        if (!current()) return;
        if (f.name !== "dream.json") throw new DOMException("Unexpected file", "SecurityError");
        // Editors can preserve timestamps across same-size rebuilds. Read only the
        // selected, bounded output and validate exactly the bytes we fingerprint.
        const { raw, inputSha256: stamp } = await readBuild(f);
        if (!current()) return;
        if (last !== stamp) {
          busy(true);
          const next = await validateSource(raw);
          if (!current()) return;
          update({ ...next, inputSha256: stamp });
          last = stamp;
        }
      } catch (e) {
        if (!current()) return;
        busy(false);
        last = "";
        if (e instanceof DOMException && ["NotAllowedError", "SecurityError"].includes(e.name)) {
          ++epoch.current;
          follow(undefined);
          tell("文件读取权限已失效，已停止跟随。请重新选择构建文件。");
          return;
        }
        tell(e instanceof DOMException ? "无法读取构建结果，请检查文件权限。" : explain(e));
      }
      if (current()) timer = window.setTimeout(scan, 1500);
    }
    void scan();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [watch, update]);
  return (
    <section className="studioLab stack" aria-label="本地调试">
      <div>
        <h2>本地调试{project ? ` · ${project.title}` : ""}</h2>
        <p>使用真实前端、隔离模块和临时测试数据。不会访问正式存储、付款服务或设备。</p>
      </div>
      <StudioKits />
      {windowsClient && (
        <StudioCompile
          onBuilt={(value, inputSha256) => {
            ++epoch.current;
            follow(undefined);
            update({ ...value, inputSha256, compiled: true });
          }}
        />
      )}
      <div className="row">
        <Button appearance="primary" onClick={() => fileInput.current?.click()}>
          选择本地运行包
        </Button>
        <input
          hidden
          ref={fileInput}
          aria-label="本地运行包与可选锁文件"
          type="file"
          accept=".json"
          multiple
          onChange={(e) => {
            const files = Array.from(e.target.files ?? []);
            e.target.value = "";
            if (files.length) void choose(files);
          }}
        />
        {picker && (
          <Button
            onClick={() => {
              if (watch) {
                epoch.current++;
                follow(undefined);
                busy(false);
              } else void link();
            }}
          >
            {watch ? "停止跟随" : "跟随构建文件"}
          </Button>
        )}
        {data && (
          <Button
            onClick={() => {
              epoch.current++;
              follow(undefined);
              load(undefined);
              busy(false);
              tell("");
              say("");
            }}
          >
            卸载调试包
          </Button>
        )}
      </div>
      <small>
        用 <code>daydream build .</code> 生成 dream.json 与 dream.lock.json。
        预览只使用当前包与独立测试数据，不连接正式酒店或外部付费服务。 可在 Codex 或熟悉的 IDE
        中使用现有标注工具定位界面。
        {picker
          ? "跟随后会每 1.5 秒检查 dream.json，包内容变更将重新验证并重置测试数据。"
          : "重新构建后请重新选择文件。"}
      </small>
      {watch && <output>正在跟随本地构建文件。</output>}
      {note && <output>{note}</output>}
      {problem && (
        <p role="alert">
          {problem}
          {data ? " 保留上次通过验证的包。" : ""}
        </p>
      )}
      {data && (
        <>
          {project && !problem && !reading && (
            <StudioComparison
              key={JSON.stringify([project.id, data.inputSha256, data.digest, !!data.compiled])}
              project={project}
              local={data}
              job={candidate}
            />
          )}
          <details>
            <summary>{data.program.version} · 核对依赖与声明</summary>
            <code>包摘要 {data.digest}</code>
            <ManifestReview manifest={data.program} />
          </details>
          <StudioFrame key={data.digest} program={data.program} />
        </>
      )}
    </section>
  );
}
