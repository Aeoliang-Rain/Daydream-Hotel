import { Button, Checkbox, makeStyles } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import { type Build, type BuildSettings, developer } from "../../../platform/sdk/src/developer";
import { useDecision } from "./Decision";
import { rpc } from "./connection";

const useStyles = makeStyles({
  controls: {
    "& .fui-Checkbox": {
      minHeight: "36px",
      alignItems: "center",
    },
    "& .fui-Button": {
      minHeight: "36px",
      minWidth: "32px",
    },
  },
});
const api = developer(rpc);
export function describeBuildPolicy(p: BuildSettings) {
  if (!p.allowRust)
    return p.allowWasm
      ? "计算模块只接收预编译 WASM。如有 Rust 模块，请在本地先编译这些模块。"
      : "酒店暂未开放 Rust 源码编译或预编译 WASM 提交。";
  if (!p.rustOnline)
    return p.allowWasm
      ? "Rust 编译节点尚未就绪，可先提交预编译 WASM。"
      : "计算模块仅开放 Rust 源码构建。编译节点尚未就绪，请联系酒店管理员。";
  return p.allowWasm
    ? "可提交预编译 WASM，也可由酒店编译 Rust 源码。"
    : "计算模块只开放 Rust 源码构建。如含 Rust 模块，请用 daydream source 生成构建输入。";
}
const errors: Record<string, string> = {
  RUST_DISABLED: "酒店已关闭 Rust 源码构建，请查看最新构建方式。",
  WASM_DISABLED: "酒店已关闭预编译 WASM 提交，请查看最新构建方式。",
  RUST_NODE: "Rust 节点不可用或响应校验失败。请联系管理员，并确认其他开放方式。",
  RUST_TIMEOUT: "Rust 编译超时，请简化模块后重试。",
  RUST_SOURCE: "只允许使用 lib.rs 和同目录的 bindings.rs。请检查路径、宏和外部资源读取。",
  RUST_OUTPUT: "编译产物缺失或超过 384 KiB，请缩小模块体积。",
  RUST_LOCK: "依赖与工具包不匹配，请使用当前 SDK 的锁定依赖。",
  RUST_FAILED: "Rust 编译失败。可在本地运行诊断，查看源码中的具体问题。",
  INVALID_MODULE:
    "计算模块未通过校验。检查 dream.json 中本地模块和云函数的格式、接口、导入项和资源限制。运行 daydream check 项目目录，重新构建并用 daydream verify 项目目录核对后，提交新版本。",
};
export function buildIssue(code?: string) {
  if (code && /^E[0-9]{4}$/.test(code)) return `Rust 诊断 ${code}，请在本地核对源码。`;
  return code ? errors[code] : undefined;
}
export function Recipe({ job }: { job: Build }) {
  if (!job.recipe) return null;
  const layers = Object.entries(job.recipe.layers);
  if (!layers.length) return null;
  return (
    <details>
      <summary>构建记录 · {layers.length} 个计算模块</summary>
      <p>
        构建策略版本 {job.recipe.settings}
        {job.recipe.approvedSettings != null && ` · 签名复核版本 ${job.recipe.approvedSettings}`}
      </p>
      <code>输入摘要 {job.recipe.source}</code>
      {layers.map(([id, item]) => (
        <section key={id} className="stack">
          <strong>
            {id} · {item.toolchain ? `Rust ${item.toolchain}` : "预编译 WASM"}
          </strong>
          {item.toolchain && (
            <>
              <span>{item.target}</span>
              <code>源码 {item.source}</code>
              <code>依赖 {item.lock}</code>
              <code>SDK {item.sdk}</code>
            </>
          )}
          <code>WASM {item.wasm}</code>
        </section>
      ))}
    </details>
  );
}
export function BuilderHint({ job }: { job?: Build }) {
  const [p, show] = useState<BuildSettings>();
  const [failure, fail] = useState(false);
  const [attempt, retry] = useState(0);
  useEffect(() => {
    void attempt;
    const controller = new AbortController();
    const { signal } = controller;
    show(undefined);
    fail(false);
    developer((cmd, data) => rpc(cmd, data, signal))
      .buildPolicy()
      .then(
        (v) => {
          if (!signal.aborted) show(v);
        },
        () => {
          if (!signal.aborted) fail(true);
        },
      );
    return () => controller.abort();
  }, [attempt]);
  const recipe =
    job?.status === "verified" && job.recipe?.revision === job.revision ? job.recipe : undefined;
  const modules = recipe && Object.entries(recipe.layers);
  return (
    <div className="row">
      <output>
        {!modules
          ? "纯前端项目无需编译 WASM，按固定提交提供 dream.json 即可。"
          : !modules.length
            ? "此提交没有构建 WASM 计算模块，无需额外编译 WASM。"
            : `此提交的计算模块 · ${modules.map(([name, layer]) => `${name}（${layer.toolchain ? "Rust 源码" : "预编译 WASM"}）`).join("、")}。`}
        {p
          ? !modules || modules.length > 0
            ? describeBuildPolicy(p)
            : ""
          : failure
            ? "未能读取酒店构建设置。"
            : "正在确认构建方式…"}
      </output>
      <Button disabled={!p && !failure} onClick={() => retry((v) => v + 1)}>
        刷新构建方式
      </Button>
    </div>
  );
}
export function BuildPolicy({ run }: { run: (fn: () => Promise<unknown>) => void }) {
  const styles = useStyles();
  const [current, show] = useState<BuildSettings>();
  const [draft, set] = useState<BuildSettings>();
  const [busy, wait] = useState(false);
  const [message, tell] = useState("");
  const { ask, dialog } = useDecision();
  const changed =
    current &&
    draft &&
    (current.allowWasm !== draft.allowWasm || current.allowRust !== draft.allowRust);
  function perform(save: boolean) {
    if (busy) return;
    run(async () => {
      wait(true);
      tell("");
      try {
        if (
          save &&
          !(await ask(
            "保存新的构建方式？排队中和待上架的构建将按新规则复核。已上架的版本可继续使用。",
          ))
        )
          return;
        const p =
          save && draft
            ? await api.setBuildPolicy({
                revision: draft.revision,
                allowWasm: draft.allowWasm,
                allowRust: draft.allowRust,
              })
            : await api.buildPolicy();
        show(p);
        set(p);
        if (save) tell("已保存。");
      } catch (e) {
        if (e instanceof Error && e.message === "BUILD_SETTINGS_CHANGED") {
          tell("构建设置已发生变化，请重新读取后核对。");
          return;
        }
        throw e;
      } finally {
        wait(false);
      }
    });
  }
  return (
    <section className={`panel stack ${styles.controls}`} aria-label="梦境编译方式">
      {dialog}
      <h2>梦境编译方式</h2>
      <p>
        两种方式都要通过酒店的构建校验和上架审批。开启源码编译前，请在独立节点部署 Rust 工具包。
      </p>
      {draft && (
        <>
          <Checkbox
            label="允许提交预编译 WASM"
            disabled={busy}
            checked={draft.allowWasm}
            onChange={(_, d) => set({ ...draft, allowWasm: d.checked === true })}
          />
          <Checkbox
            label="允许酒店编译 Rust 源码"
            disabled={busy}
            checked={draft.allowRust}
            onChange={(_, d) => set({ ...draft, allowRust: d.checked === true })}
          />
          <p>
            {changed ? "保存后将生效。" : ""}
            {describeBuildPolicy(draft)}
          </p>
        </>
      )}
      <div className="row">
        <Button disabled={busy} onClick={() => perform(false)}>
          {current ? "重新读取" : "查看构建方式"}
        </Button>
        {draft && (
          <Button disabled={busy || !changed} appearance="primary" onClick={() => perform(true)}>
            保存构建方式
          </Button>
        )}
      </div>
      <output>{message}</output>
    </section>
  );
}
