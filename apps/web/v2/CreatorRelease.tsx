import { Button, Field, Input, Select } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import { type Build, developer } from "../../../platform/sdk/src/developer";
import type { Program } from "../../../platform/sdk/src/program";
import { type Current, type Run, dev } from "./CreatorSource";
import { useDecision } from "./Decision";
import { rpc } from "./connection";

export type Job = Build;
type Library = {
  format: "daydream.library/1";
  version: string;
  sdk: number;
  protocolVersion?: number;
  manifestVersion?: number;
  sdkVersion?: string;
};
type Release = { digest: string; revision: string; manifest: Program | Library };
const levels = { frontend: "前端", local: "本地模块", cloud: "云函数" };
const changes = {
  compatible: ["兼容更新", "允许当前版本继续运行，提示旅者使用新版。"],
  deadline: ["限期更新", "在截止时间前提醒更新。到期后当前版本停止服务。"],
  force: ["强制更新", "当前版本的后续请求会被拒绝。请给旅者预留保存草稿的机会。"],
  revoke: ["紧急撤销当前版本", "立即停用当前包，且不能再发布该包。"],
} as const;
type Plan = keyof typeof changes;

export function ManifestReview({ manifest: m }: { manifest: Release["manifest"] }) {
  const program = m.format === "daydream.dream/1" ? m : undefined;
  return (
    <div className="creatorDetails">
      <strong>
        {m.version} · {m.format}
      </strong>
      <p>
        SDK {m.sdkVersion ?? "未声明"} · 协议 {m.protocolVersion ?? m.sdk} · 清单格式{" "}
        {m.manifestVersion ?? 1}
      </p>
      {program && (
        <>
          <section>
            <h2>模块与依赖</h2>
            {Object.entries(program.layers).map(([k, layer]) => (
              <details key={k}>
                <summary>
                  {levels[layer.role]} · <bdi>{k}</bdi> · {layer.version} · 接口 {layer.interface}
                </summary>
                <p>
                  方式 {layer.kind} · 依赖{" "}
                  {Object.entries(layer.requires)
                    .map(([key, v]) => `${key} v${v}`)
                    .join("、") || "无"}
                </p>
                <code>SHA-256 {layer.sha256}</code>
              </details>
            ))}
          </section>
          <section>
            <h2>能力与动作</h2>
            <p>
              必需 {program.requirements.required.join("、") || "无"} · 可选{" "}
              {program.requirements.optional.join("、") || "无"}
            </p>
            {program.actions.map((a) => (
              <details key={a.name}>
                <summary>
                  {a.name} v{a.version} · {a.permission}
                </summary>
                <p>
                  来源 {a.layer} · 受众 {a.audience.join("、")} · 风险 {a.risk} · 副作用{" "}
                  {a.sideEffect}
                </p>
                <p>
                  输入 {Object.keys(a.input).join("、") || "无"} · 输出{" "}
                  {Object.keys(a.output).join("、") || "无"}
                </p>
                {a.cloud?.operation === "connector" && (
                  <p>
                    外发至 {a.cloud.target} · 每次最多 {a.cloud.ceiling} 计费单位
                  </p>
                )}
              </details>
            ))}
          </section>
          <section>
            <h2>数据与隐私</h2>
            {!program.resources.length && <p>未声明数据库或文件夹。</p>}
            {program.resources.map((r) => (
              <div key={r.id} className="creatorResource">
                <strong>
                  <bdi>{r.label}</bdi> · {r.location === "cloud" ? "云端" : "本地"}
                  {r.kind === "folder" ? "文件夹" : "数据库"} ·{" "}
                  {r.classification === "private" ? "隐私" : "普通"}
                </strong>
                {r.privacy && (
                  <>
                    <p>用途 · {r.privacy.purpose}</p>
                    <p>具体内容 · {r.privacy.contents.join("、")}</p>
                  </>
                )}
                <small>
                  编号 {r.id} · {r.encrypted ? "已声明加密" : "未声明加密"}
                  {r.privacy && ` · 隐私声明修订 ${r.privacy.revision}`}
                </small>
              </div>
            ))}
          </section>
        </>
      )}
    </div>
  );
}

function release(dream: string, digest: string, signal: AbortSignal) {
  return developer((cmd, data) => rpc(cmd, data, signal))
    .releaseDetails(dream, digest)
    .then((raw) => {
      const info = raw as unknown as Release;
      if (
        info.digest !== digest ||
        !info.manifest?.version ||
        !["daydream.dream/1", "daydream.library/1"].includes(info.manifest.format)
      )
        throw Error("UNVERIFIED_BUILD");
      return info;
    });
}
function differences(candidate: Release, current?: Release) {
  const summarize = ({ manifest: m }: Release) => {
    if (m.format !== "daydream.dream/1") return ["书库"];
    return [
      ...m.requirements.required.map((x) => `必需 ${x}`),
      ...m.requirements.optional.map((x) => `可选 ${x}`),
      ...m.actions.map((a) => `动作 ${a.name} v${a.version} · ${a.permission} · ${a.sideEffect}`),
      ...m.resources.map(
        (r) =>
          `数据 ${r.id} · ${r.location} · ${r.classification} · 隐私修订 ${r.privacy?.revision ?? 0}`,
      ),
    ];
  };
  const now = new Set(summarize(candidate));
  const old = new Set(current ? summarize(current) : []);
  return {
    added: [...now].filter((v) => !old.has(v)),
    removed: [...old].filter((v) => !now.has(v)),
  };
}

export function CreatorRelease({
  job,
  project,
  run,
  changed,
  debug,
}: { job: Job; project: Current; run: Run; changed: () => Promise<void>; debug: boolean }) {
  const digest = job.digest;
  const base = project.current_digest;
  const [plan, set] = useState<Plan>("compatible");
  const [deadline, until] = useState("");
  const [info, show] = useState<{ candidate: Release; previous?: Release }>();
  const [error, failed] = useState(false);
  const [attempt, retry] = useState(0);
  const [busy, wait] = useState(false);
  const [note, announce] = useState("");
  const current = base === digest;
  const { ask, dialog } = useDecision();
  const live = useRef(true);
  useEffect(() => {
    void attempt;
    live.current = true;
    const controller = new AbortController();
    const { signal } = controller;
    failed(false);
    show(undefined);
    if (digest)
      Promise.all([
        release(project.id, digest, signal),
        base && !current ? release(project.id, base, signal) : undefined,
      ]).then(
        ([candidate, previous]) => {
          if (signal.aborted) return;
          if (
            candidate.revision !== job.revision ||
            (job.version && candidate.manifest.version !== job.version)
          ) {
            failed(true);
            return;
          }
          show({ candidate, previous });
        },
        () => {
          if (!signal.aborted) failed(true);
        },
      );
    return () => {
      live.current = false;
      controller.abort();
    };
  }, [job.revision, job.version, project.id, digest, base, current, attempt]);
  const cutoff = Math.floor(Date.parse(deadline) / 1000);
  const timeOK = () => plan !== "deadline" || (cutoff > Date.now() / 1000 && cutoff < 4102444800);
  if (!digest || job.status !== "verified") return null;
  if (error)
    return (
      <div className="row">
        <output>无法核验此版本或当前发布包，请先检查构建记录。</output>
        <Button onClick={() => retry((v) => v + 1)}>重新核验</Button>
      </div>
    );
  if (!info) return <output>正在核验签名与版本…</output>;
  const { candidate, previous } = info;
  const delta = differences(candidate, previous);
  const name = job.published ? "重新发布" : "发布";
  const submit = async () => {
    if (!timeOK() || !live.current || busy || current || !digest || job.revoked || debug) return;
    wait(true);
    const policy = base ? plan : "compatible";
    const limit = policy === "deadline" ? new Date(cutoff * 1000).toLocaleString() : "";
    const source = previous
      ? `替换 ${previous.manifest.version}，采用${changes[policy][0]}${limit}。`
      : "此版本将成为当前上架版本。";
    try {
      if (
        !(await ask(
          `确认${name}「${project.title}」${candidate.manifest.version}？${source}提交 ${job.revision}，包摘要 ${digest}。`,
        )) ||
        !live.current
      )
        return;
      if (!timeOK()) {
        announce("截止时间已经过去，请重新选择。");
        return;
      }
      await dev.publish(
        project.id,
        digest,
        base,
        policy,
        policy === "deadline" ? cutoff : undefined,
      );
      await changed();
    } catch (e) {
      if (e instanceof Error && e.message === "WRITE_CONFLICT") {
        announce("当前版本已变化。请刷新，重新核对版本和策略。");
        return;
      }
      announce("发布状态未确认。请刷新项目并核对上架记录。");
      throw e;
    } finally {
      if (live.current) wait(false);
    }
  };
  return (
    <section className="creatorReview stack">
      {dialog}
      <h2>版本详情 · 签名已核验</h2>
      <code>包摘要 {digest}</code>
      <ManifestReview manifest={candidate.manifest} />
      {!current && previous && (
        <div>
          <strong>与当前版本 {previous.manifest.version} 比较</strong>
          <p>新增声明 · {delta.added.join("、") || "无"}</p>
          <p>移除声明 · {delta.removed.join("、") || "无"}</p>
          <small>
            以上对比覆盖所需能力、动作权限与数据类别。请另行核对字段和迁移计划。重新发布旧包不会回档数据。
          </small>
        </div>
      )}
      {current ? (
        <p>这是当前上架版本。</p>
      ) : job.revoked ? (
        <p>该包已经撤销，无法重新发布。</p>
      ) : (
        !debug && (
          <>
            {base && (
              <>
                <Field label="更新策略" hint={changes[plan][1]}>
                  <Select disabled={busy} value={plan} onChange={(_, v) => set(v.value as Plan)}>
                    {Object.entries(changes).map(([k, [label]]) => (
                      <option key={k} value={k}>
                        {label}
                      </option>
                    ))}
                  </Select>
                </Field>
                {plan === "deadline" && (
                  <Field
                    required
                    label="请在此时间前更新（本地时间）"
                    hint="请选择未来的时间，最晚到 2099 年底。"
                  >
                    <Input
                      type="datetime-local"
                      disabled={busy}
                      value={deadline}
                      onChange={(_, v) => until(v.value)}
                    />
                  </Field>
                )}
              </>
            )}
            <Button appearance="primary" disabled={busy || !timeOK()} onClick={() => run(submit)}>
              {name}
            </Button>
            {note && <output>{note}</output>}
          </>
        )
      )}
    </section>
  );
}
