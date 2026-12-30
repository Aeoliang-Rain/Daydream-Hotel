import { Badge, Button, Field, Input } from "@fluentui/react-components";
import {
  ArrowUploadRegular,
  CheckmarkCircleRegular,
  ClockRegular,
  WarningRegular,
} from "@fluentui/react-icons";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { developer } from "../../../platform/sdk/src/developer";
import { BuilderHint, Recipe, buildIssue } from "./BuildPolicy";
import { CreatorIdentity } from "./CreatorIdentity";
import { CreatorRelease, type Job } from "./CreatorRelease";
import { type Current, type Run, dev, isRevision, sourceLabel } from "./CreatorSource";
import { useDecision } from "./Decision";
import { ForgePanel } from "./ForgePanel";
import { rpc } from "./connection";

const statuses: Record<string, [string, string]> = {
  queued: ["排队中", "等待酒店构建服务领取任务。"],
  building: ["构建中", "正在读取固定提交，并核对包与依赖。"],
  verified: ["已构建", ""],
  cancelled: ["已取消", "本次构建已停止，可以重新提交。"],
  timeout: ["已超时", "构建未在时限内完成，请检查来源后重新提交。"],
  invalid: ["校验失败", "请修正 dream.json、版本组合和模块摘要后提交新版本。"],
  duplicate: ["重复版本", "项目中已有相同包摘要。请核对已有构建。"],
  unavailable: ["来源暂不可用", "确认仓库可访问且固定提交下有 dream.json，稍后可重试。"],
  blocked: ["已阻止", "请核对发布权、来源许可与仓库读取权限后重新提交。"],
};
const pending = (j: Job) => j.status === "queued" || j.status === "building";

export function CreatorBuilds({
  project,
  run,
  refresh,
  debug,
  preview,
  onQueued,
}: {
  preview?: (candidate?: Job) => ReactNode;
  onQueued?: () => void;
  project: Current;
  run: Run;
  refresh: () => Promise<void>;
  debug: boolean;
}) {
  const { id, current_digest: base, source } = project;
  const [entered, change] = useState("");
  const revision = project.origin?.revision ?? entered;
  const [jobs, list] = useState<Job[]>();
  const [failed, fail] = useState(false);
  const [notice, tell] = useState("");
  const [selected, pick] = useState("");
  const [submitted, track] = useState("");
  const [busy, wait] = useState(false);
  const [attempt, retry] = useState(0);
  const { ask, dialog } = useDecision();
  const mounted = useRef(false);
  useEffect(() => {
    void attempt;
    mounted.current = true;
    const controller = new AbortController();
    let timer: number | undefined;
    let misses = 0;
    const load = async () => {
      try {
        const rows = await developer((cmd, data) => rpc(cmd, data, controller.signal)).jobs(id);
        if (controller.signal.aborted) return;
        const current = rows.filter((v) => v.dream_id === id);
        list(current);
        fail(false);
        const waiting = submitted && !current.some((v) => v.id === submitted) && ++misses < 4;
        if (waiting || current.some(pending)) timer = window.setTimeout(load, 5000);
      } catch (e) {
        if (!controller.signal.aborted) {
          fail(true);
          if (e instanceof Error && ["SIGNED_OUT", "ACCOUNT_CHANGED"].includes(e.message))
            run(async () => {
              throw e;
            });
        }
      }
    };
    void load();
    return () => {
      mounted.current = false;
      controller.abort();
      clearTimeout(timer);
    };
  }, [id, attempt, run, submitted]);
  const current = jobs?.find((v) => v.digest && v.digest === base);
  const selectedJob = jobs?.find((v) => v.id === selected);
  const submittedJob = jobs?.find((v) => v.id === submitted);
  const matching = jobs?.find((v) => v.revision === revision);
  function reload() {
    retry((v) => v + 1);
  }
  const updated = async () => {
    tell("发布成功。正在同步当前版本。");
    pick("");
    reload();
    try {
      await refresh();
      tell("已发布。请到梦境大厅核对展示与运行效果。");
    } catch (error) {
      tell("已发布，项目记录未刷新。请重新读取当前版本。");
      throw error;
    }
  };
  const submit = async () => {
    if (busy || !isRevision(revision)) return;
    wait(true);
    tell("");
    try {
      const queued = await dev.queue(id, revision);
      if (!mounted.current) return;
      // Re-queueing a fixed revision can reuse the row id. Do not attach the
      // previous run's failure or cancellation to the newly queued attempt.
      list((rows) => rows?.filter((row) => row.id !== queued.id));
      track(queued.id);
      onQueued?.();
      pick(queued.id);
      reload();
    } catch (e) {
      if (e instanceof Error && e.message === "QUEUE_LIMIT") {
        tell("已有 10 个任务在排队或构建，请稍后重试。");
        return;
      }
      throw e;
    } finally {
      if (mounted.current) wait(false);
    }
  };
  const cancel = async (job: Job) => {
    if (busy || !job.runId || !pending(job)) return;
    wait(true);
    try {
      if (
        !(await ask(`取消「${project.title}」提交 ${job.revision} 的构建？已上架版本不受影响。`)) ||
        !mounted.current
      )
        return;
      await dev.cancelBuild(id, job.id, job.runId);
      tell("");
    } catch (e) {
      if (e instanceof Error && e.message === "BUILD_CHANGED")
        tell("构建状态已变化，请核对最新结果。");
      else throw e;
    } finally {
      if (mounted.current) {
        wait(false);
        reload();
      }
    }
  };
  const withdraw = async () => {
    if (busy || debug || !base) return;
    wait(true);
    try {
      if (
        !(await ask(
          `撤回「${project.title}」当前上架版本？旅者将无法通过大厅打开此梦境。此操作不会清空项目数据。包摘要 ${base}。`,
        )) ||
        !mounted.current
      )
        return;
      await dev.withdraw(id, base);
      pick("");
      reload();
      await refresh();
      tell("已撤回上架。");
    } finally {
      if (mounted.current) wait(false);
    }
  };
  const forge = source.startsWith("forgejo:");
  const active = jobs?.some((j) => j.revision === revision && pending(j));
  return (
    <div className="stack">
      {dialog}
      {debug && preview?.(failed ? undefined : selectedJob)}
      {base && !debug && (
        <section className="creatorNow">
          <div>
            <h2>当前版本 {current?.version}</h2>
            <code>{base}</code>
          </div>
          <div className="row">
            {current && <Button onClick={() => pick(current.id)}>查看当前版本</Button>}
            <Button disabled={busy} onClick={() => run(withdraw)}>
              撤回上架
            </Button>
          </div>
        </section>
      )}
      {!debug && (
        <CreatorIdentity
          key={project.slug}
          project={project}
          run={run}
          refresh={refresh}
          tools={dev}
        />
      )}
      <section className="creatorBuildForm stack">
        <div>
          <h2>源码与构建</h2>
          <BuilderHint job={matching} />
          <p>
            <bdi>{sourceLabel(source)}</bdi>
          </p>
        </div>
        <form
          className="creatorRevision"
          onSubmit={(e) => {
            e.preventDefault();
            run(submit);
          }}
        >
          <Field
            label="固定提交摘要"
            required
            hint={
              project.origin
                ? "来自上游签名。请在「身份与来源」中更新。"
                : "完整的 40 或 64 位十六进制 Git 提交。"
            }
            validationState={revision && !isRevision(revision) ? "error" : "none"}
          >
            <Input
              required
              name="revision"
              autoComplete="off"
              spellCheck={false}
              value={revision}
              readOnly={!!project.origin}
              disabled={busy}
              onChange={(_, v) => change(v.value.trim().toLowerCase())}
              pattern="([a-f0-9]{40}|[a-f0-9]{64})"
            />
          </Field>
          <Button
            type="submit"
            appearance="primary"
            icon={<ArrowUploadRegular />}
            disabled={busy || !isRevision(revision) || active}
          >
            提交构建
          </Button>
        </form>
        <small>
          酒店会读取该提交的构建输入，核验通过后签名。{forge ? "私库请先核对下方来源许可。" : ""}
          调试内容不会上传或自动发布。
        </small>
        {forge && <ForgePanel dream={id} revision={revision} run={run} />}
      </section>
      {notice && <output>{notice}</output>}
      {!notice && !failed && submittedJob && pending(submittedJob) && (
        <output>
          任务 {submittedJob.id.slice(0, 8)} · {statuses[submittedJob.status]?.[0]}，每 5
          秒更新一次。
        </output>
      )}
      <section className="stack">
        <div className="row">
          <h2>构建记录</h2>
          <Button disabled={busy} onClick={reload}>
            刷新记录
          </Button>
          {jobs?.length === 100 && <small>显示最近 100 条。</small>}
        </div>
        {failed ? (
          <output>记录更新失败。请检查连接后刷新。</output>
        ) : !jobs ? (
          <output>正在读取构建记录…</output>
        ) : !jobs.length && !submitted ? (
          <p>尚未提交构建。</p>
        ) : null}
        {jobs && jobs.length > 0 && (
          <div className="creatorJobs">
            {jobs.map((j) => {
              const running = pending(j);
              const done = j.status === "verified" && !!j.digest;
              const title = j.revoked
                ? "已撤销"
                : j.digest && j.digest === base
                  ? "当前上架"
                  : j.published
                    ? "曾发布"
                    : (statuses[j.status]?.[0] ?? "待核对");
              const Icon = running
                ? ClockRegular
                : done && !j.revoked
                  ? CheckmarkCircleRegular
                  : WarningRegular;
              const expanded = selected === j.id;
              return (
                <article key={j.id}>
                  <button
                    className="creatorJob"
                    type="button"
                    aria-expanded={expanded}
                    onClick={() => pick(expanded ? "" : j.id)}
                  >
                    <Icon aria-hidden />
                    <strong>{j.version || j.revision.slice(0, 12)}</strong>
                    <span>
                      {j.created && new Date(j.created).toLocaleString("zh-CN", { hour12: false })}
                    </span>
                    <Badge appearance="tint">{title}</Badge>
                    <span>{expanded ? "收起" : "详情"}</span>
                  </button>
                  {expanded && (
                    <div className="creatorJobBody stack">
                      <code>任务 {j.id}</code>
                      <code>提交 {j.revision}</code>
                      {j.until_time && !j.revoked && (
                        <p>
                          兼容截止 ·{" "}
                          {new Date(j.until_time).toLocaleString("zh-CN", { hour12: false })}
                        </p>
                      )}
                      {j.failure && !running && <code>{j.failure}</code>}
                      {!running && j.failure === "INVALID_MODULE" && (
                        <p>
                          {j.recipe && Object.keys(j.recipe.layers).length > 0
                            ? "构建记录中的计算模块见下方。记录没有指出具体出错层，请逐层核对。"
                            : "没有可用的失败层信息，请逐层核对本地模块与云函数。"}
                          签名前，计算模块需满足运行时的 WASM 接口要求。
                        </p>
                      )}
                      <p>
                        {(!running && buildIssue(j.failure)) ||
                          statuses[j.status]?.[1] ||
                          (done && !j.revoked
                            ? "构建已完成。请核对签名、条款和发布状态。"
                            : "请刷新记录，核对该任务的最新状态。")}
                      </p>
                      {debug && preview && done && !failed && (
                        <small>可在上方本地调试区查看这个构建与当前预览的对照。</small>
                      )}
                      <Recipe job={j} />
                      {!!j.attempt && (
                        <p>
                          第 {j.attempt} 次尝试
                          {j.phase === "fetch"
                            ? " · 读取源码"
                            : j.phase === "compile"
                              ? " · 校验构建"
                              : ""}
                        </p>
                      )}
                      {pending(j) && j.runId && (
                        <Button disabled={busy} onClick={() => run(() => cancel(j))}>
                          取消构建
                        </Button>
                      )}
                      {["blocked", "unavailable", "timeout", "cancelled"].includes(j.status) &&
                        !project.origin && (
                          <Button disabled={busy} onClick={() => change(j.revision)}>
                            填入此提交
                          </Button>
                        )}
                      {done && !failed && (
                        <CreatorRelease
                          key={JSON.stringify([base, j.id, j.digest])}
                          job={j}
                          project={project}
                          run={run}
                          changed={updated}
                          debug={debug}
                        />
                      )}
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )}
        {selected && !selectedJob && jobs && !failed && (
          <output>尚未在记录中查到任务 {selected.slice(0, 8)}，请稍后刷新核对。</output>
        )}
      </section>
    </div>
  );
}
