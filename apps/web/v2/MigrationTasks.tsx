import { Button } from "@fluentui/react-components";
import { ArrowDownloadRegular } from "@fluentui/react-icons";
import { useEffect, useState } from "react";
import type { DataPlan, DataTask } from "../../../platform/sdk/src/migration";
import { demand, download, save } from "./MigrationFiles";
import { type Maintenance, amount, when } from "./MigrationSession";

const warnings: Record<string, string> = {
  UNMAPPED_MEMBERS: "未绑定成员记录不写入旅者空间。",
  MEMBER_DATA_CONFLICT: "已有成员记录与输入冲突。请移除冲突记录并重新提交。",
  FORCE_UPDATE: "旧版梦境将被要求更新。",
};
const actions: Record<string, string> = {
  grant: "变更委派",
  begin: "新建批次",
  pause: "暂停",
  resume: "恢复",
  cancel: "取消",
  download: "下载分片",
  upload: "完成上传",
  preview: "预演",
  activate: "确认生效",
};
const taskName = { import: "导入内容", export: "导出密文", migrate: "结构迁移" };
const states = {
  upload: "上传中",
  ready: "已就绪",
  paused: "已暂停",
  cancelled: "已取消",
  done: "已完成",
};
type Review = { plan: DataPlan; until: number };
function Preview({
  m,
  task,
  review,
  reset,
}: { m: Maintenance; task: DataTask; review: Review; reset: () => void }) {
  const { plan: p, until } = review;
  const [expired, expire] = useState(until <= Date.now());
  useEffect(() => {
    const id = setTimeout(() => expire(true), Math.max(0, until - Date.now()));
    return () => clearTimeout(id);
  }, [until]);
  const summary = `新增 ${p.added}，变更 ${p.changed}，保留不变 ${p.unchanged}，删除 ${p.deleted}，冲突 ${p.conflicts}，未绑定 ${p.unmapped}。`;
  const blocked =
    (p.package && !m.can("publish")) ||
    expired ||
    p.blocked ||
    p.conflicts > 0 ||
    !m.can(task.kind);
  function activate() {
    if (blocked) return;
    m.run(async ({ api, signal }) => {
      const note = `确认在正式环境激活${taskName[task.kind]}。批次 ${task.batch}。${summary}目标结构 v${p.schema}。${p.package ? `同步发布签名包 ${p.package}。` : ""}此操作会短暂限制写入。`;
      if (!(await m.confirm(note))) return;
      signal.throwIfAborted();
      demand(Date.now() < until, "REVIEW_REQUIRED");
      const v = await api.activate(task.id, p.plan).catch((err: unknown) => {
        if (!(err instanceof Error && err.message === "DATA_WRITES_BUSY")) reset();
        throw err;
      });
      reset();
      if (p.package && !signal.aborted) m.published();
      return `已生效 · 修订 ${v.revision} · 结构 v${v.schema} · 代次 ${v.epoch} · 应用 ${v.applied} 条。${v.guard ? `保护点 ${v.guard}` : ""}`;
    });
  }
  return (
    <div className="stack transferReview">
      <h4>预演结果</h4>
      {task.kind === "import" && <small>变更统计包含业务记录与附件。预演不会修改正式内容。</small>}
      <p>{summary}</p>
      <div>
        基线 {p.baseline} · 结构 v{m.data.schema} → v{p.schema} · 预计额外占用 {amount(p.bytes)}
      </div>
      {p.package && (
        <strong>
          同步发布签名包 · <code>{p.package}</code>
        </strong>
      )}
      {!!p.steps?.length && (
        <ol>
          {p.steps.map((v) => (
            <li key={JSON.stringify([v.field, v.op, v.target])}>
              {
                {
                  rename: "重命名",
                  default: "补全缺失值",
                  booleanState: "已读标记转状态",
                  stateBoolean: "状态转已读标记",
                }[v.op]
              }{" "}
              ·{" "}
              <code>
                {v.field}
                {v.target && " → "}
                {v.target}
              </code>
            </li>
          ))}
        </ol>
      )}
      {p.unmapped > 0 && !p.warnings.includes("UNMAPPED_MEMBERS") && (
        <strong>未绑定成员记录隔离，不写入旅者空间。</strong>
      )}
      {p.warnings.length > 0 && (
        <ul>
          {Array.from(new Set(p.warnings)).map((v) => (
            <li key={v}>
              {Object.hasOwn(warnings, v) ? warnings[v] : "酒店存在其他提示，请先联系管理员核对。"}
            </li>
          ))}
        </ul>
      )}
      <p>激活时核对数据基线并短暂限制写入。需要恢复时请在“数据回档”中核对影响并单独确认。</p>
      {expired ? (
        <output>本次预演已过期，请重新预演。</output>
      ) : blocked ? (
        <output>暂时无法激活。请先解决冲突、权限或兼容性问题。</output>
      ) : (
        <output>可确认至 {when(new Date(until).toISOString())}</output>
      )}
      <div className="row">
        <Button disabled={m.busy || blocked} appearance="primary" onClick={activate}>
          确认生效
        </Button>
        <Button disabled={m.busy} onClick={reset}>
          收起预演
        </Button>
      </div>
    </div>
  );
}

function Task({ m, t, resume }: { m: Maintenance; t: DataTask; resume: (task: DataTask) => void }) {
  const [review, set] = useState<Review>();
  const active = ["upload", "ready", "paused"].includes(t.state);
  const paused = t.state === "paused";
  const expired = new Date(t.expires).getTime() <= Date.now();
  const ready = t.state === "ready";
  const can = m.can(t.kind) && !expired;
  function control(op: "pause" | "resume" | "cancel") {
    set(undefined);
    m.run(async ({ api, signal }) => {
      if (
        op === "cancel" &&
        !(await m.confirm(`取消${taskName[t.kind]}批次 ${t.batch}。暂存结果无法再使用。`))
      )
        return;
      signal.throwIfAborted();
      const next = await api.control(op, t.id);
      return `${taskName[t.kind]} · ${states[next.state]}`;
    });
  }
  function inspect() {
    set(undefined);
    m.run(async ({ api, signal }) => {
      const start = Date.now();
      const plan = await api.preview(t.id);
      signal.throwIfAborted();
      set({ until: start + Math.min(120, plan.expiresIn) * 1000, plan });
    }, false);
  }
  function fetchFile() {
    m.run(async ({ api, signal, tick }) => {
      if (!(await m.confirm(`保存批次 ${t.batch} 的加密包。请核对对应的密钥已在独立位置保存。`)))
        return;
      signal.throwIfAborted();
      tick(t, 0);
      const file = await download(api, t, signal, (n) => tick(t, n));
      signal.throwIfAborted();
      save(file.buffer, `daydream-${t.batch}.ddh`);
      return "分片和全包摘要校验通过，已请求保存密文包。请确认下载结果。";
    });
  }
  return (
    <article className="stack transferTask">
      <div className="creatorIdentity">
        <h4>
          {taskName[t.kind]} · {states[t.state]}
        </h4>
        <small>{expired ? "已到期" : `${when(t.expires)} 到期`}</small>
      </div>
      <div>
        {t.source && <>来源 {t.source} · </>}批次 <code>{t.batch}</code>
      </div>
      <details>
        <summary>传输与校验信息</summary>
        <p>
          {when(t.created)} · 已处理 {t.progress.toLocaleString()} / {amount(t.total)}
        </p>
        <code>SHA-256 · {t.sha256}</code>
      </details>
      {can && (
        <div className="row">
          {ready && t.kind !== "export" && (
            <Button appearance="primary" disabled={m.busy} onClick={inspect}>
              {review ? "重新预演" : "预演变更"}
            </Button>
          )}
          {t.kind === "export" && (ready || t.state === "done") && (
            <Button icon={<ArrowDownloadRegular />} disabled={m.busy} onClick={fetchFile}>
              保存密文包
            </Button>
          )}
          {t.kind === "import" && t.state === "upload" && (
            <Button disabled={m.busy} onClick={() => resume(t)}>
              选择原文件续传
            </Button>
          )}
          {active && (
            <>
              <Button disabled={m.busy} onClick={() => control(paused ? "resume" : "pause")}>
                {paused ? "恢复任务" : "暂停任务"}
              </Button>
              <Button disabled={m.busy} onClick={() => control("cancel")}>
                取消任务
              </Button>
            </>
          )}
        </div>
      )}
      {can && ready && review && (
        <Preview m={m} task={t} review={review} reset={() => set(undefined)} />
      )}
    </article>
  );
}
export function MigrationTasks({
  m,
  resume,
}: { m: Maintenance; resume: (task: DataTask) => void }) {
  return (
    <div className="stack">
      <h3>近期任务</h3>
      {!m.data.tasks.length && <p>还没有暂存或迁移任务。</p>}
      {m.data.tasks.map((t) => (
        <Task key={t.id} t={t} m={m} resume={resume} />
      ))}
      {!!m.data.recent.length && (
        <details>
          <summary>操作记录</summary>
          <ul>
            {m.data.recent.map((v) => (
              <li key={JSON.stringify([v.at, v.action, v.task])}>
                {when(v.at)} · {Object.hasOwn(actions, v.action) ? actions[v.action] : v.action}{" "}
                {v.task && <code>{v.task}</code>}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}
