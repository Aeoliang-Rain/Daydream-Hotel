import { Button, Field, Input, Select, Spinner } from "@fluentui/react-components";
import { useCallback, useEffect, useRef, useState } from "react";
import { useDecision } from "./Decision";
import { bytes } from "./byteSize";
import { rpc } from "./connection";
import { startVisiblePoll } from "./useVisiblePoll";

type Run = (fn: () => Promise<unknown>) => void;
type Health = {
  directoryHealthy: boolean;
  latest: string | null;
  gaps: number[];
  locked: number;
  pending: number;
  failed: number;
  versionBytes: number;
  replicaBytes: number;
  metaBytes: number;
  activeVerifyJobs?: VerifyReply[];
};
type Point = {
  automatic?: boolean;
  id: string;
  captured: string | null;
  locked: boolean | null;
  checked: string | null;
  repaired: number;
  records?: number;
  tier?: number;
  guard?: boolean;
  guardKind?: "import" | "migrate" | "restore";
  problem: string | null;
};

// A delegated view may disclose an operation affecting this dream, but no
// audit identity. A retention tier and a lock cannot indicate who made a point.
function pointSource(point: Point) {
  if (point.guardKind === "import") return point.records === 0 ? "导入前空保护点" : "导入前保护";
  if (point.guardKind === "migrate") return "数据迁移前保护";
  if (point.guard || point.guardKind === "restore") return "回档前保护";
  if (!point.captured || typeof point.automatic !== "boolean") return "来源未记录";
  return point.automatic ? "自动备份" : "手动保护点";
}

const retentionTiers = ["小时档", "日档", "七日档", "三十日档", "年度档"];

type Conflict = {
  id: string;
  object: string;
  kind: string;
  dream: string;
  room?: string;
  affected: number;
  later: number;
  participants: number;
  related: string[];
  owners: string[];
};
type Review = {
  changes: number;
  protected: number;
  profiles: number;
  files: number;
  schemaBlockCount?: number;
  schemaBlocks?: { dream: string; version: string; requiredSchema: number }[];
  plan?: string;
  conflictCount: number;
  requiresAdmin: boolean;
  conflicts: Conflict[];
};
type Choice = { choice: string; reason: string };
type VerifyReply = {
  jobId?: string;
  point?: string;
  status?: string;
  pending?: boolean;
  checked?: number;
  repairs: number;
  problem?: string | null;
  valid: boolean;
};
const valid = (s: string) =>
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
const date = (s: string) => new Date(s).toLocaleString("zh-CN", { hour12: false });
const stamp = (s: string) => (s ? Math.floor(Date.parse(`${s}T00:00:00`) / 1000) : undefined);

function pad2(n: number) {
  return String(n).padStart(2, "0");
}

export function formatGapRanges(gaps: number[]): string[] {
  const sorted = [...new Set(gaps)].sort((a, b) => a - b);
  if (!sorted.length) return [];
  const runs: Array<[number, number]> = [];
  for (const ts of sorted) {
    const last = runs[runs.length - 1];
    if (last && ts - last[1] === 3600) {
      last[1] = ts;
    } else {
      runs.push([ts, ts]);
    }
  }
  return runs.map(([start, end]) => {
    const a = new Date(start * 1000);
    const b = new Date(end * 1000);
    const aDay = `${pad2(a.getMonth() + 1)}/${pad2(a.getDate())}`;
    const aTime = `${pad2(a.getHours())}:${pad2(a.getMinutes())}`;
    if (start === end) return `${aDay} ${aTime}`;
    const bDay = `${pad2(b.getMonth() + 1)}/${pad2(b.getDate())}`;
    const bTime = `${pad2(b.getHours())}:${pad2(b.getMinutes())}`;
    return aDay === bDay ? `${aDay} ${aTime}–${bTime}` : `${aDay} ${aTime}–${bDay} ${bTime}`;
  });
}

export function DelegatedRecovery({ run }: { run: Run }) {
  const [items, set] = useState<{ dream: string; title: string; expires: string }[]>([]);
  const [target, select] = useState("");
  useEffect(() => {
    const abort = new AbortController();
    run(async () => {
      const options = await rpc<typeof items>("recoverableDreams", {}, abort.signal);
      if (!abort.signal.aborted) set(options);
    });
    return () => abort.abort();
  }, [run]);
  if (!items.length) return null;
  return (
    <section className="panel stack" aria-label="受托回档">
      <Field label="受托回档的梦境">
        <Select value={target} onChange={(_, d) => select(d.value)}>
          <option value="">选择受托梦境</option>
          {items.map((i) => (
            <option key={i.dream} value={i.dream}>
              {i.title} · 授权至 {date(i.expires)}
            </option>
          ))}
        </Select>
      </Field>
      {target && <History key={target} dream={target} run={run} delegated />}
    </section>
  );
}

function Delegates({ dream, run }: { dream: string; run: Run }) {
  const [items, set] = useState<{ actor: string; expires: string }[]>([]);
  const [user, change] = useState("");
  const [hours, duration] = useState("24");
  const [busy, wait] = useState(false);
  const { ask, dialog } = useDecision();
  useEffect(() => run(async () => set(await rpc("recoveryDelegates", { dream }))), [run, dream]);
  async function save(maintainer: string, n: number) {
    if (
      !(await ask(
        n
          ? `允许造梦者 ${maintainer} 在接下来 ${n} 小时内为本梦境预演并执行回档。共享冲突仍需酒店管理员处理。`
          : `撤销造梦者 ${maintainer} 的回档授权。已生成的待确认预演将失效。`,
      ))
    )
      return;
    wait(true);
    try {
      set(await rpc("setRecoveryDelegate", { dream, maintainer, hours: n }));
      change("");
    } finally {
      wait(false);
    }
  }
  return (
    <details>
      <summary>委派回档 · {items.length} 位维护者</summary>
      <p>只在当前酒店的本梦境生效。修改委派前请在两分钟内重新认证。</p>
      <div className="row">
        <Field label="维护者旅者编号">
          <Input value={user} onChange={(_, d) => change(d.value.trim())} />
        </Field>
        <Field label="有效小时数">
          <Input
            type="number"
            min={1}
            max={8760}
            value={hours}
            onChange={(_, d) => duration(d.value)}
          />
        </Field>
        <Button
          disabled={
            busy || !valid(user) || !Number.isInteger(+hours) || +hours < 1 || +hours > 8760
          }
          onClick={() => run(() => save(user, +hours))}
        >
          确认委派
        </Button>
      </div>
      {items.map((d) => (
        <div key={d.actor} className="row">
          <span>
            {d.actor} · {date(d.expires)} 到期
          </span>
          <Button disabled={busy} onClick={() => run(() => save(d.actor, 0))}>
            撤销
          </Button>
        </div>
      ))}
      {dialog}
    </details>
  );
}

function Resolve({
  review,
  accept,
  cancel,
  busy,
  target,
}: {
  review: Review;
  accept: (choices: Record<string, Choice>) => void;
  cancel: () => void;
  busy: boolean;
  target: string;
}) {
  const [answers, write] = useState<Record<string, Choice>>({});
  const first = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    first.current?.focus();
  }, []);
  const acceptable = review.conflicts.every(
    (c) => answers[c.id]?.choice && answers[c.id]?.reason.trim(),
  );
  return (
    <section className="panel stack" aria-label="回档影响">
      <h3 ref={first} tabIndex={-1}>
        {target}
      </h3>
      <p>
        待处理 {review.changes} 项 · 旅者资料 {review.profiles} · 涉及文件 {review.files} ·
        已按删除或撤权限制保护 {review.protected} 项
      </p>
      {review.schemaBlockCount ? (
        <div role="alert">
          <strong>
            有 {review.schemaBlockCount} 个梦境与恢复点的数据结构不兼容，无法执行本次回档。
          </strong>
          <ul>
            {review.schemaBlocks?.map((entry) => (
              <li key={entry.dream} style={{ overflowWrap: "anywhere" }}>
                梦境 {entry.dream} · 在用版本 {entry.version} · 恢复点要求数据结构{" "}
                {entry.requiredSchema}
              </li>
            ))}
          </ul>
          {(review.schemaBlocks?.length ?? 0) < review.schemaBlockCount && (
            <p>这里只列出前 {review.schemaBlocks?.length ?? 0} 个梦境。</p>
          )}
          <p>
            请选择其他恢复点，或请造梦者先发布兼容当前数据和目标结构的版本，再重新预演。回档保留当前发布状态和撤销记录。
          </p>
        </div>
      ) : review.requiresAdmin ? (
        <p role="alert">
          有 {review.conflictCount}{" "}
          项共享冲突。请由酒店管理员在白日梦酒店后台选中相同梦境和恢复点逐项处理。
        </p>
      ) : review.changes === 0 ? (
        <p>没有需要恢复的变更。</p>
      ) : (
        <p>回档前将自动建立保护点。保留当前身份、权限和撤销记录。请在预演后两分钟内确认。</p>
      )}
      {review.conflicts.map((c) => {
        const current = answers[c.id] ?? { choice: "", reason: "" };
        const edit = (patch: Partial<Choice>) =>
          write((old) => ({ ...old, [c.id]: { ...current, ...patch } }));
        return (
          <div key={c.id} className="panel stack">
            <strong>
              {c.kind === "document"
                ? "共享文档"
                : c.kind === "encrypted"
                  ? "共享加密资料"
                  : "会话消息及附件"}{" "}
              · {c.object}
            </strong>
            <small>
              梦境 {c.dream} {c.room && ` · 会话 ${c.room}`}
            </small>
            <p>
              涉及 {c.affected} 条记录 · 后续版本 {c.later} 次 · 所有者 {c.owners.join("、")}
            </p>
            <small>
              关联 {c.participants} 人 · {c.related.join("、")}
              {c.participants > c.related.length && "等"}
            </small>
            <div className="row">
              <Field label="冲突处理" required>
                <Select
                  disabled={busy}
                  value={current.choice}
                  onChange={(_, d) => edit({ choice: d.value })}
                >
                  <option value="">逐项决定</option>
                  <option value="keep">保留当前</option>
                  <option value="restore">恢复历史</option>
                </Select>
              </Field>
              <Field label="审计理由，勿填私密内容" required>
                <Input
                  disabled={busy}
                  maxLength={140}
                  value={current.reason}
                  onChange={(_, d) => edit({ reason: d.value })}
                />
              </Field>
            </div>
          </div>
        );
      })}
      <div className="row">
        <Button disabled={busy} onClick={cancel}>
          返回恢复点
        </Button>
        {!review.schemaBlockCount && review.plan && review.changes > 0 && (
          <Button
            appearance="primary"
            disabled={busy || !acceptable}
            onClick={() => accept(answers)}
          >
            核对并执行
          </Button>
        )}
      </div>
    </section>
  );
}

export function History({
  dream,
  run,
  delegated = false,
}: { dream?: string; run: Run; delegated?: boolean }) {
  const [health, setStatus] = useState<Health>();
  const [notice, tell] = useState("");
  const [points, list] = useState<Point[]>();
  const [from, since] = useState("");
  const [to, until] = useState("");
  const [scope, mode] = useState(dream ? "dream" : "hotel");
  const [selected, choose] = useState("");
  const [busy, wait] = useState(false);
  const [nonce, refresh] = useState(0);
  const [failed, fail] = useState(false);
  const [verifyJob, setVerifyJob] = useState<VerifyReply>();
  const tracking = useRef<VerifyReply | undefined>(undefined);
  // A start request can reach the hotel even if its reply is lost. Keep the
  // requested point until we can bind it to the server's job id.
  const unconfirmed = useRef<string | undefined>(undefined);
  const [verificationPoint, showPoint] = useState("");
  const [verification, report] = useState("");
  const revision = useRef(0);
  const acceptJob = useCallback((job: VerifyReply) => {
    if (!job.jobId || !job.point) throw Error("VERIFY_STATUS_MISSING");
    const running = job.status === "queued" || job.status === "running";
    const complete =
      job.status === "completed" || job.status === "failed" || job.status === "cancelled";
    if ((!running && !complete) || job.pending !== running) throw Error("VERIFY_STATUS_UNKNOWN");
    revision.current++;
    unconfirmed.current = undefined;
    showPoint(job.point);
    tracking.current = running ? job : undefined;
    setVerifyJob(tracking.current);
    if (running) {
      report(`正在校验恢复点（已核对 ${job.checked ?? 0} 项，已修复 ${job.repairs} 项）…`);
    } else {
      report(
        job.status === "cancelled"
          ? "已取消恢复点校验。"
          : job.status === "completed" && job.valid === true
            ? `恢复点校验通过，已修复 ${job.repairs} 项。`
            : "校验未通过。请核对存储连接并使用独立备份修复。",
      );
      refresh((n) => n + 1);
    }
    return running;
  }, []);
  const [review, set] = useState<{ at: Point; value: Review }>();
  const { ask, dialog } = useDecision();
  const heading = useRef<HTMLHeadingElement>(null);
  const target = dream || selected;
  const app = scope === "dream" ? target : undefined;
  const person = scope === "traveler" ? target : undefined;
  const invalid = (scope !== "hotel" && !valid(target)) || !!(from && to && from >= to);
  const reload = () => refresh((n) => n + 1);
  useEffect(() => {
    // A manual refresh restarts status checks after the transient retry limit.
    void nonce;
    if (!verifyJob?.pending || !verifyJob.jobId) return;
    const jobId = verifyJob.jobId;
    let failures = 0;
    const poller = startVisiblePoll(
      async (signal) => {
        try {
          const next = await rpc<VerifyReply>("verifyPointStatus", { jobId }, signal);
          if (signal.aborted) return false;
          if (tracking.current?.jobId !== jobId) return false;
          if (next.jobId !== jobId || next.point !== tracking.current.point)
            throw Error("VERIFY_STATUS_MISMATCH");
          if (!acceptJob(next)) return false;
          failures = 0;
        } catch {
          if (signal.aborted || tracking.current?.jobId !== jobId) return false;
          failures += 1;
          if (failures >= 5) {
            report("暂时无法确认校验结果，请刷新恢复点继续查询。");
            return false;
          }
          report(`暂时无法确认校验进度（重试 ${failures}/5）…`);
        }
      },
      { intervalMs: 2000, immediate: false },
    );
    return () => poller.stop();
  }, [verifyJob?.pending, verifyJob?.jobId, acceptJob, nonce]);
  useEffect(() => {
    const stop = new AbortController();
    const initial = revision.current;
    list(undefined);
    if (nonce > 0) setStatus(undefined);
    fail(false);
    set(undefined);
    if (!invalid)
      Promise.all([
        rpc<Point[]>(
          "points",
          { dream: app, traveler: person, from: stamp(from), to: stamp(to) },
          stop.signal,
        ),
        dream ? undefined : rpc<Health>("checkpointStatus", {}, stop.signal),
      ])
        .then(([p, h]) => {
          if (!stop.signal.aborted) {
            // A failed or malformed response must not tear down the admin UI.
            if (
              !Array.isArray(p) ||
              !p.every((item) => item && typeof item.id === "string") ||
              (h !== undefined &&
                (!h ||
                  typeof h.directoryHealthy !== "boolean" ||
                  !Array.isArray(h.gaps) ||
                  !h.gaps.every(Number.isSafeInteger) ||
                  ![
                    h.locked,
                    h.pending,
                    h.failed,
                    h.versionBytes,
                    h.replicaBytes,
                    h.metaBytes,
                  ].every((value) => Number.isSafeInteger(value) && value >= 0) ||
                  (h.activeVerifyJobs !== undefined && !Array.isArray(h.activeVerifyJobs))))
            )
              throw Error("INVALID_RECOVERY_RESPONSE");
            list(p);
            setStatus(h);
            if (initial !== revision.current) return;
            const known = tracking.current;
            const point = unconfirmed.current;
            const jobs = h?.activeVerifyJobs?.filter((j) => j.pending && j.jobId && j.point) ?? [];
            const active = known
              ? jobs.find((j) => j.jobId === known.jobId && j.point === known.point)
              : point
                ? jobs.find((j) => j.point === point)
                : initial === 0 && jobs.length === 1
                  ? jobs[0]
                  : undefined;
            if (active) acceptJob(active);
            else if (point) report("尚未确认校验结果。请刷新恢复点或核对审计记录后再试。");
          }
        })
        .catch(() => {
          if (!stop.signal.aborted) fail(true);
        });
    return () => stop.abort();
  }, [dream, app, person, invalid, from, to, nonce, acceptJob]);
  const action = (fn: () => Promise<void>) => {
    if (busy) return;
    wait(true);
    run(async () => {
      try {
        await fn();
      } finally {
        wait(false);
      }
    });
  };
  const jobAt = (point: string) =>
    health?.activeVerifyJobs?.find((job) => job.pending && job.jobId && job.point === point);
  const label = (p: Point) =>
    `${scope === "hotel" ? "全酒店" : scope === "dream" ? `梦境 ${target}` : `旅者 ${target}`} · ${pointSource(p)} · ${p.captured ? date(p.captured) : p.id}`;
  const data = (p: Point) => ({ scope, dream: app, traveler: person, point: p.id });
  const close = () => {
    set(undefined);
    requestAnimationFrame(() => heading.current?.focus());
  };
  async function applyRecovery(choices: Record<string, Choice>) {
    if (!review) return;
    const decisions = Object.entries(choices).map(([id, d]) => ({ id, ...d }));
    if (
      !(await ask(
        `确认处理 ${label(review.at)} 的回档请求？涉及 ${review.value.changes} 项，${decisions.filter((d) => d.choice === "keep").length} 组冲突保留当前状态。${scope === "dream" && review.at.records === 0 ? "目标梦境在此时没有记录，将清空可回档数据。" : ""}执行变更后各端需重新同步。`,
      ))
    )
      return;
    try {
      const res = await rpc<{ count: number; guard?: string }>("restore", {
        ...data(review.at),
        confirmScope: scope,
        confirm: review.value.plan,
        decisions,
      });
      tell(
        res.guard
          ? `已恢复 ${res.count} 项。回档前保护点 ${res.guard}。`
          : "已保留当前内容，未变更数据。",
      );
    } catch (err) {
      tell("请核对审计记录和最新恢复点。若未执行，请重新认证并预演。");
      throw err;
    } finally {
      close();
      reload();
    }
  }
  return (
    <section className="stack" aria-label="内部恢复点" style={{ overflowWrap: "anywhere" }}>
      <h2 ref={heading} tabIndex={-1}>
        {dream ? "梦境记录恢复点" : "内部备份与回档"}
      </h2>
      {dialog}
      <output>{notice}</output>
      {verification && (
        <output aria-live="polite">
          <span>{verification}</span>
          <small> 恢复点编号 {verificationPoint}</small>
        </output>
      )}
      {review ? (
        <Resolve
          busy={busy}
          target={label(review.at)}
          review={review.value}
          accept={(choices) => action(() => applyRecovery(choices))}
          cancel={close}
        />
      ) : (
        <>
          {health && !dream && (
            <div className="panel stack">
              <strong>
                最近通过校验的恢复点 ·{" "}
                {health.latest
                  ? new Date(health.latest).toLocaleString("zh-CN", { hour12: false })
                  : "尚无"}
              </strong>
              <p>
                已锁定 {health.locked} · 待校验 {health.pending} · 校验异常 {health.failed}
              </p>
              <p>
                历史记录去重后 {bytes(health.versionBytes)} · 记录与附件冗余{" "}
                {bytes(health.replicaBytes)} · 恢复点索引及清单 {bytes(health.metaBytes)}
              </p>
              {!health.directoryHealthy && (
                <p role="alert">恢复点目录或数据异常，已暂停清理。请逐项校验与修复。</p>
              )}
              {health.gaps.length > 0 &&
                (() => {
                  const ranges = formatGapRanges(health.gaps);
                  const preview = ranges.slice(0, 3).join("、");
                  return (
                    <>
                      <p role="alert">
                        最近 24 个整点缺失 {health.gaps.length} 个小时档（本地时间：{preview}
                        {ranges.length > 3 ? ` 等 ${ranges.length} 段` : ""}）
                      </p>
                      {ranges.length > 3 && (
                        <details>
                          <summary>查看全部 {health.gaps.length} 个缺失小时档明细</summary>
                          <p>
                            {health.gaps
                              .map((t) =>
                                new Date(t * 1000).toLocaleString("zh-CN", { hour12: false }),
                              )
                              .join("、")}
                          </p>
                        </details>
                      )}
                    </>
                  );
                })()}
              <small>
                分档按 UTC
                时间计算，列表使用本地时间。手动保护点可明确解锁，导入、迁移与回档前的保护点始终锁定。
              </small>
            </div>
          )}

          {!dream && (
            <div className="row rowAlignEnd">
              <Field label="回档范围">
                <Select
                  disabled={busy}
                  value={scope}
                  onChange={(_, d) => {
                    mode(d.value);
                    choose("");
                    tell("");
                  }}
                >
                  <option value="hotel">全酒店</option>
                  <option value="traveler">指定旅者</option>
                  <option value="dream">指定梦境</option>
                </Select>
              </Field>
              {scope !== "hotel" && (
                <Field
                  required
                  label={scope === "dream" ? "梦境编号" : "旅者编号"}
                  validationMessage={selected && !valid(selected) ? "请输入完整 UUID。" : undefined}
                >
                  <Input
                    value={selected}
                    disabled={busy}
                    onChange={(_, d) => choose(d.value.trim())}
                  />
                </Field>
              )}
              <Button
                disabled={busy}
                onClick={() =>
                  action(async () => {
                    await rpc("checkpoint");
                    tell("已创建全酒店手动保护点。");
                    refresh((n) => n + 1);
                  })
                }
              >
                创建全酒店保护点
              </Button>
            </div>
          )}
          {dream && !delegated && <Delegates dream={dream} run={run} />}
          <div className="row rowAlignEnd">
            <Field label="开始日期">
              <Input disabled={busy} type="date" value={from} onChange={(_, d) => since(d.value)} />
            </Field>
            <Field label="结束日期（不含）">
              <Input disabled={busy} type="date" value={to} onChange={(_, d) => until(d.value)} />
            </Field>
            <Button disabled={busy || invalid} onClick={reload}>
              刷新恢复点
            </Button>
          </div>
          {invalid ? (
            <p>请核对时间范围和目标编号。</p>
          ) : failed ? (
            <p role="alert">无法读取恢复点，请核对权限和连接后重试。</p>
          ) : !points ? (
            <Spinner label="读取恢复点" />
          ) : points.length === 0 ? (
            <p>当前范围没有符合条件的恢复点。</p>
          ) : (
            <>
              <small>
                当前显示 {points.length} 个恢复点，最多显示 500
                个。确认回档和调整锁定前，请在两分钟内重新认证。
              </small>
              {points.map((p) => (
                <div className="panel row" key={p.id}>
                  <div>
                    <strong>
                      {p.captured ? date(p.captured) : "恢复点目录缺失"} · {pointSource(p)}
                    </strong>
                    <p>
                      保留分档 · {p.tier != null ? (retentionTiers[p.tier] ?? "待核对") : "待核对"}
                      {p.locked && " · 已锁定"}
                    </p>
                    {!dream && (
                      <p>
                        {p.problem
                          ? "需校验修复"
                          : p.checked
                            ? `已校验 ${date(p.checked)}`
                            : "未校验"}
                        {p.repaired > 0 && ` · 已修复 ${p.repaired} 项`}
                      </p>
                    )}
                    {scope === "dream" && p.records === 0 && p.captured && !p.problem && (
                      <p>此时梦境为空。请先预演，核对将移除的记录与附件。</p>
                    )}
                    <small>
                      {p.id}
                      {p.records != null && ` · ${p.records} 条记录`}
                    </small>
                  </div>
                  {!dream && (
                    <Button
                      disabled={busy || Boolean(verifyJob?.pending)}
                      onClick={() =>
                        action(async () => {
                          revision.current++;
                          tell("");
                          const existing = jobAt(p.id);
                          if (existing) {
                            acceptJob(existing);
                            return;
                          }
                          showPoint(p.id);
                          unconfirmed.current = p.id;
                          report("正在提交校验任务…");
                          try {
                            const r = await rpc<VerifyReply>("startVerifyPoint", { point: p.id });
                            if (r.point !== p.id) throw Error("VERIFY_STATUS_MISMATCH");
                            acceptJob(r);
                          } catch {
                            // A lost response does not imply failure. Reconcile with
                            // checkpointStatus without submitting the work again.
                            revision.current++;
                            report("尚未确认校验任务是否已提交。请刷新恢复点并核对审计记录。");
                            reload();
                          }
                        })
                      }
                    >
                      {jobAt(p.id) ? "查看校验进度" : "校验与修复"}
                    </Button>
                  )}
                  {!dream && verifyJob?.pending && verifyJob.point === p.id && verifyJob.jobId && (
                    <>
                      <progress
                        aria-label="恢复点校验进度"
                        style={{ width: "6rem", verticalAlign: "middle" }}
                      />
                      <Button
                        disabled={busy}
                        onClick={() =>
                          action(async () => {
                            const jobId = verifyJob.jobId;
                            try {
                              const result = await rpc<VerifyReply>("cancelVerifyPoint", { jobId });
                              if (tracking.current?.jobId !== jobId) return;
                              if (result.jobId !== jobId || result.point !== p.id)
                                throw Error("VERIFY_STATUS_MISMATCH");
                              acceptJob(result);
                            } catch {
                              if (tracking.current?.jobId === jobId) {
                                report("尚未确认是否取消，正在继续查询。");
                                reload();
                              }
                            }
                          })
                        }
                      >
                        取消校验
                      </Button>
                    </>
                  )}
                  {!dream && !p.guard && (
                    <Button
                      disabled={busy || !!p.problem}
                      onClick={() =>
                        action(async () => {
                          if (
                            p.locked &&
                            !(await ask(
                              `确认解除 ${label(p)} 的锁定？恢复点编号 ${p.id}。此后按自动分档规则保留，超出期限的历史点会在校验后清理。`,
                            ))
                          )
                            return;
                          await rpc("setPointLock", {
                            point: p.id,
                            locked: !p.locked,
                            releaseManual: !!p.locked && p.automatic === false,
                          });
                          tell(p.locked ? "已恢复自动分档。" : "已锁定恢复点。");
                          refresh((n) => n + 1);
                        })
                      }
                    >
                      {p.locked ? "解除锁定" : "锁定此档"}
                    </Button>
                  )}
                  <Button
                    disabled={busy || !!p.problem}
                    onClick={() =>
                      action(async () => {
                        tell("");
                        const value = await rpc<Review>("inspect", data(p));
                        set({ at: p, value });
                      })
                    }
                  >
                    预演回档
                  </Button>
                </div>
              ))}
            </>
          )}
        </>
      )}
    </section>
  );
}
