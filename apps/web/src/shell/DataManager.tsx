import { DataImportSchema, parseWireJson } from "@daydream/contracts";
import { apiFetch } from "@daydream/sdk/host";
import { Button, Input } from "@daydream/ui";
import { useState } from "react";

const labels = {
  planned: "已预演",
  review: "停写验收中",
  approved: "已确认，等待目录发布",
  applied: "已开放",
  cancelled: "已取消",
  expired: "已过期",
};
type Job = {
  id: string;
  state: keyof typeof labels;
  targetDigest: string;
  planDigest: string;
  expiresAt: string;
  createdAt: string;
  report: {
    mode: string;
    sourceRows: number;
    from: number;
    to: number;
    total: number;
    storedBytes: number;
    steps: string[];
    references: number;
    owners: number;
    counts: { inserted: number; reused: number; updated: number; retired: number };
  };
};
type Summary = {
  limits: {
    maxRows: number;
    maxBytes: number;
    maxPackageBytes: number;
    maxPlans: number;
    reviewMinutes: number;
  };
  instance: string;
  app: string;
  epoch: number;
  schemaVersion: number;
  revision: string;
  review: string | null;
  canApply: boolean;
  releases: { digest: string; version: string; schemaVersion: number; sourceNamespace: string }[];
  jobs: Job[];
};
type Action = "review" | "accept" | "cancel";
const problems: Record<string, string> = {
  OWNER_UNBOUND: "存在尚未核验的成员归属，请先完成来源绑定。",
  HISTORY_CHANGED: "历史步骤被改写，请在已有步骤后追加新版本。",
  REFERENCE_MISSING: "记录引用缺失或仍有对象被引用。",
  PLAN_STALE: "版本或数据已变化，请刷新后重新预演。",
  SOURCE_CONFLICT: "来源版本冲突，请核对源记录和修订号。",
  DATA_EPOCH_STALE: "数据版本已变化，请重新读取目标信息。",
  FIELD_TYPE: "字段类型与声明不符。",
  FIELD_SET: "字段集合与声明不符。",
  READ_ONLY_REVIEW: "当前正在停写验收，请先处理已有任务。",
  QUOTA_EXCEEDED: "数据超过此部署的迁移容量限制。",
};
export function DataManager({ repo, slug }: { repo: string; slug: string }) {
  const [summary, setSummary] = useState<Summary>();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const [target, setTarget] = useState("");
  const [file, setFile] = useState<File>();
  const [decision, setDecision] = useState<{ job: Job; action: Action }>();
  const [reason, setReason] = useState("");
  const [attempt, setAttempt] = useState<{ target: string; file?: File; requestId: string }>();
  const base = `/api/v1/maintainer/repos/${encodeURIComponent(repo)}/data`;
  async function refresh() {
    const result = await apiFetch<Summary>(base);
    setSummary(result);
    setTarget(result.releases[0]?.digest ?? "");
    setDecision(undefined);
    setReason("");
  }
  async function run(fn: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setProblem("");
    try {
      await fn();
    } catch (e) {
      setProblem(
        problems[e instanceof Error ? e.message : ""] ??
          "请检查仓库权限、目标版本、文件格式与网络，然后刷新重试。",
      );
    } finally {
      setBusy(false);
    }
  }
  async function preview() {
    const item = summary?.releases.find((r) => r.digest === target);
    if (!item || !summary) return;
    if (file && file.size > summary.limits.maxPackageBytes)
      return setProblem(`单次文件限 ${summary.limits.maxPackageBytes} 字节。`);
    const input = DataImportSchema.parse(
      file
        ? parseWireJson(await file.text())
        : {
            format: 1,
            mode: summary.schemaVersion ? "upgrade" : "bootstrap",
            sourceNamespace: item.sourceNamespace,
            schemaVersion: summary.schemaVersion || item.schemaVersion,
            rows: [],
          },
    );
    const requestId =
      attempt && attempt.file === file && attempt.target === target
        ? attempt.requestId
        : crypto.randomUUID();
    setAttempt({ target, file, requestId });
    await apiFetch(`${base}/jobs`, {
      method: "POST",
      body: JSON.stringify({ targetDigest: target, input, requestId }),
    });
    setAttempt(undefined);
    await refresh();
  }
  async function apply() {
    if (!decision || !reason.trim()) return;
    const { action, job } = decision;
    await apiFetch(`${base}/jobs/${job.id}/actions`, {
      method: "POST",
      body: JSON.stringify({ action, planDigest: job.planDigest, reason }),
    });
    await refresh();
  }
  return (
    <details
      className="w-full min-w-0 space-y-3"
      onToggle={(event) => {
        if (event.currentTarget.open && !summary) void run(refresh);
      }}
    >
      <summary className="cursor-pointer py-2 font-semibold">数据迁移</summary>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <strong>{slug} · 正式区</strong>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={busy}
          onClick={() => void run(refresh)}
        >
          刷新任务
        </Button>
      </div>
      {problem && <p role="alert">{problem}</p>}
      {summary && (
        <>
          <div className="break-all text-muted-foreground">
            实例 {summary.instance}
            <br />
            应用 {summary.app}
            <br />
            契约 v{summary.schemaVersion} · 数据修订 {summary.revision} · 代次 {summary.epoch}
            <br />
            上限 {summary.limits.maxRows} 行 · {summary.limits.maxBytes} 字节 · 验收{" "}
            {summary.limits.reviewMinutes} 分钟
          </div>
          {!summary.canApply && (
            <p>当前账号仅可预演。切换需由具备受保护标签权限的仓库所有者重新预演并确认。</p>
          )}
          {summary.releases.length ? (
            <div className="grid gap-2">
              <label>
                目标版本
                <select
                  className="block w-full rounded-md border border-border bg-card p-2"
                  value={target}
                  onChange={(e) => {
                    setTarget(e.target.value);
                    setDecision(undefined);
                  }}
                >
                  {summary.releases.map((r) => (
                    <option key={r.digest} value={r.digest}>
                      {r.version === "active" ? "当前版本" : r.version} · 契约 v{r.schemaVersion} ·{" "}
                      {r.digest.slice(0, 10)}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                私有迁入包
                <input
                  type="file"
                  className="block w-full min-w-0 py-2"
                  accept=".json,.dddata"
                  onChange={(e) => setFile(e.target.files?.[0])}
                />
              </label>
              <p className="text-muted-foreground">
                不选文件时，首版按空库预演，升级仅执行已签名步骤。更新应用资料时请选择迁入包。
              </p>
              <Button
                type="button"
                disabled={busy || !!summary.review}
                onClick={() => void run(preview)}
              >
                只读预演
              </Button>
            </div>
          ) : (
            <p>还没有带业务契约的签名包。请先在仓库清单声明 data，并提交受保护版本标签。</p>
          )}
          {summary.jobs.map((job) => (
            <div key={job.id} className="space-y-2 rounded-md border border-border p-3">
              <strong>
                {labels[job.state]} · v{job.report.from} → v{job.report.to} ·{" "}
                {job.targetDigest.slice(0, 10)}
              </strong>
              <p>
                来源 {job.report.sourceRows} 条，新增 {job.report.counts.inserted}，更新{" "}
                {job.report.counts.updated}，复用 {job.report.counts.reused}，退役{" "}
                {job.report.counts.retired}。共 {job.report.total} 条，涉及 {job.report.owners}{" "}
                名成员、{job.report.references} 个引用，预计占用 {job.report.storedBytes} 字节。
              </p>
              {job.report.steps.length > 0 && (
                <p className="break-all">{job.report.steps.join(" → ")}</p>
              )}
              <p className="break-all font-mono text-muted-foreground">{job.planDigest}</p>
              {["planned", "review", "approved"].includes(job.state) && (
                <>
                  <p>有效至 {new Date(job.expiresAt).toLocaleString()}</p>
                  <div className="flex flex-wrap gap-2">
                    {summary.canApply && job.state === "planned" && (
                      <Button
                        type="button"
                        disabled={busy}
                        onClick={() => setDecision({ job, action: "review" })}
                      >
                        停写并验收
                      </Button>
                    )}
                    {summary.canApply && job.state === "review" && (
                      <Button
                        type="button"
                        disabled={busy}
                        onClick={() => setDecision({ job, action: "accept" })}
                      >
                        确认切换
                      </Button>
                    )}
                    <Button
                      type="button"
                      variant="outline"
                      disabled={busy}
                      onClick={() => setDecision({ job, action: "cancel" })}
                    >
                      取消并恢复
                    </Button>
                  </div>
                </>
              )}
              {decision?.job.id === job.id && (
                <div className="grid gap-2">
                  <p>
                    {decision.action === "accept"
                      ? "请确认旧来源已停写、核对结果一致。切换开放后只能前向修复。"
                      : decision.action === "review"
                        ? `本应用受管数据将暂停写入，最长 ${summary.limits.reviewMinutes} 分钟。`
                        : "将销毁未开放的候选数据并保留原数据。"}
                  </p>
                  <Input
                    aria-label="操作原因"
                    placeholder="填写核对结果或操作原因"
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    maxLength={140}
                  />
                  <Button
                    type="button"
                    disabled={busy || !reason.trim()}
                    onClick={() => void run(apply)}
                  >
                    确认操作
                  </Button>
                </div>
              )}
            </div>
          ))}
        </>
      )}
    </details>
  );
}
