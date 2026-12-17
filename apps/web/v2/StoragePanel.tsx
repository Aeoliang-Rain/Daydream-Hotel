import { Button, Field, Select, Spinner } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import type { Entity, Settings } from "../../../platform/sdk/src/policy";
import { useDecision } from "./Decision";
import { rpc } from "./connection";

type Group = { traveler: string; dream: string; kind: string; bytes: number; count: number };
type Usage = {
  reclamation: CleanupReport;
  backend: "offline" | "local" | "s3";
  available: boolean;
  free: number | null;
  reserve: number | null;
  warning: number | null;
  total: number | null;
  sampled: number;
  files: number;
  logical: number;
  physical: number;
  thumbnails: number;
  groups: Group[];
  tables: { name: string; table: number; indexes: number }[];
};
export function bytes(n: number) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    i++;
    v /= 1024;
  }
  return `${v.toLocaleString("zh-CN", { maximumFractionDigits: 2 })} ${units[i]}`;
}
const name = (people: Entity[], id: string) => people.find((p) => p.id === id)?.name ?? id;
export function StoragePanel() {
  const [view, set] = useState<Usage | null>(null);
  const [data, settings] = useState<Settings>();
  const [filter, change] = useState({ traveler: "", dream: "", kind: "" });
  const { traveler, dream, kind } = filter;
  const person = (traveler: string) => change({ ...filter, traveler });
  const app = (dream: string) => change({ ...filter, dream });
  const format = (kind: string) => change({ ...filter, kind });
  const [error, fail] = useState(false);
  useEffect(() => {
    const cancel = new AbortController();
    fail(false);
    set(null);
    Promise.all([
      rpc<Usage>(
        "fileStorage",
        {
          traveler: filter.traveler || null,
          dream: filter.dream || null,
          kind: filter.kind || null,
        },
        cancel.signal,
      ),
      rpc<Settings>("sdkPolicy", {}, cancel.signal),
    ])
      .then(([v, p]) => {
        if (!cancel.signal.aborted) {
          set(v);
          settings(p);
        }
      })
      .catch(() => {
        if (!cancel.signal.aborted) fail(true);
      });
    return () => cancel.abort();
  }, [filter]);
  const people = data?.people ?? [];
  const dreams = data?.dreams ?? [];
  return (
    <section className="stack" aria-label="系统存储">
      <div className="row">
        <h2>系统存储</h2>
        <Button onClick={() => change({ ...filter })}>刷新用量</Button>
      </div>
      {view && (
        <p>
          {view.backend === "s3"
            ? "S3 对象存储"
            : view.backend === "local"
              ? "本地文件系统"
              : "未配置持久卷"}{" "}
          ·{" "}
          {!view.available
            ? "文件存储不可用"
            : view.free === null
              ? "总容量未知"
              : `剩余 ${bytes(view.free)}，预留 ${bytes(view.reserve ?? 0)}`}
        </p>
      )}
      {view && <Capacity view={view} />}
      <div className="row">
        <Field label="旅者">
          <Select value={traveler} onChange={(_, d) => person(d.value)}>
            <option value="">所有旅者</option>
            {people.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} · {p.id.slice(0, 8)}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="梦境">
          <Select value={dream} onChange={(_, d) => app(d.value)}>
            <option value="">所有梦境</option>
            {dreams.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} · {p.id.slice(0, 8)}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="文件类型">
          <Select value={kind} onChange={(_, d) => format(d.value)}>
            <option value="">所有类型</option>
            {[
              "image/png",
              "image/jpeg",
              "image/webp",
              "application/pdf",
              "text/plain",
              "application/ciphertext",
              "application/octet-stream",
            ].map((k) => (
              <option key={k}>{k}</option>
            ))}
          </Select>
        </Field>
      </div>
      {error ? (
        <p role="alert">无法读取存储情况，请检查服务和管理权限。</p>
      ) : !view ? (
        <Spinner label="核对文件引用" />
      ) : (
        <>
          <div className="cards">
            {(
              [
                ["当前文件", view.files.toLocaleString()],
                ["计入额度", bytes(view.logical)],
                ["原件去重后", bytes(view.physical)],
                ["基础缩略图", bytes(view.thumbnails)],
              ] as const
            ).map(([label, value]) => (
              <div className="panel" key={label}>
                <small>{label}</small>
                <h3>{value}</h3>
              </div>
            ))}
          </div>
          <small>
            统计当前可见附件。历史版本、待上传分片和磁盘冗余另计。仅显示用量最大的 500 个组合。
          </small>
          {view.groups.length === 0 ? (
            <p>当前范围内没有文件。</p>
          ) : (
            view.groups.map((g) => (
              <div className="panel" key={g.traveler + g.dream + g.kind}>
                <strong>
                  {name(people, g.traveler)} · {name(dreams, g.dream)}
                </strong>
                <p>
                  {g.kind} · {g.count} 份 · {bytes(g.bytes)}
                </p>
              </div>
            ))
          )}
          <details>
            <summary>数据库表与索引 · 全酒店</summary>
            <p>共用表按整表显示。表数据和索引分别计量。</p>
            {view.tables.map((t) => (
              <p key={t.name}>
                <strong>{t.name}</strong>　数据 {bytes(t.table)}　索引 {bytes(t.indexes)}
              </p>
            ))}
          </details>
          <Cleanup
            report={view.reclamation}
            available={view.available}
            refresh={() => change({ ...filter })}
          />
        </>
      )}
    </section>
  );
}
type CleanupReport = {
  redundancy: number;
  quarantined: number;
  reserved: number;
  pending: number;
  problems: number;
  recent: {
    action: string;
    at: string;
    batch: string;
    actor: string;
    bytes?: number;
    estimated?: number;
    problem?: string;
  }[];
};
type CleanupPlan = {
  plan: string;
  estimated: number;
  shared: number;
  expired: number;
  references: number;
  objects: number;
  protected: { file: string; point: string; bytes: number; captured: string; locked: boolean }[];
};
function Cleanup({
  report,
  refresh,
  available,
}: { report: CleanupReport; refresh: () => void; available: boolean }) {
  const [plan, setPlan] = useState<CleanupPlan>();
  const [busy, setBusy] = useState(false);
  const [message, tell] = useState("");
  const { ask, dialog } = useDecision();
  async function inspect() {
    setBusy(true);
    setPlan(undefined);
    tell("");
    try {
      setPlan(await rpc<CleanupPlan>("reviewCleanup"));
    } catch {
      tell("预览失败。请检查存储连接和管理权限。");
    } finally {
      setBusy(false);
    }
  }
  async function execute(p: CleanupPlan) {
    if (
      !(await ask(
        `将从全酒店移除 ${p.references} 条无效分片引用，预计可清理 ${bytes(p.estimated)}。已保留的恢复点与在用文件不受影响。请在预览后两分钟内确认。`,
      ))
    )
      return;
    setBusy(true);
    setPlan(undefined);
    try {
      const result = await rpc<{
        batch: string;
        worker: {
          failed?: number;
          removedBytes?: number;
          freeChange?: number | null;
          pending?: boolean;
        };
      }>("cleanStorage", { confirm: p.plan });
      const w = result.worker;
      const delta = w.freeChange;
      const impact =
        delta == null
          ? "实际可用空间变化待核实。"
          : `本轮卷可用空间${delta >= 0 ? "增加" : "减少"} ${bytes(Math.abs(delta))}，包括同期其他读写。`;
      tell(
        `已提交批次 ${result.batch}。${w.pending ? "等待后台处理。" : `本轮队列已移除 ${bytes(w.removedBytes ?? 0)} 对象。${impact}`}${w.failed ? "有对象待复核，请查看下方记录。" : ""}`,
      );
    } catch (e) {
      const code = e instanceof Error ? e.message : "";
      tell(
        code === "CLEANUP_REVIEW_REQUIRED"
          ? "清理范围已变化或预览已过期，请重新预览。"
          : code === "REAUTH_REQUIRED"
            ? "需要最近两分钟内的认证，请重新登录。"
            : "未能确认结果。请先检查清理记录。",
      );
    } finally {
      setBusy(false);
      refresh();
    }
  }
  return (
    <section className="stack panel" aria-label="全酒店清理">
      {dialog}
      <h3>全酒店清理</h3>
      <p>
        上传预留 {bytes(report.reserved)} · 待处理 {bytes(report.pending)} · 需复核{" "}
        {report.problems} 项
      </p>
      <p>
        附件校验冗余 {bytes(report.redundancy)} · 已隔离 {report.quarantined} 项
      </p>
      <small>校验数据计入数据库用量。发现损坏时请先在恢复点中校验与修复。</small>
      <small>
        清理范围覆盖整间酒店，不受上方文件筛选影响。每批最多处理 128
        条引用，先清理已过期或取消的上传。
      </small>
      <Button disabled={busy || !available} onClick={inspect}>
        预览可清理空间
      </Button>
      {plan && (
        <>
          <p>
            过期或取消 {plan.expired} 条 · 历史无引用 {plan.references - plan.expired} 条 · 仍共享{" "}
            {plan.shared} 个对象
          </p>
          <strong>
            预计可移除 {plan.objects} 个对象，共 {bytes(plan.estimated)}
          </strong>
          {plan.protected.length > 0 && (
            <>
              <h4>恢复点正在保护的附件</h4>
              <small>按大小展示前 20 份，每份列出一个保留原因。可回收空间为零。</small>
              {plan.protected.map((x) => (
                <p key={x.file}>
                  附件 {x.file.slice(0, 8)} · {bytes(x.bytes)} · {x.locked ? "锁定" : "自动"} ·{" "}
                  {new Date(x.captured).toLocaleString()} · 恢复点 {x.point}
                </p>
              ))}
            </>
          )}
          {plan.references > 0 ? (
            <Button disabled={busy} onClick={() => execute(plan)}>
              复核并清理本批
            </Button>
          ) : (
            <p>本次没有可移除的引用。</p>
          )}
        </>
      )}
      <output aria-live="polite">{message}</output>
      {report.recent.length > 0 && (
        <details>
          <summary>最近清理记录</summary>
          {report.recent.map((e, i) => (
            <p key={e.at + e.batch + String(i)}>
              {new Date(e.at).toLocaleString()} ·{" "}
              {e.action === "cleanStorage"
                ? "提交清理"
                : e.action === "removedChunk"
                  ? "已移除对象"
                  : "待复核"}{" "}
              · {bytes(e.bytes ?? e.estimated ?? 0)} {e.problem} · 批次 {e.batch} · 操作者 {e.actor}
            </p>
          ))}
        </details>
      )}
    </section>
  );
}
function Capacity({ view }: { view: Usage }) {
  const {
    free,
    total,
    reserve,
    warning,
    reclamation: { reserved },
  } = view;
  const date = new Date(view.sampled * 1000);
  if (free === null || total === null || reserve === null || warning === null)
    return <small>采样于 {date.toLocaleString()}。容量未知时不依据使用量推算可用空间。</small>;
  const writable = free - reserve - reserved;
  return (
    <div className="stack">
      <small>
        采样于 {date.toLocaleString()} · 卷容量 {bytes(total)} · 已用{" "}
        {bytes(Math.max(0, total - free))} · 预警线 {bytes(warning)} · 扣除预留和在途后可写{" "}
        {bytes(Math.max(0, writable))}
      </small>
      {writable <= 0 ? (
        <p role="alert">
          可写空间不足。请清理可回收内容或扩容。需增加至少 {bytes(1 - writable)} 才能超过保护线。
        </p>
      ) : (
        free - reserved < warning && <output>可用空间低于预警线。请检查上传预留和历史数据。</output>
      )}
    </div>
  );
}
