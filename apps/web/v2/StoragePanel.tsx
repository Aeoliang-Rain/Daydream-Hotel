import {
  Button,
  Field,
  Input,
  Select,
  Spinner,
  makeStyles,
  tokens,
} from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import type { Entity, Settings } from "../../../platform/sdk/src/policy";
import { useDecision } from "./Decision";
import { bytes } from "./byteSize";
import { rpc } from "./connection";

const useStyles = makeStyles({
  root: {
    "& .fui-Input": {
      minHeight: "36px",
      maxWidth: "360px",
    },
    "& .fui-Input__input": {
      minHeight: "32px",
    },
    "& .fui-Select": {
      maxWidth: "360px",
    },
    "& .fui-Select__select": {
      minHeight: "36px",
    },
    "& .fui-Button": {
      minHeight: "36px",
      minWidth: "32px",
    },
    "& summary": {
      minHeight: "36px",
      display: "flex",
      width: "100%",
      alignItems: "center",
      gap: "8px",
      cursor: "pointer",
      listStyleType: "none",
      "&::-webkit-details-marker": {
        display: "none",
      },
    },
    "& summary:not([data-has-chevron])::before": {
      content: '""',
      width: "6px",
      height: "6px",
      flexShrink: 0,
      marginRight: "2px",
      borderRightWidth: "1.75px",
      borderRightStyle: "solid",
      borderRightColor: "currentColor",
      borderBottomWidth: "1.75px",
      borderBottomStyle: "solid",
      borderBottomColor: "currentColor",
      transform: "rotate(-45deg)",
      transitionProperty: "transform",
      transitionDuration: "140ms",
      transitionTimingFunction: "ease",
    },
    "& details[open] > summary:not([data-has-chevron])::before": {
      transform: "rotate(45deg)",
    },
  },
  capacityCard: {
    display: "flex",
    flexDirection: "column",
    gap: "10px",
    padding: "14px 16px",
    borderRadius: tokens.borderRadiusLarge,
    backgroundColor: tokens.colorNeutralBackground2,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
  },
  capacityHeader: {
    display: "flex",
    alignItems: "baseline",
    justifyContent: "space-between",
    gap: "12px",
    flexWrap: "wrap",
  },
  capacityBarSvg: {
    width: "100%",
    height: "12px",
    display: "block",
    borderRadius: tokens.borderRadiusCircular,
    overflow: "hidden",
    backgroundColor: tokens.colorNeutralBackground4,
  },
  segUsed: {
    fill: tokens.colorBrandBackground,
  },
  segUsedWarn: {
    fill: tokens.colorStatusWarningBackground3,
  },
  segUsedDanger: {
    fill: tokens.colorStatusDangerBackground3,
  },
  segReserved: {
    fill: tokens.colorPaletteMarigoldBackground3,
  },
  segReserve: {
    fill: tokens.colorNeutralStroke1,
  },
  segWritable: {
    fill: tokens.colorNeutralBackground4,
  },
  legend: {
    display: "flex",
    flexWrap: "wrap",
    gap: "10px 16px",
    fontSize: tokens.fontSizeBase200,
    color: tokens.colorNeutralForeground2,
  },
  legendItem: {
    display: "inline-flex",
    alignItems: "center",
    gap: "6px",
  },
  swatch: {
    width: "10px",
    height: "10px",
    borderRadius: tokens.borderRadiusCircular,
    display: "inline-block",
    flexShrink: 0,
  },
  swatchUsed: {
    backgroundColor: tokens.colorBrandBackground,
  },
  swatchUsedWarn: {
    backgroundColor: tokens.colorStatusWarningBackground3,
  },
  swatchUsedDanger: {
    backgroundColor: tokens.colorStatusDangerBackground3,
  },
  swatchReserved: {
    backgroundColor: tokens.colorPaletteMarigoldBackground3,
  },
  swatchReserve: {
    backgroundColor: tokens.colorNeutralStroke1,
  },
  swatchWritable: {
    backgroundColor: tokens.colorNeutralBackground4,
    border: `1px solid ${tokens.colorNeutralStroke1}`,
  },
});

const roleLabels: Record<string, string> = {
  owner: "当前所有者",
  uploader: "上传者",
  recipient: "关联使用者",
  any: "任一关系",
};

const formatDateTime = (d: Date) => d.toLocaleString("zh-CN", { hour12: false });

type Group = {
  room: string | null;
  state: string;
  references: number;
  pinned: number;
  held: number;
  largest: number;
  traveler: string;
  dream: string;
  kind: string;
  bytes: number;
  count: number;
};
type TableSize = { name: string; table: number; indexes: number };
type Usage = {
  thresholds: Thresholds | null;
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
  places: number;
  references: number;
  reclaimable: number;
  stagingOverlap: number;
  target: string | null;
  previewCache: {
    bytes: number;
    entries: number;
    maxBytes: number;
    generated?: number;
    hits?: number;
  };
  metrics: {
    database?: number;
    bytes: number | null;
    databaseHour?: string | null;
    metadata: number;
    historical: number;
    staged: number;
    reservedChunks: number;
    audit: number;
    source: number;
    packages: number;
    current: number;
    pressure: { phase: string; changed: string; pending: string | null } | null;
    recent: { at: string; actor: string | null; action: string; detail: Record<string, unknown> }[];
    trend: {
      at: string;
      free: number | null;
      logical: number;
      database: number;
      pressure: string;
    }[];
  };
  tables: TableSize[] | null;
};
const states: Record<string, string> = {
  live: "使用中",
  protected: "历史保护",
  upload: "上传中",
  expired: "已过期或取消",
  unreferenced: "无引用",
  unknown: "未知归属",
  all: "全部状态",
};
const phases: Record<string, string> = {
  warning: "容量预警",
  ready: "正常",
  critical: "已限写",
  expired: "过期上传",
  cache: "高清缓存",
  unreferenced: "孤立对象",
  limited: "需扩容",
  unknown: "容量未知",
  paused: "等待复核",
};
const noFilter = {
  traveler: "",
  dream: "",
  room: "",
  kind: "",
  from: "",
  to: "",
  min: "",
  max: "",
  state: "live",
  role: "owner",
};
const name = (people: Entity[], id: string) => people.find((p) => p.id === id)?.name ?? id;
function DatabaseTables({ initial }: { initial: TableSize[] | null }) {
  const [open, expand] = useState(false);
  const [tables, show] = useState(initial);
  const [failed, fail] = useState(false);
  useEffect(() => {
    if (!open || tables || failed) return;
    const cancel = new AbortController();
    rpc<TableSize[]>("storageTables", {}, cancel.signal)
      .then((sizes) => {
        if (!cancel.signal.aborted) show(sizes);
      })
      .catch(() => {
        if (!cancel.signal.aborted) fail(true);
      });
    return () => cancel.abort();
  }, [open, tables, failed]);
  return (
    <details onToggle={(e) => expand(e.currentTarget.open)}>
      <summary>数据库表与索引 · 全酒店</summary>
      <p>共用表按整表显示。表数据和索引分别计量。</p>
      {open && !tables && !failed && <Spinner label="正在统计表和索引大小" />}
      {failed && (
        <div role="alert">
          暂时无法读取数据表大小。
          <Button onClick={() => fail(false)}>重新读取</Button>
        </div>
      )}
      {tables?.map((t) => (
        <p key={t.name}>
          <strong>{t.name}</strong>　数据 {bytes(t.table)}　索引 {bytes(t.indexes)}
        </p>
      ))}
    </details>
  );
}

export function StoragePanel({
  policy,
  onPolicy,
}: { policy?: Settings; onPolicy?: (p: Settings) => void } = {}) {
  const styles = useStyles();
  const [view, set] = useState<Usage | null>(null);
  const [data, settings] = useState<Settings | undefined>(policy);
  const policyRef = useRef<Settings | undefined>(policy);
  useEffect(() => {
    if (policy) {
      policyRef.current = policy;
      settings(policy);
    }
  }, [policy]);
  const [filter, change] = useState(noFilter);
  const [draft, edit] = useState(noFilter);
  const invalid =
    (!!draft.room &&
      !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(draft.room)) ||
    (!!draft.from && !!draft.to && draft.from >= draft.to) ||
    (!!draft.min && !!draft.max && +draft.min > +draft.max) ||
    [draft.min, draft.max].some((x) => x && (!Number.isInteger(+x) || +x < 0 || +x > 2147483647));
  const { traveler, dream, kind } = filter;
  const person = (traveler: string) => change({ ...filter, traveler });
  const app = (dream: string) => change({ ...filter, dream });
  const format = (kind: string) => change({ ...filter, kind });
  const [error, fail] = useState(false);
  // Fast Refresh replays effects even when the filters are unchanged.
  // Only reuse a completed read for the exact same selection in this panel.
  // Explicit refresh and every new filter create a new selection object.
  const loaded = useRef<typeof filter | null>(null);
  useEffect(() => {
    if (loaded.current === filter) return;
    const cancel = new AbortController();
    fail(false);
    set(null);
    const cachedPolicy = policyRef.current;
    Promise.all([
      rpc<Usage>(
        "fileStorage",
        {
          includeTables: false,
          traveler: filter.traveler || null,
          dream: filter.dream || null,
          kind: filter.kind || null,
          room: filter.room || null,
          role: filter.role,
          state: filter.state,
          from: filter.from ? Date.parse(`${filter.from}T00:00:00`) / 1000 : null,
          to: filter.to ? Date.parse(`${filter.to}T00:00:00`) / 1000 : null,
          min: filter.min ? Number(filter.min) : null,
          max: filter.max ? Number(filter.max) : null,
        },
        cancel.signal,
      ),
      cachedPolicy ? Promise.resolve(cachedPolicy) : rpc<Settings>("sdkPolicy", {}, cancel.signal),
    ])
      .then(([v, p]) => {
        if (!cancel.signal.aborted) {
          loaded.current = filter;
          set(v);
          if (!cachedPolicy) {
            policyRef.current = p;
            settings(p);
            onPolicy?.(p);
          }
        }
      })
      .catch(() => {
        if (!cancel.signal.aborted) fail(true);
      });
    return () => cancel.abort();
  }, [filter, onPolicy]);
  const people = data?.people ?? [];
  const dreams = data?.dreams ?? [];
  const activeAdvancedFilters: string[] = [];
  if (filter.state !== noFilter.state)
    activeAdvancedFilters.push(states[filter.state] ?? filter.state);
  if (filter.role !== noFilter.role)
    activeAdvancedFilters.push(roleLabels[filter.role] ?? filter.role);
  if (filter.room) activeAdvancedFilters.push(`会话 ${filter.room}`);
  if (filter.from || filter.to)
    activeAdvancedFilters.push(`${filter.from || "不限"} 至 ${filter.to || "不限"}`);
  if (filter.min || filter.max)
    activeAdvancedFilters.push(`${filter.min || "0"}–${filter.max || "不限"} B`);
  return (
    <section className={`stack ${styles.root}`} aria-label="系统存储">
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
      {view?.thresholds && view.total !== null && (
        <Limits
          key={view.thresholds.target + view.thresholds.revision}
          current={view.thresholds}
          total={view.total}
          refresh={() => change({ ...filter })}
        />
      )}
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
      <details>
        <summary>
          按聊天、时间、大小和归属筛选
          {activeAdvancedFilters.length > 0 ? ` · ${activeAdvancedFilters.join(" · ")}` : ""}
        </summary>
        <div className="row">
          <Field label="会话编号">
            <Input
              value={draft.room}
              onChange={(_, d) => edit({ ...draft, room: d.value.trim() })}
            />
          </Field>
          <Field label="旅者与文件的关系">
            <Select value={draft.role} onChange={(_, d) => edit({ ...draft, role: d.value })}>
              <option value="owner">当前所有者</option>
              <option value="uploader">上传者</option>
              <option value="recipient">关联使用者</option>
              <option value="any">任一关系</option>
            </Select>
          </Field>
          <Field label="文件状态">
            <Select value={draft.state} onChange={(_, d) => edit({ ...draft, state: d.value })}>
              {Object.entries(states).map(([id, label]) => (
                <option key={id} value={id}>
                  {label}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="起始日期">
            <Input
              type="date"
              value={draft.from}
              onChange={(_, d) => edit({ ...draft, from: d.value })}
            />
          </Field>
          <Field label="结束日期（不含）">
            <Input
              type="date"
              value={draft.to}
              onChange={(_, d) => edit({ ...draft, to: d.value })}
            />
          </Field>
          <Field label="最小字节数">
            <Input
              type="number"
              min={0}
              value={draft.min}
              onChange={(_, d) => edit({ ...draft, min: d.value })}
            />
          </Field>
          <Field label="最大字节数">
            <Input
              type="number"
              min={0}
              value={draft.max}
              onChange={(_, d) => edit({ ...draft, max: d.value })}
            />
          </Field>
          <Button disabled={!!invalid} onClick={() => change({ ...draft, traveler, dream, kind })}>
            应用筛选
          </Button>
          <Button
            onClick={() => {
              change(noFilter);
              edit(noFilter);
            }}
          >
            清除全部筛选
          </Button>
        </div>
        {invalid && <p role="alert">请核对会话编号、时间和文件大小范围。</p>}
        <small>
          原件上传者为所有者，关联使用者按当前会话、共享文档和加密授权统计。仅读取归属信息。
        </small>
      </details>
      {error ? (
        <p role="alert">无法读取存储情况，请检查服务和管理权限。</p>
      ) : !view ? (
        <Spinner label="核对文件引用" />
      ) : (
        <>
          <div className="cards">
            {(
              [
                ["筛选文件", view.files.toLocaleString("zh-CN")],
                ["逻辑大小", bytes(view.logical)],
                ["原件去重后", bytes(view.physical)],
                ["基础缩略图", bytes(view.thumbnails)],
                ["业务引用", String(view.references)],
                ["预计可清理", bytes(view.reclaimable)],
              ] as const
            ).map(([label, value]) => (
              <div className="panel" key={label}>
                <small>{label}</small>
                <h3>{value}</h3>
              </div>
            ))}
          </div>
          {view.stagingOverlap > 0 && (
            <small>
              其中 {bytes(view.stagingOverlap)} 仍有上传暂存引用，已排除在可清理空间之外。
            </small>
          )}
          <small>
            显示 {view.groups.length} / {view.places}{" "}
            个组合，按逻辑大小降序。筛选只影响此处统计，容量与清理针对全酒店。
          </small>
          {view.groups.length === 0 ? (
            <p>当前范围内没有文件。</p>
          ) : (
            view.groups.map((g) => (
              <div className="panel" key={g.traveler + g.dream + g.kind + g.state + g.room}>
                <strong>
                  {name(people, g.traveler)} · {name(dreams, g.dream)}
                </strong>
                <p>
                  {g.kind} · {states[g.state]} · {g.count} 份 · {bytes(g.bytes)} · 最大{" "}
                  {bytes(g.largest)} · {g.references} 处引用
                </p>
                {g.room && (
                  <Button
                    onClick={() => {
                      edit({ ...draft, room: g.room ?? "" });
                      change({ ...filter, room: g.room ?? "" });
                    }}
                  >
                    会话 {g.room}
                  </Button>
                )}
                {g.pinned > 0 && (
                  <small>
                    由历史保护 {g.pinned} 份，锁定 {g.held} 份
                  </small>
                )}
              </div>
            ))
          )}
          <DatabaseTables initial={view.tables} />
          <Overview view={view} refresh={() => change({ ...filter })} />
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
  staged: number;
  candidates: {
    id: string;
    traveler: string;
    dream: string;
    bytes: number;
    estimated: number;
    shared: number;
    staged: number;
    quarantined: boolean;
    references: {
      file: string;
      part: number;
      kind: string;
      room: string | null;
      reason: string;
    }[];
  }[];
  protected: {
    file: string;
    point: string | null;
    bytes: number;
    captured: string | null;
    locked: boolean | null;
  }[];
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
            {plan.shared} 个对象 · 仍有上传暂存引用 {plan.staged} 个对象
          </p>
          <strong>
            预计可移除 {plan.objects} 个对象，共 {bytes(plan.estimated)}
          </strong>
          {plan.candidates.map((item) => (
            <details key={item.id} style={{ overflowWrap: "anywhere" }}>
              <summary>
                对象 {item.id.slice(0, 12)} · {bytes(item.bytes)} · 本批移除{" "}
                {item.references.length} 条引用 · 可回收 {bytes(item.estimated)}
              </summary>
              <p>对象编号 {item.id}</p>
              <p>
                旅者 {item.traveler} · 梦境 {item.dream}
              </p>
              {item.shared > 0 && <p>仍有 {item.shared} 条其他附件引用。</p>}
              {item.staged > 0 && <p>仍有 {item.staged} 条上传暂存引用。</p>}
              {item.quarantined && <p>已隔离，等待复核。</p>}
              <ul>
                {item.references.map((ref) => (
                  <li key={`${ref.file}/${ref.part}`}>
                    附件 {ref.file} · {ref.kind} ·{" "}
                    {ref.part === -1 ? "基础缩略图" : `分片 ${ref.part}`} ·{" "}
                    {states[ref.reason] ?? ref.reason}
                    {ref.room && ` · 会话 ${ref.room}`}
                  </li>
                ))}
              </ul>
            </details>
          ))}
          {plan.protected.length > 0 && (
            <>
              <h4>受保护的附件</h4>
              <small>按大小展示前 20 份，每份列出一个保留原因。可回收空间为零。</small>
              {plan.protected.map((x) => (
                <p key={x.file}>
                  附件 {x.file} · {bytes(x.bytes)} ·{" "}
                  {x.point && x.captured ? (
                    <>
                      {x.locked ? "锁定" : "自动"} · {formatDateTime(new Date(x.captured))} · 恢复点{" "}
                      {x.point}
                    </>
                  ) : (
                    "受保留规则保护"
                  )}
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
              {formatDateTime(new Date(e.at))} ·{" "}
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
type Thresholds = {
  revision: number;
  target: string;
  warning: number;
  reserve: number;
  minimum: number;
};
function Limits({
  current,
  total,
  refresh,
}: { current: Thresholds; total: number; refresh: () => void }) {
  const [warning, warn] = useState(String(current.warning));
  const [reserve, hold] = useState(String(current.reserve));
  const [minimum, protect] = useState(String(current.minimum));
  const [busy, wait] = useState(false);
  const [error, fail] = useState(false);
  const { ask, dialog } = useDecision();
  const valid =
    [warning, reserve, minimum].every((s) => /^\d+$/.test(s) && Number.isSafeInteger(Number(s))) &&
    +warning < 100 &&
    +reserve < +warning;
  const changed =
    +warning !== current.warning || +reserve !== current.reserve || +minimum !== current.minimum;
  const floor = Math.max(+minimum, Math.floor(total / 100) * +reserve);
  const mark = Math.max(floor, Math.floor(total / 100) * +warning);
  async function save() {
    if (!valid || !changed || busy) return;
    if (
      !(await ask(
        `将此卷的预警线设为 ${bytes(mark)}，写入保护线设为 ${bytes(floor)}。提交后生效，下一轮容量检查可能启动有序清理。`,
      ))
    )
      return;
    wait(true);
    fail(false);
    try {
      await rpc("setStorageThresholds", {
        ...current,
        warning: +warning,
        reserve: +reserve,
        minimum: +minimum,
      });
      refresh();
    } catch {
      fail(true);
    } finally {
      wait(false);
    }
  }
  return (
    <details>
      <summary>
        调整本地卷容量保护 · 当前预警 {current.warning}% · 保护 {current.reserve}% · 最少{" "}
        {bytes(current.minimum)}
      </summary>
      <p>
        只影响当前酒店的此存储目标。可用空间先扣除在途上传预留。生效的保护线取最低字节数和保护比例中的较大值。
      </p>
      <div className="row">
        <Field label="预警比例（%）">
          <Input
            disabled={busy}
            type="number"
            min={1}
            max={99}
            value={warning}
            onChange={(_, d) => warn(d.value)}
          />
        </Field>
        <Field label="保护比例（%）">
          <Input
            disabled={busy}
            type="number"
            min={0}
            max={98}
            value={reserve}
            onChange={(_, d) => hold(d.value)}
          />
        </Field>
        <Field label="最低可用字节数">
          <Input
            disabled={busy}
            type="number"
            min={0}
            value={minimum}
            onChange={(_, d) => protect(d.value)}
          />
        </Field>
        <Button disabled={busy || !valid || !changed} onClick={() => void save()}>
          保存容量设置
        </Button>
      </div>
      {valid ? (
        <p>
          生效预警线 {bytes(mark)} · 保护线 {bytes(floor)}
          {floor >= total && " · 当前设置将阻止新增文件"}
        </p>
      ) : (
        <p role="alert">请填写非负整数，预警比例需高于保护比例且小于 100%。</p>
      )}
      {error && <p role="alert">未确认保存。请核对权限和认证时效，刷新用量后查看最新设置。</p>}
      {dialog}
    </details>
  );
}

function Capacity({ view }: { view: Usage }) {
  const styles = useStyles();
  const {
    free,
    total,
    reserve,
    warning,
    reclamation: { reserved },
  } = view;
  const date = new Date(view.sampled * 1000);
  if (free === null || total === null || reserve === null || warning === null)
    return <small>采样于 {formatDateTime(date)}。容量未知时不依据使用量推算可用空间。</small>;
  const used = Math.max(0, total - free);
  const inFlight = Math.max(0, Math.min(reserved, free));
  const protectedReserve = Math.max(0, Math.min(reserve, Math.max(0, free - inFlight)));
  const writable = free - reserve - reserved;
  const writableShown = Math.max(0, writable);
  const safeTotal = Math.max(1, total);
  const scale = 1000;
  const usedW = Math.min(scale, Math.round((used / safeTotal) * scale));
  const inFlightW = Math.min(scale - usedW, Math.round((inFlight / safeTotal) * scale));
  const reserveW = Math.min(
    scale - usedW - inFlightW,
    Math.round((protectedReserve / safeTotal) * scale),
  );
  const writableW = Math.max(0, scale - usedW - inFlightW - reserveW);
  const usedPct = total > 0 ? ((used / safeTotal) * 100).toFixed(1) : "0.0";
  const isDanger = writable <= 0;
  const isWarning = !isDanger && free - reserved <= warning;
  const usedSegClass = isDanger
    ? styles.segUsedDanger
    : isWarning
      ? styles.segUsedWarn
      : styles.segUsed;
  const usedSwatchClass = isDanger
    ? styles.swatchUsedDanger
    : isWarning
      ? styles.swatchUsedWarn
      : styles.swatchUsed;

  return (
    <div className={styles.capacityCard} data-storage-capacity="true">
      <div className={styles.capacityHeader}>
        <strong>
          卷容量 {bytes(total)} · 已用 {usedPct}%
        </strong>
        <small>采样于 {formatDateTime(date)}</small>
      </div>
      <svg
        className={styles.capacityBarSvg}
        viewBox="0 0 1000 12"
        preserveAspectRatio="none"
        role="img"
        aria-label={`存储容量分布：已用 ${bytes(used)}（${usedPct}%），在途预留 ${bytes(inFlight)}，保护预留 ${bytes(protectedReserve)}，可写 ${bytes(writableShown)}`}
      >
        {usedW > 0 && (
          <rect
            data-segment="used"
            x={0}
            y={0}
            width={usedW}
            height={12}
            className={usedSegClass}
          />
        )}
        {inFlightW > 0 && (
          <rect
            data-segment="reserved"
            x={usedW}
            y={0}
            width={inFlightW}
            height={12}
            className={styles.segReserved}
          />
        )}
        {reserveW > 0 && (
          <rect
            data-segment="reserve"
            x={usedW + inFlightW}
            y={0}
            width={reserveW}
            height={12}
            className={styles.segReserve}
          />
        )}
        {writableW > 0 && (
          <rect
            data-segment="writable"
            x={usedW + inFlightW + reserveW}
            y={0}
            width={writableW}
            height={12}
            className={styles.segWritable}
          />
        )}
      </svg>
      <div className={styles.legend}>
        <span className={styles.legendItem}>
          <span className={`${styles.swatch} ${usedSwatchClass}`} aria-hidden />
          已用 {bytes(used)}
        </span>
        {inFlight > 0 && (
          <span className={styles.legendItem}>
            <span className={`${styles.swatch} ${styles.swatchReserved}`} aria-hidden />
            在途预留 {bytes(inFlight)}
          </span>
        )}
        <span className={styles.legendItem}>
          <span className={`${styles.swatch} ${styles.swatchReserve}`} aria-hidden />
          保护预留 {bytes(protectedReserve)}
        </span>
        <span className={styles.legendItem}>
          <span className={`${styles.swatch} ${styles.swatchWritable}`} aria-hidden />
          可写 {bytes(writableShown)}
        </span>
        <span className={styles.legendItem}>预警线 {bytes(warning)}</span>
      </div>
      {writable <= 0 ? (
        <p role="alert">
          可写空间不足。请清理可回收内容或扩容。需增加至少 {bytes(1 - writable)} 才能超过保护线。
        </p>
      ) : (
        free - reserved <= warning && (
          <output>可用空间低于预警线。请检查上传预留和历史数据。</output>
        )
      )}
    </div>
  );
}

const actions: Record<string, string> = {
  automaticCleanup: "自动回收",
  checkpoint: "新建保护点",
  setStorageThresholds: "调整容量保护",
  cleanupPaused: "暂停回收",
  storageRecovered: "水位恢复",
  cleanStorage: "提交清理",
  resumeCleanup: "重新复核",
  purgePreview: "清空预览",
  prunePoints: "合并恢复点",
  compactVersions: "合并版本",
  restore: "执行回档",
  verifyPoint: "校验恢复点",
  verifyPointQueued: "入队恢复点校验",
  cancelVerifyPoint: "取消恢复点校验",
  setRecoveryDelegate: "回档委派",
  setPointLock: "调整锁定",
  removedChunk: "删除无引用分块",
  removalDeferred: "暂缓删除",
};
function verificationSummary({ action, detail }: Usage["metrics"]["recent"][number]) {
  if (!["verifyPointQueued", "cancelVerifyPoint", "verifyPoint"].includes(action)) return;
  const { point, jobId, status, valid, checked, repairs, problem } = detail;
  const fields: string[] = [];
  if (typeof point === "string" && point) fields.push(`恢复点 ${point}`);
  if (typeof jobId === "string" && jobId) fields.push(`任务号 ${jobId}`);
  // Queue and cancellation receipts also carry valid=false. Only verification
  // results establish validity, and older results may have no task identifier.
  if (action === "verifyPointQueued" && status === "queued") fields.push("已入队");
  if (action === "cancelVerifyPoint" && status === "cancelled") fields.push("已取消");
  if (action === "verifyPoint" && typeof valid === "boolean")
    fields.push(valid ? "校验通过" : "校验未通过");
  if (typeof checked === "number" && Number.isSafeInteger(checked) && checked >= 0)
    fields.push(`已核对 ${checked} 项`);
  if (typeof repairs === "number" && Number.isSafeInteger(repairs) && repairs >= 0)
    fields.push(`已修复 ${repairs} 项`);
  if (typeof problem === "string" && problem) fields.push(problem);
  return fields.join(" · ");
}

function Overview({ view, refresh }: { view: Usage; refresh: () => void }) {
  const { metrics: m, previewCache: cache } = view;
  const [message, tell] = useState("");
  const [busy, wait] = useState(false);
  const { ask, dialog } = useDecision();
  const action = async (cmd: "purgePreview" | "resumeCleanup") => {
    if (
      !(await ask(
        cmd === "purgePreview"
          ? "清空酒店服务的高清预览内存缓存？下次查看时会按需生成。"
          : "已核对释放量和存储目标，允许再次按当前水位复核清理？",
      ))
    )
      return;
    wait(true);
    try {
      await rpc(cmd);
      refresh();
    } catch {
      tell("操作未确认，请核对后台审计、连接和认证时间。");
    } finally {
      wait(false);
    }
  };
  return (
    <div className="stack">
      {dialog}
      <h3>全酒店用量与回收</h3>
      <p>
        目标 {view.target || "尚未配置"} ·{" "}
        {m.pressure ? phases[m.pressure.phase] : "当前无自动回收任务"}
      </p>
      <div className="cards">
        {Object.entries({
          业务数据库: m.bytes,
          记录及附件计费: m.current,
          非现用历史内容: m.historical,
          备份与版本索引: m.metadata,
          上传中的分片: m.staged,
          暂存对象去重后: m.reservedChunks,
          构建源码: m.source,
          已登记版本: m.packages,
          操作审计: m.audit,
          高清预览内存: cache.bytes,
        }).map(([label, size]) => (
          <div className="panel" key={label}>
            <small>{label}</small>
            <h3>{size == null ? "暂无采样" : bytes(size)}</h3>
            {label === "业务数据库" && m.databaseHour && (
              <small>每小时采样 · {formatDateTime(new Date(m.databaseHour))} 所在时段</small>
            )}
          </div>
        ))}
      </div>
      <small>
        整库用量按小时采样，分项按本次查询统计，时间可能不同。身份服务、独立仓库、异机备份和系统其他用量尚无独立计量。高清预览只占内存，基础缩略图与原件一起保留。
      </small>
      <small>
        已缓存 {cache.entries} 份高清预览，上限 {bytes(cache.maxBytes)}。
        {cache.generated != null && cache.hits != null && (
          <>
            本次服务启动后生成 {cache.generated} 次，复用 {cache.hits} 次。
          </>
        )}
        存储空间紧张时暂停缓存新预览，达到保留水位时只返回基础缩略图。
      </small>
      <div className="row">
        <Button disabled={busy || !cache.entries} onClick={() => void action("purgePreview")}>
          清空高清预览缓存
        </Button>
        {m.pressure?.phase === "paused" && (
          <Button disabled={busy} onClick={() => void action("resumeCleanup")}>
            复核后恢复自动清理
          </Button>
        )}
      </div>
      <output>{message}</output>
      <details>
        <summary>每小时用量 · 近 7 天</summary>
        {!m.trend.length && <p>暂无采样。</p>}
        {m.trend.map((p) => (
          <p key={p.at}>
            {formatDateTime(new Date(p.at))} · {phases[p.pressure]} · 剩余{" "}
            {p.free == null ? "未知" : bytes(p.free)} · 计费 {bytes(p.logical)} · 数据库{" "}
            {bytes(p.database)}
          </p>
        ))}
      </details>
      <details>
        <summary>最近的存储操作 · 最多 30 条</summary>
        {m.recent.map((e, i) => {
          const verification = verificationSummary(e);
          const actor = e.actor || (verification === undefined ? "系统" : null);
          return (
            <div key={e.at + String(i)} className="panel">
              <strong>{actions[e.action] || e.action}</strong> · {formatDateTime(new Date(e.at))}
              {actor && ` · ${actor}`}
              {verification !== undefined ? (
                <p style={{ overflowWrap: "anywhere" }}>{verification}</p>
              ) : (
                <p>
                  {e.detail.point && typeof e.detail.point === "string" ? e.detail.point : null}
                  {typeof e.detail.phase === "string" && phases[e.detail.phase]}
                  {typeof e.detail.bytes === "number" && bytes(e.detail.bytes)}
                  {typeof e.detail.count === "number" && ` · ${e.detail.count} 项`}
                  {typeof e.detail.problem === "string" && e.detail.problem}
                </p>
              )}
            </div>
          );
        })}
      </details>
    </div>
  );
}
