import { Button, Field, Select, Spinner } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import type { Entity, Settings } from "../../../platform/sdk/src/policy";
import { rpc } from "./connection";

type Group = { traveler: string; dream: string; kind: string; bytes: number; count: number };
type Usage = {
  backend: "offline" | "local" | "s3";
  available: boolean;
  free: number | null;
  reserve: number | null;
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
        </>
      )}
    </section>
  );
}
