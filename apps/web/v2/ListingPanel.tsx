import { Button, Field, Input, Textarea } from "@fluentui/react-components";
import { useCallback, useEffect, useRef, useState } from "react";
import { scaledListingImage } from "./ListingPanelImage";
import { rpc } from "./connection";
import "./listing.css";
type Run = (fn: () => Promise<unknown>) => void;
type Shot = { src: string; alt: string };
type Page = {
  title: string;
  summary: string;
  creator: string;
  category: string;
  group: string;
  description: string;
  revision: number;
  unlisted: boolean;
  images: Shot[];
  icon: string;
};
type Ticket = {
  id: string;
  title: string;
  kind: "dream" | "review" | "appeal";
  created: string;
  decision: "dismiss" | "hide" | "restore" | null;
  resolution?: string;
  resolved?: string;
  reason?: string;
  body?: string;
  review?: string | null;
  hidden?: boolean | null;
  canAct?: boolean;
};
function Picker({
  icon = false,
  pick,
  disabled,
}: { icon?: boolean; pick: (file: File, icon: boolean) => void; disabled: boolean }) {
  return (
    <Field label={icon ? "梦境图标" : "添加截图"}>
      {(control) => (
        <input
          {...control}
          type="file"
          accept="image/png,image/jpeg,image/webp"
          disabled={disabled}
          onChange={(e) => {
            const file = e.currentTarget.files?.[0];
            e.currentTarget.value = "";
            if (file) pick(file, icon);
          }}
        />
      )}
    </Field>
  );
}
const fields = [
  ["title", "梦境名称", 90],
  ["creator", "造梦者署名", 100],
  ["summary", "卡片简介", 500],
  ["category", "类型", 48],
  ["group", "类型分组（选填）", 60],
  ["description", "梦境介绍", 12000],
] as const;
export function ListingPanel({
  dream,
  run,
  refresh,
}: { dream: string; run: Run; refresh: () => Promise<void> }) {
  const [open, expand] = useState(false);
  const [page, edit] = useState<Page>();
  const [notice, say] = useState("");
  const [busy, wait] = useState(false);
  const [reason, explain] = useState("");
  const [decoding, processing] = useState(false);
  const imageJob = useRef<AbortController | null>(null);
  useEffect(
    () => () => {
      imageJob.current?.abort();
      imageJob.current = null;
    },
    [],
  );
  function pick(file: File, icon: boolean) {
    if (imageJob.current || busy) return;
    const job = new AbortController();
    imageJob.current = job;
    processing(true);
    say("");
    run(async () => {
      try {
        const src = await scaledListingImage(file, icon, job.signal);
        if (!job.signal.aborted) {
          edit((current) => {
            if (!current) return current;
            if (icon) return { ...current, icon: src };
            return { ...current, images: [...current.images, { src, alt: "" }] };
          });
        }
      } catch (error) {
        if (!job.signal.aborted) throw error;
      } finally {
        if (imageJob.current === job) {
          imageJob.current = null;
          processing(false);
        }
      }
    });
  }
  const load = useCallback(async () => {
    const info = await rpc<Partial<Page>>("editListing", { dream });
    edit({
      title: "",
      creator: "",
      description: "",
      summary: "",
      category: "",
      group: "",
      icon: "",
      images: [],
      revision: 0,
      unlisted: false,
      ...info,
    });
  }, [dream]);
  useEffect(() => {
    if (open && !page) run(load);
  }, [load, run, open, page]);
  const apply = (change: Partial<Page>) => {
    say("");
    edit((p) => (p ? { ...p, ...change } : p));
  };
  const large = page && new TextEncoder().encode(JSON.stringify(page)).length > 920000;
  return (
    <section className="panel stack">
      <Button
        aria-expanded={open}
        onClick={() => {
          if (open) imageJob.current?.abort();
          expand(!open);
        }}
      >
        维护大厅详情
      </Button>
      {open && !page && (
        <Button disabled={busy} onClick={() => run(load)}>
          重新读取
        </Button>
      )}
      {open && page && (
        <>
          <h3>大厅展示</h3>
          {page.unlisted && (
            <div className="stack">
              <p>展示已暂停。修改说明后可向酒店提交申诉。</p>
              <Field label="申诉理由">
                <Textarea value={reason} maxLength={750} onChange={(_, d) => explain(d.value)} />
              </Field>
              <Button
                disabled={busy || !reason.trim()}
                onClick={() =>
                  run(async () => {
                    await rpc("report", { kind: "appeal", dream, reason });
                    explain("");
                    say("申诉已提交，可在设置中查看处理结果。");
                  })
                }
              >
                提交申诉
              </Button>
            </div>
          )}
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              if (large || busy || imageJob.current) return;
              wait(true);
              run(async () => {
                try {
                  const res = await rpc<{ revision: number }>("saveListing", { ...page, dream });
                  edit({ ...page, revision: res.revision });
                  say("已保存展示资料。");
                  await refresh();
                } finally {
                  wait(false);
                }
              });
            }}
          >
            {fields.map(([k, title, max]) => {
              const invalid = new TextEncoder().encode(page[k]).length > max;
              return (
                <Field
                  key={k}
                  label={title}
                  required={k !== "group"}
                  validationMessage={invalid ? "内容过长，请缩短后再保存。" : undefined}
                >
                  {max >= 500 ? (
                    <Textarea
                      disabled={busy}
                      rows={max >= 12000 ? 5 : 2}
                      value={page[k]}
                      onChange={(_, d) => apply({ [k]: d.value })}
                    />
                  ) : (
                    <Input
                      disabled={busy}
                      value={page[k]}
                      onChange={(_, d) => apply({ [k]: d.value })}
                    />
                  )}
                </Field>
              );
            })}
            <small>
              请按梦境实际的数据用途填写隐私说明和协议。保存会更新已上架梦境的公开资料。
            </small>
            <Picker icon pick={pick} disabled={busy || decoding} />
            {page.icon && (
              <div className="row">
                <img width="52" height="52" alt="当前图标" src={page.icon} />
                <Button disabled={busy} onClick={() => apply({ icon: "" })}>
                  移除图标
                </Button>
              </div>
            )}
            <Picker pick={pick} disabled={busy || decoding || page.images.length >= 6} />
            {decoding && (
              <Button type="button" onClick={() => imageJob.current?.abort()}>
                取消图片处理
              </Button>
            )}
            <small>
              最多六张截图。支持 PNG、JPEG、WebP，每张原图不超过 6 MiB，长边最多 8192
              像素，总像素最多 16,777,216。
            </small>
            <div className="listingShots">
              {page.images.map(({ src, alt }, i) => (
                <div key={src.slice(-96) + String(i)} className="stack">
                  <img src={src} alt={alt || "待填写说明"} />
                  <Field required label={`截图 ${i + 1} 的说明`}>
                    <Input
                      value={alt}
                      maxLength={96}
                      disabled={busy}
                      onChange={(_, d) =>
                        apply({
                          images: page.images.map((v, n) => (n === i ? { src, alt: d.value } : v)),
                        })
                      }
                    />
                  </Field>
                  <Button
                    disabled={busy}
                    onClick={() => apply({ images: page.images.filter((_, n) => n !== i) })}
                  >
                    移除这张截图
                  </Button>
                </div>
              ))}
            </div>
            {large && <p role="alert">资料体积过大，请压缩或移除部分截图。</p>}
            <div className="row">
              <Button
                type="submit"
                appearance="primary"
                disabled={
                  busy ||
                  decoding ||
                  !!large ||
                  page.images.some((s) => !s.alt.trim()) ||
                  fields.some(
                    ([k, , max]) =>
                      (k !== "group" && !page[k].trim()) ||
                      new TextEncoder().encode(page[k]).length > max,
                  )
                }
              >
                保存展示资料
              </Button>
              <Button
                disabled={busy || decoding}
                onClick={() =>
                  run(async () => {
                    await load();
                    say("已重新读取。");
                  })
                }
              >
                放弃修改并重新读取
              </Button>
            </div>
          </form>
          <output>{notice}</output>
        </>
      )}
    </section>
  );
}

function caseLabel(ticket: Ticket) {
  if (ticket.kind === "dream") return "梦境举报";
  if (ticket.kind === "review") return "评价举报";
  // The sender's history has no snapshot of the original visibility.
  if (!ticket.canAct || ticket.hidden == null) return "反馈或申诉";
  if (ticket.hidden) return ticket.review ? "评价申诉" : "梦境申诉";
  return ticket.review ? "评价反馈" : "梦境反馈";
}

export function Reports({ admin = false, run }: { admin?: boolean; run: Run }) {
  const [rows, list] = useState<Ticket[]>();
  const [open, expand] = useState(!admin);
  const [explanations, write] = useState<Record<string, string>>({});
  const [busy, wait] = useState(false);
  const serial = useRef(0);
  const [notice, say] = useState("");
  const refresh = useCallback(async () => {
    const version = ++serial.current;
    const result = await rpc<Ticket[]>(admin ? "listingReports" : "myReports");
    if (version === serial.current) list(result);
  }, [admin]);
  useEffect(() => {
    if (!open) return;
    const reload = () => run(refresh);
    reload();
    if (!admin) window.addEventListener("focus", reload);
    return () => {
      ++serial.current;
      window.removeEventListener("focus", reload);
    };
  }, [admin, refresh, run, open]);
  const resolve = (id: string, decision: string) => {
    say("");
    wait(true);
    run(async () => {
      try {
        await rpc("moderateListing", { id, decision, resolution: (explanations[id] ?? "").trim() });
        // A closed case must stay closed even when refreshing the queue fails.
        ++serial.current;
        list((current) => current?.filter((row) => row.id !== id));
        write((current) => {
          const next = { ...current };
          delete next[id];
          return next;
        });
        say("已结案，处理说明已记录。");
        await refresh();
      } finally {
        wait(false);
      }
    });
  };
  return (
    <section className="panel stack">
      {admin ? (
        <Button aria-expanded={open} onClick={() => expand(!open)}>
          大厅举报与申诉
        </Button>
      ) : (
        <h2>我的举报与申诉</h2>
      )}
      {open && (
        <>
          <div className="row">
            <Button onClick={() => run(refresh)} disabled={busy}>
              刷新处理记录
            </Button>
            {notice && <output>{notice}</output>}
            {rows?.length === 0 && <p>{admin ? "暂无待处理事项。" : "还没有提交记录。"}</p>}
          </div>
          {rows?.map((r) => {
            const appeal = r.kind === "appeal";
            const reason = explanations[r.id] ?? "";
            const disabled = busy || !reason.trim();
            return (
              <article className="stack panel listingCase" key={r.id}>
                <h3>
                  {r.title} · {caseLabel(r)}
                </h3>
                <small>{new Date(r.created).toLocaleString("zh-CN", { hour12: false })}</small>
                {admin ? (
                  <>
                    <p>{r.reason}</p>
                    {r.canAct ? (
                      <blockquote>{r.body}</blockquote>
                    ) : (
                      <p>相关内容已修改或删除。请说明原因并结案。</p>
                    )}
                    <Field label="处理说明（提交人可见）" required>
                      <Textarea
                        disabled={busy}
                        value={reason}
                        maxLength={360}
                        onChange={(_, d) => write({ ...explanations, [r.id]: d.value })}
                      />
                    </Field>
                    <div className="row">
                      {r.canAct && r.hidden === appeal && (
                        <Button
                          disabled={disabled}
                          onClick={() => resolve(r.id, appeal ? "restore" : "hide")}
                        >
                          {appeal ? "恢复展示" : "隐藏展示"}
                        </Button>
                      )}
                      <Button disabled={disabled} onClick={() => resolve(r.id, "dismiss")}>
                        维持现状并结案
                      </Button>
                    </div>
                  </>
                ) : (
                  <>
                    <strong>
                      {r.decision
                        ? { hide: "已隐藏", restore: "已恢复", dismiss: "已结案" }[r.decision]
                        : "待处理"}
                    </strong>
                    {r.resolution && <p>{r.resolution}</p>}
                  </>
                )}
              </article>
            );
          })}
        </>
      )}
    </section>
  );
}
