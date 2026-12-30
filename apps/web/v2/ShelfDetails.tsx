import { Button, Field, Select, Textarea } from "@fluentui/react-components";
import { ArrowClockwiseRegular, CopyRegular, FlagRegular, StarFilled } from "@fluentui/react-icons";
import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import { client } from "../../../platform/sdk/src/client";
import { useDecision } from "./Decision";
import { MemberSettings } from "./MemberSettings";
import { type Dream, Icon, Landscape, raster } from "./ShelfArtwork";
import { labels, requirements } from "./ShelfCompatibility";
import { native, rpc } from "./connection";
import type { Launcher } from "./launch";
import { Permission } from "./runtime";

type Run = (f: () => Promise<unknown>) => void;
type Review = Awaited<ReturnType<typeof api.reviews>>[number];
type Page = {
  creator?: string;
  description?: string;
  images?: { src: string; alt: string }[];
  reviewTools?: boolean;
};
type Report = { kind: "dream" | "review" | "appeal"; review?: string };
const api = client(rpc);
export const dayText = (date?: string) => {
  if (!date || !Number.isFinite(Date.parse(date))) return "";
  return new Intl.DateTimeFormat("zh-CN", {
    year: "numeric",
    month: "short",
    day: "numeric",
    timeZone: "UTC",
  }).format(new Date(date));
};

function Gallery({ page }: { page: Page }) {
  const [failed, missing] = useState<number[]>([]);
  const photos = page.images?.slice(0, 6);
  if (!photos?.some((p, i) => raster(p.src) && !failed.includes(i))) return null;
  return (
    <section className="shelfSection">
      <h2>梦境预览</h2>
      <div className="shelfGallery">
        {photos.map((p, i) =>
          raster(p.src) && !failed.includes(i) ? (
            <img
              key={`${i}/${p.alt}`}
              loading="lazy"
              decoding="async"
              src={p.src}
              onError={() => missing((v) => [...v, i])}
              alt={p.alt || `第 ${i + 1} 张预览图`}
            />
          ) : null,
        )}
      </div>
    </section>
  );
}
function ReportForm({
  title,
  submit,
  cancel,
  busy,
}: { title: string; submit: (reason: string) => void; cancel: () => void; busy: boolean }) {
  const [reason, edit] = useState("");
  const input = useRef<HTMLTextAreaElement>(null);
  useEffect(() => {
    input.current?.focus();
  }, []);
  return (
    <form
      className="shelfReport"
      aria-label={title}
      onSubmit={(e) => {
        e.preventDefault();
        if (reason.trim()) submit(reason.trim());
      }}
    >
      {title === "评价反馈" && <p>这条评价正在展示。你可以向酒店提交意见，无需申请恢复展示。</p>}
      <Field
        label={title === "评价反馈" ? "反馈内容" : `${title}原因`}
        hint="请描述需要核查的问题，避免填写个人隐私或账号凭据。"
      >
        <Textarea
          required
          maxLength={2400}
          ref={input}
          disabled={busy}
          value={reason}
          onChange={(_, v) => edit(v.value)}
        />
      </Field>
      <div className="row">
        <Button type="submit" disabled={busy || !reason.trim()}>
          {busy ? "提交中" : `提交${title}`}
        </Button>
        <Button type="button" appearance="subtle" disabled={busy} onClick={cancel}>
          取消
        </Button>
      </div>
    </form>
  );
}

function Discussion({
  item,
  tools,
  refresh,
  run,
}: { item: Dream; tools: boolean; refresh: () => Promise<void>; run: Run }) {
  const [entries, show] = useState<Review[]>([]);
  const [status, setStatus] = useState<"loading" | "error" | "ready">("loading");
  const [attempt, retry] = useState(0);
  const [text, edit] = useState("");
  const [score, rate] = useState(5);
  const [notice, say] = useState("");
  const [target, moderate] = useState<Report>();
  const [busy, wait] = useState(false);
  const pending = useRef(false);
  const dirty = useRef(false);
  const live = useRef(false);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const { ask, dialog } = useDecision();
  const scope = item.id;
  const reviewText = useRef<HTMLTextAreaElement>(null);
  useEffect(() => {
    if (status !== "ready") return;
    const field = reviewText.current;
    const pane = field?.closest(".content");
    if (!field || !pane || typeof ResizeObserver === "undefined" || !window.IntersectionObserver)
      return;
    const viewport = window.visualViewport;
    let frame = 0;
    let visible = false;
    const observer = new IntersectionObserver(([entry]) => {
      if (entry && !frame) visible = entry.isIntersecting && entry.intersectionRect.height > 0;
    });
    observer.observe(field);
    const reveal = () => {
      frame = 0;
      if (!field.isConnected || document.activeElement !== field) return;
      const box = pane.getBoundingClientRect();
      const rect = field.getBoundingClientRect();
      const top = Math.max(box.top, viewport?.offsetTop ?? 0);
      const bottom = Math.min(
        box.bottom,
        viewport ? viewport.offsetTop + viewport.height : innerHeight,
      );
      if (bottom > top && (rect.top >= bottom || rect.bottom <= top))
        field.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    };
    const resize = () => {
      if (!visible || document.activeElement !== field) return;
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(reveal);
    };
    const layout = new ResizeObserver(resize);
    layout.observe(pane);
    viewport?.addEventListener("resize", resize);
    return () => {
      cancelAnimationFrame(frame);
      observer.disconnect();
      layout.disconnect();
      viewport?.removeEventListener("resize", resize);
    };
  }, [status]);
  const mine = entries.find((v) => v.mine);
  useEffect(() => {
    void attempt;
    let current = true;
    live.current = true;
    setStatus("loading");
    run(async () => {
      try {
        const all: Review[] = await api.reviews(scope);
        if (!current) return;
        show(all);
        setStatus("ready");
        const own = all.find((v) => v.mine);
        if (!dirty.current) {
          edit(own?.text ?? "");
          rate(own?.score ?? 5);
        }
      } catch (err) {
        if (current) {
          setStatus("error");
          throw err;
        }
      }
    });
    return () => {
      current = false;
      live.current = false;
    };
  }, [scope, attempt, run]);
  function write(task: () => Promise<void>) {
    if (pending.current) return;
    pending.current = true;
    wait(true);
    say("");
    run(async () => {
      try {
        await task();
      } catch (error) {
        if (live.current) {
          if (error instanceof Error) {
            if (error.message === "STALE_REVIEW") {
              say("你的评价在其他设备上已更改。请比对最新评价和编辑框中的草稿，再决定是否提交。");
              retry((n) => n + 1);
              return;
            }
            if (error.message === "ALREADY_REPORTED") {
              say("酒店已收到相同请求，请在旅者档案的「举报与申诉」查看进展。");
              return;
            }
            if (error.message === "REPORT_LIMIT") {
              say("提交次数已达上限，请稍后再试。");
              return;
            }
          }
          say("尚未确认提交结果，请核对当前内容后再试。");
          throw error;
        }
      } finally {
        pending.current = false;
        if (live.current) wait(false);
      }
    });
  }
  function publish(remove = false) {
    if (status !== "ready" || (!remove && (mine?.hidden || !text.trim()))) return;
    write(async () => {
      if (remove) {
        if (
          !mine ||
          !(await ask(`删除你对「${item.title}」的评分和评论？这条评价将不再公开。`)) ||
          !live.current
        )
          return;
        await api.deleteReview(scope, mine.revision);
      } else await api.review(scope, text.trim(), score, mine?.revision ?? 0);
      if (!live.current) return;
      dirty.current = false;
      edit("");
      rate(5);
      say(remove ? "已删除评价。" : "已保存评价。");
      retry((i) => i + 1);
      void refresh().catch(() => say("评价已变更，榜单需要稍后重新读取。"));
    });
  }
  function cancel() {
    moderate(undefined);
    requestAnimationFrame(() => trigger.current?.focus());
  }
  function issue(kind: Report["kind"], review?: string, feedback = false) {
    if (!tools) return null;
    const open = target?.kind === kind && target.review === review;
    // Public feedback and requests to restore a hidden review share the existing wire format.
    const title = feedback
      ? "评价反馈"
      : kind === "dream"
        ? "举报梦境"
        : kind === "appeal"
          ? "申诉"
          : "举报评价";
    return (
      <>
        <Button
          type="button"
          appearance="subtle"
          icon={<FlagRegular />}
          aria-expanded={open}
          disabled={busy || (!open && !!target)}
          onClick={(e) => {
            if (open) cancel();
            else {
              trigger.current = e.currentTarget as HTMLButtonElement;
              moderate({ kind, review });
              say("");
            }
          }}
        >
          {title}
        </Button>
        {open && target && (
          <ReportForm
            title={title}
            busy={busy}
            cancel={cancel}
            submit={(reason) =>
              write(async () => {
                await rpc("report", { dream: scope, ...target, reason });
                if (live.current) {
                  cancel();
                  say(`${title}已提交给酒店管理员。可在旅者档案的「举报与申诉」查看处理结果。`);
                }
              })
            }
          />
        )}
      </>
    );
  }
  return (
    <section className="shelfSection" aria-label="评分与评论">
      <div className="shelfHeading">
        <h2>评分与评论</h2>
        {issue("dream")}
      </div>
      {status === "loading" && <output>正在读取评价…</output>}
      {status === "error" && (
        <div className="row">
          <span role="alert">暂时无法读取评价。</span>
          <Button icon={<ArrowClockwiseRegular />} onClick={() => retry((n) => n + 1)}>
            重新读取
          </Button>
        </div>
      )}
      {notice && <output>{notice}</output>}
      {status === "ready" && (
        <>
          <form
            className="shelfComposer"
            onSubmit={(e) => {
              e.preventDefault();
              publish();
            }}
          >
            <Field label="评分">
              <Select
                name="score"
                disabled={busy || mine?.hidden}
                value={String(score)}
                onChange={(_, d) => {
                  dirty.current = true;
                  rate(Number(d.value));
                }}
              >
                {[5, 4, 3, 2, 1].map((v) => (
                  <option key={v} value={v}>
                    {v} 分
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="我的评论">
              <Textarea
                ref={reviewText}
                name="text"
                required
                maxLength={2000}
                disabled={busy || mine?.hidden}
                value={text}
                placeholder="写下你的体验"
                onChange={(_, d) => {
                  dirty.current = true;
                  edit(d.value);
                }}
              />
            </Field>
            <div className="row">
              <Button
                type="submit"
                disabled={
                  busy ||
                  mine?.hidden ||
                  !text.trim() ||
                  (mine?.text === text.trim() && mine.score === score)
                }
              >
                {mine ? "更新评价" : "提交评价"}
              </Button>
              {mine && tools && (
                <Button
                  type="button"
                  appearance="subtle"
                  disabled={busy}
                  onClick={() => publish(true)}
                >
                  删除评价
                </Button>
              )}
            </div>
          </form>
          {!entries.length && <p>这里还没有旅者留下评价。</p>}
          {entries.map((v, i) => (
            <article className="shelfReview" key={v.id ?? `${i}-${v.text}`}>
              <div className="row">
                <span className="shelfScore">
                  <StarFilled aria-hidden="true" />
                  {v.score} 分
                </span>
                {v.mine && <strong>我的评价</strong>}
                {v.mine && v.hidden && (
                  <span className="shelfWarning">已隐藏，仅本人可见。你可以申诉或删除评价。</span>
                )}
                {v.updated && <small>{dayText(v.updated)}</small>}
                {v.id && issue(v.mine ? "appeal" : "review", v.id, v.mine && !v.hidden)}
              </div>
              <p dir="auto">{v.text}</p>
            </article>
          ))}
          {entries.length >= 100 && <small>显示最多 100 条评价。</small>}
        </>
      )}
      {dialog}
    </section>
  );
}

type Props = {
  item: Dream;
  actions: ReactNode;
  run: Run;
  launcher: Launcher;
  offline: boolean;
  blocked?: string;
  hint?: string;
  refresh: () => Promise<void>;
};
export function Details({ item, actions, launcher, run, offline, blocked, hint, refresh }: Props) {
  const [page, load] = useState<Page>();
  const [error, fail] = useState(false);
  const [attempt, retry] = useState(0);
  const [message, say] = useState("");
  const id = useId();
  const req = requirements(item);
  const permission = useRef<HTMLDivElement>(null);
  const enabled = !offline && item.detailsAvailable;
  useEffect(() => {
    if (!enabled) return;
    void attempt;
    const signal = new AbortController();
    fail(false);
    run(async () => {
      try {
        const value = await rpc<Page>("listingDetails", { dream: item.id }, signal.signal);
        if (!signal.signal.aborted) load(value);
      } catch (e) {
        if (!signal.signal.aborted) {
          fail(true);
          throw e;
        }
      }
    });
    return () => signal.abort();
  }, [enabled, item.id, attempt, run]);
  return (
    <article aria-labelledby={id} className="shelfDetails">
      <div className="shelfCover">
        <Landscape />
        <div className="shelfIdentity">
          <Icon item={item} />
          <div>
            <h2 id={id} dir="auto">
              {item.title}
            </h2>
            <span>
              {item.category} · {item.version}
            </span>
            {page?.creator && <p dir="auto">{page.creator}</p>}
          </div>
        </div>
      </div>
      <div className="shelfIntro">
        <p dir="auto">{item.summary}</p>
        <div className="row">
          {item.rating != null && (
            <span className="shelfScore">
              <StarFilled aria-hidden="true" />
              {item.rating} 分
            </span>
          )}
          {dayText(item.published) && <small>{dayText(item.published)} 上架</small>}
          {hint && <span>{hint}</span>}
        </div>
        <div className="row">
          <Button
            onClick={() => {
              permission.current?.focus({ preventScroll: true });
              permission.current?.scrollIntoView?.({ block: "start" });
            }}
          >
            前往权限与打开方式
          </Button>
          {actions}
          {!native && (
            <Button
              icon={<CopyRegular />}
              onClick={() => {
                const url = new URL(location.origin + location.pathname);
                url.searchParams.set("dream", item.id);
                run(async () => {
                  try {
                    await navigator.clipboard.writeText(url.href);
                    say("已复制梦境详情链接。");
                  } catch {
                    say("无法复制，请检查浏览器的剪贴板权限。");
                  }
                });
              }}
            >
              复制梦境链接
            </Button>
          )}
          {message && <output>{message}</output>}
        </div>
      </div>
      <div ref={permission} tabIndex={-1}>
        <Permission
          key={item.id + item.digest}
          entry={item}
          launcher={launcher}
          run={run}
          disabledReason={blocked}
        />
      </div>
      {enabled &&
        !page &&
        (error ? (
          <div className="row">
            <p role="alert">暂时无法读取造梦者资料。</p>
            <Button onClick={() => retry((n) => n + 1)}>重新读取</Button>
          </div>
        ) : (
          <output>正在读取梦境资料…</output>
        ))}
      {page?.description && page.description !== item.summary && (
        <section className="shelfSection">
          <h2>关于梦境</h2>
          <p className="shelfProse" dir="auto">
            {page.description}
          </p>
        </section>
      )}
      {page && <Gallery page={page} />}
      {!offline && <MemberSettings key={item.id} dream={item.id} />}
      {req && (
        <details className="shelfInfo">
          <summary>运行要求</summary>
          <dl>
            <dt>平台</dt>
            <dd>{labels(req.platforms)}</dd>
            <dt>设备</dt>
            <dd>{labels(req.devices)}</dd>
            <dt>窗口</dt>
            <dd>
              {labels(req.windows)}
              {req.onlyDeclaredHosts && <p>仅支持以下宿主和设备组合</p>}
              {req.windowRules?.map((rule) => (
                <div key={[rule.platform, rule.device, rule.backend].join("/")}>
                  {labels([rule.platform, rule.device])}
                  {rule.backend && ` · ${labels([rule.backend])}`} · {labels(rule.windows)}
                  {rule.preferred && `（推荐${labels([rule.preferred])}）`}
                  <div>
                    {labels(rule.inputAny ?? req.inputAny)} ·{" "}
                    {labels(rule.orientation ?? req.orientation)}
                    {" · 至少 "}
                    {rule.minWidth ?? req.minWidth} × {rule.minHeight ?? req.minHeight}
                  </div>
                  {rule.required && (
                    <div>必需能力 · {rule.required.length ? labels(rule.required) : "无"}</div>
                  )}
                </div>
              ))}
            </dd>
            <dt>可用输入</dt>
            <dd>{labels(req.inputAny)}</dd>
            <dt>方向</dt>
            <dd>{labels(req.orientation)}</dd>
            <dt>最小尺寸</dt>
            <dd>
              {req.minWidth} × {req.minHeight}
            </dd>
            <dt>离线使用</dt>
            <dd>
              {req.offline === "verified"
                ? "下载后定期复验"
                : req.offline === "unlimited"
                  ? "按酒店策略复验"
                  : "需要联网"}
            </dd>
            {Array.isArray(req.required) && !!req.required.length && (
              <>
                <dt>必需能力</dt>
                <dd>{req.required.join("、")}</dd>
              </>
            )}
          </dl>
        </details>
      )}
      {!offline && (
        <Discussion item={item} tools={page?.reviewTools === true} refresh={refresh} run={run} />
      )}
    </article>
  );
}
