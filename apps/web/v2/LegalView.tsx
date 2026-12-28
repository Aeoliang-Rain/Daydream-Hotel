import { Button, Checkbox, makeStyles, tokens } from "@fluentui/react-components";
import { CheckmarkCircleRegular, ChevronRightRegular } from "@fluentui/react-icons";
import { Fragment, type ReactNode, useEffect, useState } from "react";
import { ManualCopy, copyText, snapshot } from "./LegalNotice";
import { hostPlatform, rpc } from "./connection";

const useStyles = makeStyles({
  metaRow: {
    display: "flex",
    flexWrap: "wrap",
    alignItems: "center",
    gap: "6px",
    color: tokens.colorNeutralForeground2,
    fontSize: tokens.fontSizeBase300,
    lineHeight: tokens.lineHeightBase300,
  },
  isoDate: {
    whiteSpace: "nowrap",
    fontVariantNumeric: "tabular-nums",
  },
  disclosure: {
    containerType: "inline-size",
    borderRadius: tokens.borderRadiusLarge,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    paddingTop: 0,
    paddingBottom: 0,
    paddingLeft: 0,
    paddingRight: 0,
    overflow: "hidden",
    backgroundColor: tokens.colorNeutralBackground1,
    "&[open] > summary [data-disclosure-chevron]": {
      transform: "rotate(90deg)",
    },
    "& > :not(summary)": {
      paddingLeft: "14px",
      paddingRight: "14px",
      paddingBottom: "14px",
    },
  },
  summary: {
    display: "flex",
    width: "100%",
    boxSizing: "border-box",
    alignItems: "center",
    gap: "8px",
    minHeight: "44px",
    paddingTop: "10px",
    paddingBottom: "10px",
    paddingLeft: "14px",
    paddingRight: "14px",
    cursor: "pointer",
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground1,
    listStyleType: "none",
    "&:hover": {
      backgroundColor: tokens.colorNeutralBackground1Hover,
    },
    "&::-webkit-details-marker": {
      display: "none",
    },
  },
  chevron: {
    flexShrink: 0,
    transitionProperty: "transform",
    transitionDuration: "140ms",
    transitionTimingFunction: "ease",
  },
  doc: {
    containerType: "inline-size",
    display: "flex",
    flexDirection: "column",
    gap: "12px",
    maxHeight: "48dvh",
    overflowY: "auto",
    padding: "12px 14px",
    borderRadius: tokens.borderRadiusLarge,
    backgroundColor: tokens.colorNeutralBackground2,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    lineHeight: tokens.lineHeightBase400,
    color: tokens.colorNeutralForeground1,
    overflowWrap: "break-word",
    whiteSpace: "normal",
  },
  h1: {
    margin: 0,
    fontSize: tokens.fontSizeBase500,
    lineHeight: tokens.lineHeightBase500,
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground1,
    paddingBottom: "8px",
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.colorNeutralStroke2,
  },
  h2: {
    marginTop: "6px",
    marginBottom: 0,
    fontSize: tokens.fontSizeBase400,
    lineHeight: tokens.lineHeightBase400,
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground1,
  },
  h3: {
    marginTop: "4px",
    marginBottom: 0,
    fontSize: tokens.fontSizeBase300,
    lineHeight: tokens.lineHeightBase300,
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground1,
  },
  dl: {
    minWidth: 0,
    display: "grid",
    gridTemplateColumns: "minmax(88px, 128px) minmax(0, 1fr)",
    rowGap: "8px",
    columnGap: "14px",
    margin: 0,
    padding: "12px 14px",
    borderRadius: tokens.borderRadiusLarge,
    backgroundColor: tokens.colorNeutralBackground1,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    "@container (max-width: 380px)": {
      gridTemplateColumns: "minmax(0, 1fr)",
      rowGap: "4px",
    },
    "@media (max-width: 480px)": {
      gridTemplateColumns: "minmax(0, 1fr)",
      rowGap: "4px",
    },
  },
  dt: {
    margin: 0,
    color: tokens.colorNeutralForeground2,
    fontWeight: tokens.fontWeightSemibold,
    fontSize: tokens.fontSizeBase200,
    lineHeight: tokens.lineHeightBase300,
  },
  dd: {
    margin: 0,
    color: tokens.colorNeutralForeground1,
    fontSize: tokens.fontSizeBase300,
    lineHeight: tokens.lineHeightBase400,
    minWidth: 0,
    overflowWrap: "anywhere",
    whiteSpace: "pre-line",
  },
  list: {
    margin: 0,
    paddingLeft: "20px",
    display: "flex",
    flexDirection: "column",
    gap: "8px",
  },
  para: {
    margin: 0,
    color: tokens.colorNeutralForeground1,
    whiteSpace: "pre-line",
  },
  actionBtn: {
    minHeight: "36px",
    minWidth: "32px",
  },
  snapshotWrap: {
    display: "flex",
    flexDirection: "column",
    gap: "12px",
    marginTop: "8px",
  },
});

type Purpose = {
  code: string;
  purpose: string;
  fields: string;
  recipient: string;
  impact: string;
  start: string;
  onlineDays: number;
  archiveDays: number;
};
export type Policy = {
  digest: string;
  instance: string;
  scope: string;
  date: string;
  revision: number;
  terms: string;
  privacy: string;
  contact: string;
  operator: string;
  name: string;
  rights: string;
  optional: Purpose[];
  agreementDigest: string;
  privacyDigest: string;
  prior?: string;
};
export type Receipt = { accepted: string; informed: string; issue: string };
type State = { accepted: boolean; choices: Record<string, boolean> };
type Published = {
  readOnly?: boolean;
  state: State;
  snapshot: Policy;
  history: Pick<Policy, "revision" | "date" | "digest">[];
};

type LegalBlock =
  | { kind: "heading"; level: 1 | 2 | 3; text: string }
  | { kind: "dl"; entries: Array<{ term: string; detail: string }> }
  | { kind: "list"; items: string[] }
  | { kind: "paragraph"; lines: string[] };

const HEADING_RE = /^(#{1,3})\s+(.+)$/;
const BULLET_RE = /^-\s+(.+)$/;
const KV_RE = /^([^\s\u3000:：][^\u3000]{0,28})\u3000(.+)$/;
const ISO_DATE_RE = /(\b\d{4}-\d{2}-\d{2}\b)/g;

export function parseLegalDocument(raw: string): LegalBlock[] {
  const blocks: LegalBlock[] = [];
  const lines = raw.replace(/\r\n?/g, "\n").split("\n");
  let active: LegalBlock | null = null;

  const flush = () => {
    if (active) {
      blocks.push(active);
      active = null;
    }
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      flush();
      continue;
    }
    const headingMatch = HEADING_RE.exec(trimmed);
    if (headingMatch) {
      flush();
      const level = Math.min(3, headingMatch[1]!.length) as 1 | 2 | 3;
      blocks.push({ kind: "heading", level, text: headingMatch[2]!.trim() });
      continue;
    }
    const bulletMatch = BULLET_RE.exec(trimmed);
    if (bulletMatch) {
      if (active?.kind !== "list") {
        flush();
        active = { kind: "list", items: [] };
      }
      active.items.push(bulletMatch[1]!.trim());
      continue;
    }
    const kvMatch = KV_RE.exec(line);
    if (kvMatch) {
      if (active?.kind !== "dl") {
        flush();
        active = { kind: "dl", entries: [] };
      }
      active.entries.push({ term: kvMatch[1]!.trim(), detail: kvMatch[2]!.trim() });
      continue;
    }
    if (active?.kind === "dl" && active.entries.length > 0) {
      const last = active.entries[active.entries.length - 1]!;
      last.detail = `${last.detail}\n${trimmed}`;
      continue;
    }
    if (active?.kind !== "paragraph") {
      flush();
      active = { kind: "paragraph", lines: [] };
    }
    active.lines.push(line);
  }
  flush();
  return blocks;
}

function renderDates(text: string, dateClass: string, keyPrefix: string): ReactNode {
  const parts = text.split(ISO_DATE_RE);
  if (parts.length === 1) return text;
  const seen = new Map<string, number>();
  return parts.map((part) => {
    const count = (seen.get(part) ?? 0) + 1;
    seen.set(part, count);
    return /^\d{4}-\d{2}-\d{2}$/.test(part) ? (
      <time key={`${keyPrefix}-d-${part}-${count}`} className={dateClass} dateTime={part}>
        {part}
      </time>
    ) : (
      <Fragment key={`${keyPrefix}-s-${part}-${count}`}>{part}</Fragment>
    );
  });
}

function renderInline(text: string, dateClass: string, keyPrefix: string): ReactNode {
  const seen = new Map<string, number>();
  return text.split(/(\*\*[^*\n]+\*\*)/g).map((seg) => {
    const count = (seen.get(seg) ?? 0) + 1;
    seen.set(seg, count);
    const segKey = `${keyPrefix}-${seg}-${count}`;
    if (seg.startsWith("**") && seg.endsWith("**")) {
      return (
        <strong key={`b-${segKey}`}>
          {renderDates(seg.slice(2, -2), dateClass, `b-${segKey}`)}
        </strong>
      );
    }
    return <span key={`t-${segKey}`}>{renderDates(seg, dateClass, `t-${segKey}`)}</span>;
  });
}

export function TextSnapshot({ value, title }: { value: string; title: string }) {
  const styles = useStyles();
  const [copied, set] = useState<boolean>();
  const blocks = parseLegalDocument(value);
  const blockCounts = new Map<string, number>();

  return (
    <div className={styles.snapshotWrap}>
      <article className={styles.doc} data-legal-structured="true">
        {blocks.map((block) => {
          const sig =
            block.kind === "heading"
              ? `h${block.level}:${block.text}`
              : block.kind === "dl"
                ? `dl:${block.entries.map((e) => e.term).join("|")}`
                : block.kind === "list"
                  ? `ul:${block.items[0] ?? ""}`
                  : `p:${block.lines[0] ?? ""}`;
          const occ = (blockCounts.get(sig) ?? 0) + 1;
          blockCounts.set(sig, occ);
          const key = `${sig}#${occ}`;
          if (block.kind === "heading") {
            if (block.level === 1) {
              return (
                <h4 key={key} className={styles.h1}>
                  {renderInline(block.text, styles.isoDate, key)}
                </h4>
              );
            }
            if (block.level === 2) {
              return (
                <h5 key={key} className={styles.h2}>
                  {renderInline(block.text, styles.isoDate, key)}
                </h5>
              );
            }
            return (
              <h6 key={key} className={styles.h3}>
                {renderInline(block.text, styles.isoDate, key)}
              </h6>
            );
          }
          if (block.kind === "dl") {
            const entryCounts = new Map<string, number>();
            return (
              <dl key={key} className={styles.dl}>
                {block.entries.map((entry) => {
                  const eOcc = (entryCounts.get(entry.term) ?? 0) + 1;
                  entryCounts.set(entry.term, eOcc);
                  const eKey = `${key}-e-${entry.term}-${eOcc}`;
                  return (
                    <Fragment key={eKey}>
                      <dt className={styles.dt}>{entry.term}</dt>
                      <dd className={styles.dd}>
                        {renderInline(entry.detail, styles.isoDate, eKey)}
                      </dd>
                    </Fragment>
                  );
                })}
              </dl>
            );
          }
          if (block.kind === "list") {
            const itemCounts = new Map<string, number>();
            return (
              <ul key={key} className={styles.list}>
                {block.items.map((item) => {
                  const iOcc = (itemCounts.get(item) ?? 0) + 1;
                  itemCounts.set(item, iOcc);
                  const iKey = `${key}-li-${item.slice(0, 24)}-${iOcc}`;
                  return <li key={iKey}>{renderInline(item, styles.isoDate, iKey)}</li>;
                })}
              </ul>
            );
          }
          return (
            <p key={key} className={styles.para}>
              {renderInline(block.lines.join("\n"), styles.isoDate, key)}
            </p>
          );
        })}
      </article>
      <div className="row">
        {hostPlatform === "android" ? (
          <Button
            className={styles.actionBtn}
            onClick={async (event) => {
              try {
                await copyText(value, event);
                set(true);
              } catch {
                set(false);
              }
            }}
          >
            复制全文
          </Button>
        ) : (
          <Button className={styles.actionBtn} onClick={() => snapshot(value, title)}>
            保存全文
          </Button>
        )}
      </div>
      {copied && <output>全文已复制，请粘贴到本机文档保存。</output>}
      {copied === false && <ManualCopy text={value} />}
    </div>
  );
}

export function PolicyView({
  policy,
  confirmed,
  confirmedAction,
  review,
  busy = false,
}: {
  policy: Policy;
  confirmed?: boolean;
  confirmedAction?: ReactNode;
  review?: (v: Receipt) => void;
  busy?: boolean;
}) {
  const styles = useStyles();
  const [opened, read] = useState("");
  const dream = policy.scope !== "hotel";
  const label = dream ? "梦境" : "酒店";
  return (
    <div className="stack">
      <h3>{policy.name}</h3>
      <div className={styles.metaRow}>
        <bdi>{policy.operator}</bdi>
        <span>·</span>
        <span>第 {policy.revision} 版</span>
        <span>·</span>
        <span>
          <time className={styles.isoDate} dateTime={policy.date}>
            {policy.date}
          </time>{" "}
          UTC 生效
        </span>
      </div>
      <details
        className={styles.disclosure}
        onToggle={(e) => {
          if (e.currentTarget.open) read(policy.digest);
        }}
      >
        <summary className={styles.summary} data-has-chevron="true">
          <ChevronRightRegular
            className={styles.chevron}
            data-disclosure-chevron="true"
            aria-hidden
          />
          <span>阅读隐私规则</span>
        </summary>
        <TextSnapshot value={policy.privacy} title={`${label}隐私规则.txt`} />
      </details>
      <details className={styles.disclosure}>
        <summary className={styles.summary} data-has-chevron="true">
          <ChevronRightRegular
            className={styles.chevron}
            data-disclosure-chevron="true"
            aria-hidden
          />
          <span>阅读{label}使用协议</span>
        </summary>
        <TextSnapshot value={policy.terms} title={`${label}使用协议.txt`} />
      </details>
      <details className={styles.disclosure}>
        <summary className={styles.summary} data-has-chevron="true">
          <ChevronRightRegular
            className={styles.chevron}
            data-disclosure-chevron="true"
            aria-hidden
          />
          <span>权利请求及版本信息</span>
        </summary>
        <div className={styles.snapshotWrap}>
          <p className={styles.para}>{policy.rights}</p>
          <p className={styles.para}>
            未同意协议时，仍可联系以下渠道申请查阅、导出或处理已有资料。
          </p>
          <dl className={styles.dl}>
            <dt className={styles.dt}>隐私联络</dt>
            <dd className={styles.dd}>
              <bdi>{policy.contact}</bdi>
            </dd>
            <dt className={styles.dt}>酒店编号</dt>
            <dd className={styles.dd}>{policy.instance}</dd>
            <dt className={styles.dt}>版本摘要</dt>
            <dd className={styles.dd}>{policy.digest}</dd>
          </dl>
        </div>
      </details>
      {review && !confirmed && (
        <>
          <p>阅读隐私规则后，可单独接受协议。可选用途和设备权限由你另外选择。</p>
          <Button
            className={styles.actionBtn}
            appearance="primary"
            disabled={busy || opened !== policy.digest}
            onClick={() =>
              review({
                issue: policy.digest,
                accepted: policy.agreementDigest,
                informed: policy.privacyDigest,
              })
            }
          >
            我同意{dream ? "梦境使用协议" : "酒店用户协议"}
          </Button>
        </>
      )}
      {confirmed && (
        <div className="row legalAcceptedRow">
          <output className="legalAcceptedBadge">
            <CheckmarkCircleRegular aria-hidden />
            <span>已接受第 {policy.revision} 版协议</span>
          </output>
          {confirmedAction}
        </div>
      )}
    </div>
  );
}

function SavedEditions({
  page,
  dream,
  digest,
}: { page: Published; dream?: string; digest?: string }) {
  const styles = useStyles();
  const [saved, view] = useState<Policy>();
  const [waiting, wait] = useState(false);
  const [error, say] = useState("");
  async function show(version: string) {
    if (waiting) return;
    wait(true);
    say("");
    view(undefined);
    try {
      const policy = await rpc<Policy>("legalRead", { dream, digest, version });
      if (
        policy.digest !== version ||
        policy.scope !== page.snapshot.scope ||
        policy.instance !== page.snapshot.instance
      )
        throw new Error("WRONG_EDITION");
      view(policy);
    } catch {
      say("无法读取这份存档。请重新核对账号与酒店。");
    } finally {
      wait(false);
    }
  }
  const older = page.history.filter((item) => item.digest !== page.snapshot.digest);
  if (!older.length) return null;
  return (
    <details className={styles.disclosure}>
      <summary className={styles.summary} data-has-chevron="true">
        <ChevronRightRegular
          className={styles.chevron}
          data-disclosure-chevron="true"
          aria-hidden
        />
        <span>查阅历史版本</span>
      </summary>
      <div className={styles.snapshotWrap}>
        <p>仅供查阅与保存。服务许可始终以现行版本为准。</p>
        <div className="row">
          {older.map((item) => (
            <Button
              key={item.digest}
              className={styles.actionBtn}
              disabled={waiting}
              onClick={() => void show(item.digest)}
            >
              第 {item.revision} 版 ·{" "}
              <time className={styles.isoDate} dateTime={item.date}>
                {item.date}
              </time>
            </Button>
          ))}
        </div>
        {error && <output>{error}</output>}
        {saved && (
          <section className="stack" key={saved.digest}>
            <h3>
              第 {saved.revision} 版 · {saved.name}
            </h3>
            <p className={styles.metaRow}>
              <span>{saved.operator}</span>
              <span>·</span>
              <time className={styles.isoDate} dateTime={saved.date}>
                {saved.date}
              </time>
            </p>
            <h4>历史隐私规则</h4>
            <TextSnapshot value={saved.privacy} title={`${saved.privacyDigest}.md`} />
            <h4>历史用户协议</h4>
            <TextSnapshot value={saved.terms} title={`${saved.agreementDigest}.md`} />
            <Button className={styles.actionBtn} onClick={() => view(undefined)}>
              收起这一版
            </Button>
          </section>
        )}
      </div>
    </details>
  );
}
export function AgreementPanel({
  dream,
  digest,
  onReady,
  onWithdraw,
}: {
  dream?: string;
  digest?: string;
  onReady?: (ready: boolean) => void;
  onWithdraw: () => void;
}) {
  const styles = useStyles();
  const [page, show] = useState<Published>();
  const [err, warn] = useState("");
  const [busy, wait] = useState(false);
  const [confirm, toggle] = useState(false);
  const [retry, again] = useState(0);
  // biome-ignore lint/correctness/useExhaustiveDependencies: manual retry must restart the same request and cancel its predecessor.
  useEffect(() => {
    const controller = new AbortController();
    show(undefined);
    warn("");
    toggle(false);
    void rpc<Published>("legalRead", { dream, digest }, controller.signal).then(
      (value) => {
        if (!controller.signal.aborted) show(value);
      },
      () => {
        if (!controller.signal.aborted) warn("当前协议尚未发布或无法核对。");
      },
    );
    return () => controller.abort();
  }, [dream, digest, retry]);
  useEffect(() => onReady?.(page?.state.accepted === true), [page, onReady]);
  if (!page)
    return err ? (
      <div className="row">
        <output>{err}</output>
        <Button className={styles.actionBtn} onClick={() => again(retry + 1)}>
          重新读取
        </Button>
      </div>
    ) : (
      <output>正在核对协议…</output>
    );
  const { state, snapshot: policy } = page;
  async function reply(operation: string, fields: object) {
    if (!page || page.readOnly || busy) return;
    wait(true);
    warn("");
    try {
      const result = await rpc<State>(operation, {
        dream,
        digest,
        issue: policy.digest,
        ...fields,
      });
      show({ ...page, state: result });
      if (operation === "legalWithdraw") {
        toggle(false);
        onWithdraw();
      }
    } catch {
      warn("未能确认，协议或账号状态可能已变化，请重新读取。");
    } finally {
      wait(false);
    }
  }
  return (
    <section className="panel stack">
      <PolicyView
        policy={policy}
        confirmed={state.accepted}
        review={(v) => void reply("legalAccept", v)}
        busy={busy}
      />
      {page.readOnly ? (
        <p>当前显示下载时确认的协议。查看历史版本、更改选择或撤回授权需要联网。</p>
      ) : (
        <SavedEditions key={policy.digest} page={page} dream={dream} digest={digest} />
      )}
      {state.accepted &&
        policy.optional.map((item) => (
          <div key={item.code}>
            <Checkbox
              checked={state.choices[item.code] === true}
              disabled={busy || page.readOnly}
              label={item.purpose}
              onChange={(_, e) =>
                void reply("legalChoice", { purpose: item.code, allow: e.checked === true })
              }
            />
            <p>
              {item.fields} · {item.impact}
            </p>
            <p>接收方　{item.recipient}</p>
            <p>
              {item.start} · 在线 {item.onlineDays} 天 · 副本 {item.archiveDays} 天
            </p>
          </div>
        ))}
      {state.accepted &&
        !page.readOnly &&
        (confirm ? (
          <div className="stack">
            <p>
              撤回会停止相关处理和待发送任务，清除对应的梦境授权，
              {dream ? "并关闭当前梦境。" : "并退出本次登录。"}已保存内容需另行申请删除。
            </p>
            <div className="row">
              <Button className={styles.actionBtn} disabled={busy} onClick={() => toggle(false)}>
                取消
              </Button>
              <Button
                className={styles.actionBtn}
                disabled={busy}
                onClick={() => void reply("legalWithdraw", {})}
              >
                确认撤回
              </Button>
            </div>
          </div>
        ) : (
          <Button className={styles.actionBtn} disabled={busy} onClick={() => toggle(true)}>
            撤回{dream ? "梦境" : "酒店"}协议授权
          </Button>
        ))}
      {err && (
        <div className="row">
          <output>{err}</output>
          <Button className={styles.actionBtn} onClick={() => again(retry + 1)}>
            重新读取
          </Button>
        </div>
      )}
    </section>
  );
}
