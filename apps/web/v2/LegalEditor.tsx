import {
  Button,
  Checkbox,
  Field,
  Badge as FluentBadge,
  Input,
  Textarea,
  makeStyles,
  tokens,
} from "@fluentui/react-components";
import {
  AddRegular,
  ChevronDownRegular,
  ChevronUpRegular,
  DeleteRegular,
  InfoRegular,
} from "@fluentui/react-icons";
import { useCallback, useEffect, useRef, useState } from "react";
import { reviewFlows } from "./LegalEditorFlows";
import { type Policy, PolicyView } from "./LegalView";
import { rpc } from "./connection";

const useStyles = makeStyles({
  card: {
    display: "flex",
    flexDirection: "column",
    gap: "16px",
    padding: "16px",
    borderRadius: tokens.borderRadiusXLarge,
    backgroundColor: tokens.colorNeutralBackground1,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
  },
  header: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "12px",
    flexWrap: "wrap",
  },
  headerTitle: {
    display: "flex",
    alignItems: "center",
    gap: "10px",
    flexWrap: "wrap",
  },
  setupBanner: {
    display: "flex",
    alignItems: "center",
    gap: "8px",
    padding: "10px 14px",
    borderRadius: tokens.borderRadiusLarge,
    backgroundColor: tokens.colorBrandBackground2,
    border: `1px solid ${tokens.colorBrandStroke2}`,
    color: tokens.colorBrandForeground1,
    fontSize: tokens.fontSizeBase300,
    lineHeight: tokens.lineHeightBase300,
  },
  editorBody: {
    display: "flex",
    flexDirection: "column",
    gap: "18px",
    minWidth: 0,
    "& .fui-Input": {
      minHeight: "36px",
      maxWidth: "100%",
    },
    "& .fui-Input__input": {
      minHeight: "32px",
    },
    "& .fui-Button": {
      minHeight: "36px",
      minWidth: "32px",
    },
    "& .fui-Checkbox": {
      minHeight: "36px",
      alignItems: "center",
    },
  },
  sectionCard: {
    display: "flex",
    flexDirection: "column",
    gap: "14px",
    padding: "14px 16px",
    borderRadius: tokens.borderRadiusLarge,
    backgroundColor: tokens.colorNeutralBackground2,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
  },
  sectionHeader: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "10px",
    flexWrap: "wrap",
  },
  shortGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
    maxWidth: "760px",
    width: "100%",
    gap: "14px 16px",
    alignItems: "start",
    "@media (max-width: 600px)": {
      gridTemplateColumns: "1fr",
    },
  },
  longGrid: {
    display: "flex",
    flexDirection: "column",
    gap: "12px",
    maxWidth: "760px",
    width: "100%",
  },
  singleField: {
    maxWidth: "360px",
    width: "100%",
  },
  missingBar: {
    display: "flex",
    flexDirection: "column",
    gap: "10px",
    padding: "12px 14px",
    borderRadius: tokens.borderRadiusLarge,
    backgroundColor: tokens.colorStatusWarningBackground1,
    border: `1px solid ${tokens.colorStatusWarningBorder1}`,
  },
  missingChips: {
    display: "flex",
    flexWrap: "wrap",
    gap: "8px",
  },
  flowsBox: {
    padding: "12px",
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorNeutralBackground1,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    whiteSpace: "pre-wrap",
    overflowWrap: "anywhere",
    fontSize: tokens.fontSizeBase200,
    lineHeight: tokens.lineHeightBase300,
  },
  actionBtn: {
    minHeight: "36px",
    minWidth: "32px",
  },
});

const SHORT_FACT_KEYS = new Set(["name", "operator", "address", "support", "privacy", "region"]);
const SHORT_PROCESS_KEYS = new Set(["code", "purpose", "subjects", "basis"]);

type Draft = {
  mode: "default" | "custom";
  language: string;
  facts: Record<string, string>;
  uses: Record<string, string | boolean | number>[];
  terms: string;
  privacy: string;
  reviewedFlows: string;
};
type Fields = [string, string][];
type Editor = {
  base: number;
  draft: Draft | null;
  current: (Policy & { context?: { flows?: string; receivers?: string[] } }) | null;
  editor: { fields: Fields; process: Fields; template: { terms: string; privacy: string } };
  context: { flows: string; flowsDigest: string; receivers?: string[] };
  preview: { missing: string[]; snapshot?: Policy };
};

export function differences(before: string, after: string) {
  if (before === after) return "";
  const old = before ? before.split(/\r?\n/) : [];
  const next = after ? after.split(/\r?\n/) : [];
  // A contiguous replacement preserves repeated clauses and moves without
  // building a quadratic edit matrix for long policies.
  let start = 0;
  while (start < old.length && old[start] === next[start]) start++;
  let endOld = old.length;
  let endNew = next.length;
  while (endOld > start && endNew > start && old[endOld - 1] === next[endNew - 1]) {
    endOld--;
    endNew--;
  }
  return [
    ...old.slice(start, endOld).map((line) => `− ${line}`),
    ...next.slice(start, endNew).map((line) => `+ ${line}`),
  ].join("\n");
}

export function LegalEditor({
  dream,
  digest,
  setupOnly = false,
  activeNav,
  hideSetupBanner = false,
  onPublished,
  openRequest = 0,
}: {
  dream?: string;
  digest?: string;
  setupOnly?: boolean;
  activeNav?: string;
  hideSetupBanner?: boolean;
  onPublished?: (published: Policy) => void;
  openRequest?: number;
}) {
  const styles = useStyles();
  const [expanded, setExpanded] = useState(setupOnly);
  const [keys, identify] = useState<string[]>([]);
  const [openUses, setOpenUses] = useState<Record<string, boolean>>({});
  const [showDiff, setShowDiff] = useState(false);
  const [showFacts, setShowFacts] = useState(false);
  const [editor, load] = useState<Editor>();
  const [draft, update] = useState<Draft>();
  const [error, say] = useState("");
  const [dirty, dirtyState] = useState(false);
  const [busy, wait] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [done, finish] = useState<Policy>();
  const [edited, setEdited] = useState<Set<string>>(new Set());
  const [pendingFocus, setPendingFocus] = useState<string | null>(null);
  const [inProfileHeading, setInProfileHeading] = useState(false);
  const rootRef = useRef<HTMLElement>(null);
  const fieldRefs = useRef<Map<string, HTMLElement>>(new Map());
  const busyRef = useRef(false);
  const autoOpenedRef = useRef(false);
  const lastRequest = useRef(0);

  const { current, preview, context } = editor ?? {};
  const ready = preview?.snapshot;

  useEffect(() => {
    if (activeNav !== undefined) {
      setInProfileHeading(activeNav === "旅者档案");
      return;
    }
    const main = rootRef.current?.closest("main");
    const heading = main?.querySelector("h1")?.textContent?.trim();
    setInProfileHeading(heading === "旅者档案");
  }, [activeNav]);

  const send = useCallback(
    async (action: "open" | "save" | "publish") => {
      if (busyRef.current) return;
      busyRef.current = true;
      wait(true);
      say("");
      try {
        const scope = { dream, digest };
        if (action === "save" && editor)
          await rpc("legalDraft", { ...scope, base: editor.base, draft });
        if (action === "publish" && editor && confirmed && !dirty && ready) {
          const answer = await rpc<{ published: Policy }>("legalPublish", {
            ...scope,
            base: editor.base,
            confirmed,
            review: ready.digest,
          });
          finish(answer.published);
          onPublished?.(answer.published);
          load(undefined);
          return;
        }
        const data = await rpc<Editor>("legalEditor", scope);
        // An existing publication can also be in setup mode when its recipient
        // list no longer covers the active routes. Keep that editor available.
        const prior = data.current?.context?.receivers ?? [];
        if (
          setupOnly &&
          data.current &&
          data.context.receivers?.every((id) => prior.includes(id))
        ) {
          finish(data.current);
          load(undefined);
          return;
        }
        const nextKeys = (data.draft?.uses ?? [{}]).map(() => crypto.randomUUID());
        identify(nextKeys);
        setOpenUses(nextKeys[0] ? { [nextKeys[0]]: true } : {});
        load(data);
        finish(undefined);
        update(
          data.draft ?? {
            mode: "default",
            language: "zh-CN",
            facts: {},
            uses: [{ optional: false }],
            reviewedFlows: "",
            ...data.editor.template,
          },
        );
        dirtyState(false);
        setConfirmed(false);
        setEdited(new Set());
        if (
          setupOnly &&
          action === "open" &&
          data.editor.fields[0] &&
          (!document.activeElement || document.activeElement === document.body)
        )
          setPendingFocus(`fact:${data.editor.fields[0][0]}`);
      } catch {
        say("未能完成。请核对发布权限、酒店条款与签名，检查草稿是否已更新。");
      } finally {
        busyRef.current = false;
        wait(false);
      }
    },
    [dream, digest, editor, draft, confirmed, dirty, ready, setupOnly, onPublished],
  );

  useEffect(() => {
    if (setupOnly && expanded && !editor && !done && !autoOpenedRef.current) {
      autoOpenedRef.current = true;
      void send("open");
    }
  }, [setupOnly, expanded, editor, done, send]);

  useEffect(() => {
    if (!openRequest || openRequest === lastRequest.current) return;
    lastRequest.current = openRequest;
    setExpanded(true);
    if (!editor && !done) void send("open");
    const root = rootRef.current;
    root?.scrollIntoView?.({ block: "start" });
    root?.focus({ preventScroll: true });
  }, [openRequest, editor, done, send]);

  useEffect(() => {
    if (!pendingFocus) return;
    const node = fieldRefs.current.get(pendingFocus);
    if (!node || busy) return;
    setPendingFocus(null);
    node.scrollIntoView?.({ behavior: "smooth", block: "center" });
    node.focus?.();
  }, [pendingFocus, busy]);

  function registerRef(key: string) {
    return (el: HTMLElement | null) => {
      if (el) fieldRefs.current.set(key, el);
      else fieldRefs.current.delete(key);
    };
  }

  function modify(change: Partial<Draft>) {
    if (draft) {
      update({ ...draft, ...change });
      const fields = new Set<string>();
      if (change.facts) {
        for (const key of Object.keys(change.facts))
          if (change.facts[key] !== draft.facts[key]) fields.add(`fact:${key}`);
      }
      if (change.uses) {
        fields.add("meta:uses");
        for (const [i, use] of change.uses.entries()) {
          for (const key of Object.keys(use)) {
            if (draft.uses[i]?.[key] !== use[key]) fields.add(`use:${i}:${key}`);
          }
        }
      }
      for (const key of Object.keys(change)) fields.add(`meta:${key}`);
      setEdited((old) => new Set([...old, ...fields]));
    }
    dirtyState(true);
    setConfirmed(false);
  }

  function updatePurpose(ix: number, change: Record<string, string | number | boolean>) {
    if (draft) modify({ uses: draft.uses.map((u, i) => (ix === i ? { ...u, ...change } : u)) });
  }

  function resolveMissingKey(label: string): { refKey: string; useIndex?: number } | null {
    if (!editor) return null;
    const factMatch = editor.editor.fields.find(([, text]) => text === label);
    if (factMatch) return { refKey: `fact:${factMatch[0]}` };
    const useMatch = /^用途 (\d+) · (.+)$/.exec(label);
    if (useMatch) {
      const idx = Number(useMatch[1]) - 1;
      const detail = useMatch[2]!;
      if (!draft?.uses[idx]) return null;
      if (detail === "唯一用途编号") return { refKey: `use:${idx}:code`, useIndex: idx };
      if (detail === "在线和副本清理期限")
        return { refKey: `use:${idx}:onlineDays`, useIndex: idx };
      if (detail === "必要性类型") return { refKey: `use:${idx}:optional`, useIndex: idx };
      const procMatch = editor.editor.process.find(([, text]) => text === detail);
      if (procMatch) return { refKey: `use:${idx}:${procMatch[0]}`, useIndex: idx };
    }
    if (label === "正文类型") return { refKey: "meta:mode" };
    if (label.startsWith("处理清单"))
      return draft?.uses.length && editor.editor.process[0]
        ? { refKey: `use:0:${editor.editor.process[0][0]}`, useIndex: 0 }
        : { refKey: "meta:uses" };
    if (label === "复核实际权限及数据流") return { refKey: "meta:reviewedFlows" };
    if (label === "语言") return { refKey: "meta:language" };
    if (label === "正文及必填事实表")
      return { refKey: draft?.mode === "custom" ? "meta:terms" : "meta:mode" };
    return null;
  }

  function jumpToMissing(label: string) {
    const resolved = resolveMissingKey(label);
    if (!resolved) return;
    if (resolved.useIndex !== undefined) {
      const useKey = keys[resolved.useIndex];
      if (useKey) setOpenUses((prev) => ({ ...prev, [useKey]: true }));
    }
    const node = fieldRefs.current.get(resolved.refKey);
    if (node) {
      node.scrollIntoView?.({ behavior: "smooth", block: "center" });
      node.focus?.();
    } else {
      setPendingFocus(resolved.refKey);
    }
  }

  const title = dream ? "梦境条款管理" : "酒店条款管理";
  const showSetupBanner =
    setupOnly && !hideSetupBanner && activeNav !== "旅者档案" && !inProfileHeading;
  // A new editor pre-fills the default body and one use. It has no saved
  // draft yet, so its server-side checklist is navigation, not an error list.
  const checklist = (preview?.missing ?? []).filter((label) => {
    const target = resolveMissingKey(label);
    if (!target) return !dirty;
    if (label.startsWith("处理清单") && edited.has("meta:uses")) return false;
    if (label.endsWith("在线和副本清理期限") && edited.has(`use:${target.useIndex}:archiveDays`))
      return false;
    return !edited.has(target.refKey);
  });
  const missingLabels = new Set(editor?.draft && !ready ? checklist : []);
  const shortFacts = editor?.editor.fields.filter(([k]) => SHORT_FACT_KEYS.has(k)) ?? [];
  const longFacts = editor?.editor.fields.filter(([k]) => !SHORT_FACT_KEYS.has(k)) ?? [];

  function toggleExpanded() {
    const next = !expanded;
    setExpanded(next);
    if (next && !editor && !done) void send("open");
  }

  if (setupOnly && done) {
    return (
      <output>酒店条款第 {done.revision} 版已生效。请退出并重新登录，再按新版条款确认。</output>
    );
  }
  return (
    <section ref={rootRef} tabIndex={-1} className={styles.card} aria-label={title}>
      <div className={styles.header}>
        <div className={styles.headerTitle}>
          <h2>{title}</h2>
          {editor && (
            <FluentBadge appearance="tint" color={current ? "brand" : "warning"}>
              {current ? `已发布第 ${current.revision} 版` : "尚未发布"}
            </FluentBadge>
          )}
          {editor && (
            <FluentBadge appearance="outline" color="subtle">
              {editor.base ? `第 ${editor.base} 次草稿` : "新草稿"}
            </FluentBadge>
          )}
        </div>
        <Button
          className={styles.actionBtn}
          icon={expanded ? <ChevronUpRegular /> : <ChevronDownRegular />}
          aria-expanded={expanded}
          onClick={toggleExpanded}
        >
          {expanded ? "收起条款管理" : "展开条款管理"}
        </Button>
      </div>

      {showSetupBanner && (
        <div className={styles.setupBanner} role="note" data-legal-setup-banner="true">
          <InfoRegular aria-hidden />
          <span>
            {current ? "更新酒店条款" : "首次开店"} ·{" "}
            {ready && !dirty
              ? "第 2 步，复核预览并发布。"
              : "第 1 步，填写运营信息和处理用途，核对后保存草稿。"}
            发布后请退出并重新登录，启用其他管理功能。
          </span>
        </div>
      )}

      {expanded && (
        <div className={styles.editorBody} aria-busy={busy}>
          {done && (
            <>
              <output>
                第 {done.revision} 版已发布。{!dream && "重新登录后按新版本确认。"}
              </output>
              <PolicyView policy={done} />
            </>
          )}

          {editor && draft && context && (
            <>
              <p>
                请核对实际业务、处理流程、适用地区和联系地址。默认正文也需要运营方复核。标有 *
                的均为必填项，草稿不对外生效。
              </p>

              <div className={styles.sectionCard}>
                <div className={styles.sectionHeader}>
                  <h3>正文模式</h3>
                </div>
                <div className="row">
                  {(["default", "custom"] as const).map((mode) => (
                    <Button
                      key={mode}
                      ref={
                        (draft.mode === "custom" ? "custom" : "default") === mode
                          ? registerRef("meta:mode")
                          : undefined
                      }
                      className={styles.actionBtn}
                      disabled={busy}
                      appearance={draft.mode === mode ? "primary" : "secondary"}
                      aria-pressed={draft.mode === mode}
                      onClick={() =>
                        modify({ mode, language: mode === "default" ? "zh-CN" : draft.language })
                      }
                    >
                      {mode === "default" ? "使用默认正文" : "自订正文"}
                    </Button>
                  ))}
                </div>
                {draft.mode !== "custom" && (
                  <Field
                    label="语言标识"
                    hint={
                      draft.language === "zh-CN"
                        ? "默认正文使用简体中文，选择自订正文可修改语言。"
                        : "请选择使用默认正文以恢复简体中文，或选择自订正文修改语言。"
                    }
                    className={styles.singleField}
                  >
                    <Input
                      ref={registerRef("meta:language")}
                      readOnly
                      value={draft.language ?? ""}
                    />
                  </Field>
                )}
                {draft.mode === "custom" && (
                  <div className={styles.longGrid}>
                    <p>保留所有事实表标记。只支持纯文本及加粗，不能加入活动链接、脚本或图片。</p>
                    <Field
                      className={styles.singleField}
                      label="语言标识"
                      required
                      validationState={missingLabels.has("语言") ? "error" : "none"}
                    >
                      <Input
                        ref={registerRef("meta:language")}
                        disabled={busy}
                        value={draft.language}
                        onChange={(_, e) => modify({ language: e.value })}
                      />
                    </Field>
                    <Field label="协议正文" required>
                      <Textarea
                        ref={registerRef("meta:terms")}
                        disabled={busy}
                        value={draft.terms}
                        rows={10}
                        onChange={(_, e) => modify({ terms: e.value })}
                      />
                    </Field>
                    <Field label="隐私正文" required>
                      <Textarea
                        disabled={busy}
                        value={draft.privacy}
                        rows={10}
                        onChange={(_, e) => modify({ privacy: e.value })}
                      />
                    </Field>
                  </div>
                )}
              </div>

              <div className={styles.sectionCard}>
                <div className={styles.sectionHeader}>
                  <h3>运营主体与联络信息</h3>
                  <small>支持与隐私联络请填有效电子邮箱。</small>
                </div>
                <div className={styles.shortGrid} data-legal-grid="short-facts">
                  {shortFacts.map(([key, label]) => {
                    const refKey = `fact:${key}`;
                    const invalid = missingLabels.has(label);
                    return (
                      <Field
                        key={key}
                        label={label}
                        required
                        validationState={invalid ? "error" : "none"}
                        validationMessage={invalid ? `请填写有效的${label}` : undefined}
                      >
                        <Input
                          ref={registerRef(refKey)}
                          data-legal-field={key}
                          type={key === "support" || key === "privacy" ? "email" : "text"}
                          disabled={busy}
                          value={draft.facts[key] ?? ""}
                          onChange={(_, e) => modify({ facts: { ...draft.facts, [key]: e.value } })}
                        />
                      </Field>
                    );
                  })}
                </div>
              </div>

              {longFacts.length > 0 && (
                <div className={styles.sectionCard}>
                  <div className={styles.sectionHeader}>
                    <h3>服务事实与保护说明</h3>
                    <small>未启用的服务也要明确说明。</small>
                  </div>
                  <div className={styles.longGrid}>
                    {longFacts.map(([key, label]) => {
                      const refKey = `fact:${key}`;
                      const invalid = missingLabels.has(label);
                      return (
                        <Field
                          key={key}
                          label={label}
                          required
                          validationState={invalid ? "error" : "none"}
                          validationMessage={invalid ? `请补充${label}` : undefined}
                        >
                          <Textarea
                            ref={registerRef(refKey)}
                            data-legal-field={key}
                            rows={3}
                            disabled={busy}
                            value={draft.facts[key] ?? ""}
                            onChange={(_, e) =>
                              modify({ facts: { ...draft.facts, [key]: e.value } })
                            }
                          />
                        </Field>
                      );
                    })}
                  </div>
                </div>
              )}

              <div className={styles.sectionCard}>
                <div className={styles.sectionHeader}>
                  <h3>个人信息处理用途（{draft.uses.length} 项）</h3>
                  <Button
                    className={styles.actionBtn}
                    ref={registerRef("meta:uses")}
                    icon={<AddRegular />}
                    disabled={busy || draft.uses.length >= 20}
                    onClick={() => {
                      const nextKey = crypto.randomUUID();
                      identify([...keys, nextKey]);
                      setOpenUses((prev) => ({ ...prev, [nextKey]: true }));
                      modify({ uses: [...draft.uses, { optional: false }] });
                    }}
                  >
                    新增用途
                  </Button>
                </div>

                {draft.uses.map((item, index) => {
                  const rowKey = keys[index] ?? String(index);
                  const isOpen = Boolean(openUses[rowKey]);
                  const shortProcess = editor.editor.process.filter(([k]) =>
                    SHORT_PROCESS_KEYS.has(k),
                  );
                  const longProcess = editor.editor.process.filter(
                    ([k]) => !SHORT_PROCESS_KEYS.has(k),
                  );
                  return (
                    <div key={rowKey} className={styles.card}>
                      <div className={styles.sectionHeader}>
                        <strong>
                          处理用途 {index + 1}
                          {item.code ? ` · ${String(item.code)}` : ""}
                        </strong>
                        <div className="row">
                          <Button
                            className={styles.actionBtn}
                            appearance="subtle"
                            icon={isOpen ? <ChevronUpRegular /> : <ChevronDownRegular />}
                            aria-expanded={isOpen}
                            onClick={() =>
                              setOpenUses((prev) => ({ ...prev, [rowKey]: !prev[rowKey] }))
                            }
                          >
                            {isOpen ? "收起" : "编辑"}
                          </Button>
                          <Button
                            className={styles.actionBtn}
                            appearance="subtle"
                            icon={<DeleteRegular />}
                            disabled={busy}
                            onClick={() => {
                              identify(keys.filter((_, i) => i !== index));
                              modify({ uses: draft.uses.filter((_, i) => i !== index) });
                            }}
                          >
                            移除此用途
                          </Button>
                        </div>
                      </div>

                      {isOpen && (
                        <>
                          <div className={styles.shortGrid} data-legal-grid="short-process">
                            {shortProcess.map(([key, label]) => {
                              const refKey = `use:${index}:${key}`;
                              const invalid =
                                missingLabels.has(`用途 ${index + 1} · ${label}`) ||
                                (key === "code" &&
                                  missingLabels.has(`用途 ${index + 1} · 唯一用途编号`));
                              return (
                                <Field
                                  key={key}
                                  label={label}
                                  required
                                  validationState={invalid ? "error" : "none"}
                                >
                                  <Input
                                    ref={registerRef(refKey)}
                                    disabled={busy}
                                    value={String(item[key] ?? "")}
                                    onChange={(_, e) => updatePurpose(index, { [key]: e.value })}
                                  />
                                </Field>
                              );
                            })}
                            {(["onlineDays", "archiveDays"] as const).map((key) => {
                              const refKey = `use:${index}:${key}`;
                              const invalid = missingLabels.has(
                                `用途 ${index + 1} · 在线和副本清理期限`,
                              );
                              return (
                                <Field
                                  key={key}
                                  label={
                                    key === "onlineDays"
                                      ? "在线清理上限（天）"
                                      : "副本清理上限（天）"
                                  }
                                  required
                                  validationState={invalid ? "error" : "none"}
                                >
                                  <Input
                                    ref={registerRef(refKey)}
                                    disabled={busy}
                                    type="number"
                                    min={1}
                                    max={36500}
                                    value={String(item[key] ?? "")}
                                    onChange={(_, e) =>
                                      updatePurpose(index, {
                                        [key]: e.value === "" ? "" : Number(e.value),
                                      })
                                    }
                                  />
                                </Field>
                              );
                            })}
                          </div>

                          <div className={styles.longGrid}>
                            {longProcess.map(([key, label]) => {
                              const refKey = `use:${index}:${key}`;
                              const invalid = missingLabels.has(`用途 ${index + 1} · ${label}`);
                              return (
                                <Field
                                  key={key}
                                  label={label}
                                  required
                                  validationState={invalid ? "error" : "none"}
                                >
                                  <Textarea
                                    ref={registerRef(refKey)}
                                    rows={2}
                                    disabled={busy}
                                    value={String(item[key] ?? "")}
                                    onChange={(_, e) => updatePurpose(index, { [key]: e.value })}
                                  />
                                </Field>
                              );
                            })}
                          </div>

                          <Checkbox
                            ref={registerRef(`use:${index}:optional`)}
                            disabled={busy}
                            checked={item.optional === true}
                            label="可选处理，由旅者另行选择"
                            onChange={(_, e) =>
                              updatePurpose(index, { optional: e.checked === true })
                            }
                          />
                        </>
                      )}
                    </div>
                  );
                })}
              </div>

              <div className={styles.sectionCard}>
                <h3>实际权限与数据流核对</h3>
                <p>
                  以下为当前配置。请逐项核对所用权限、处理内容和接收方，未列明的情况请对照技术详情和实际业务确认。
                </p>
                <div className={styles.flowsBox}>{reviewFlows(context.flows)}</div>
                {current?.context?.flows && current.context.flows !== context.flows && (
                  <>
                    <strong>与已发布配置的变化（＋新增，− 移除）</strong>
                    <div className={styles.flowsBox}>
                      {differences(
                        reviewFlows(current.context.flows),
                        reviewFlows(context.flows),
                      ) || "技术配置有变动，请展开详情复核。"}
                    </div>
                  </>
                )}
                {draft.uses.map((use, i) => (
                  <div key={keys[i]}>
                    <strong>
                      用途 {i + 1} · {use.purpose || "待填写"}
                    </strong>
                    <p>
                      数据 · {use.fields || "待填写"}　接收方 · {use.recipient || "待填写"}
                    </p>
                    <p>
                      权限 · {use.permissions || "待填写"}　拒绝影响 · {use.impact || "待填写"}
                    </p>
                    <p>留存起点与终止条件 · {use.start || "待填写"}</p>
                    <p>
                      清理上限 · 在线 {use.onlineDays || "待填写"} 天，副本{" "}
                      {use.archiveDays || "待填写"} 天
                    </p>
                  </div>
                ))}
                <Button aria-expanded={showFacts} onClick={() => setShowFacts((v) => !v)}>
                  {showFacts ? "收起技术详情" : "展开技术详情"}
                </Button>
                {showFacts && (
                  <>
                    <div className={styles.flowsBox}>{context.flows}</div>
                    <code className={styles.flowsBox}>{context.flowsDigest}</code>
                  </>
                )}
                <Checkbox
                  ref={registerRef("meta:reviewedFlows")}
                  disabled={busy}
                  checked={draft.reviewedFlows === context.flowsDigest}
                  onChange={(_, e) =>
                    modify({ reviewedFlows: e.checked ? context.flowsDigest : "" })
                  }
                  label="已对照实际权限、数据流和接收方核对处理清单"
                />
                <div className="row">
                  <Button
                    className={styles.actionBtn}
                    appearance="primary"
                    disabled={busy}
                    onClick={() => void send("save")}
                  >
                    保存草稿并预览
                  </Button>
                </div>
              </div>

              {!ready && checklist.length > 0 && (
                <section
                  className={editor.draft ? styles.missingBar : styles.sectionCard}
                  aria-label="必填内容定位"
                >
                  <output>
                    {editor.draft
                      ? `上次校验中仍有 ${checklist.length} 个位置待核对，保存后重新检查。`
                      : "填写导航 · 已预选默认正文和简体中文。核对下列各项，保存后检查完整性。"}
                  </output>
                  <div className={styles.missingChips}>
                    {checklist.map((item) =>
                      resolveMissingKey(item) ? (
                        <Button
                          key={item}
                          className={styles.actionBtn}
                          disabled={busy}
                          appearance="secondary"
                          onClick={() => jumpToMissing(item)}
                        >
                          定位：{item}
                        </Button>
                      ) : (
                        <span key={item}>{item}</span>
                      ),
                    )}
                  </div>
                </section>
              )}

              {!dirty && ready && (
                <div className={styles.sectionCard}>
                  <h3>旅者阅读预览</h3>
                  <PolicyView policy={ready} />
                  {current && (
                    <div className="stack">
                      <Button
                        className={styles.actionBtn}
                        appearance="subtle"
                        icon={showDiff ? <ChevronUpRegular /> : <ChevronDownRegular />}
                        aria-expanded={showDiff}
                        onClick={() => setShowDiff((v) => !v)}
                      >
                        {showDiff ? "收起与前版的差异" : "查看与前版的差异"}
                      </Button>
                      {showDiff && (
                        <>
                          <div className={styles.flowsBox}>
                            {differences(current.terms, ready.terms)}
                          </div>
                          <div className={styles.flowsBox}>
                            {differences(current.privacy, ready.privacy)}
                          </div>
                        </>
                      )}
                    </div>
                  )}
                  <Checkbox
                    disabled={busy}
                    label="已完成适用性与内容复核，确认主体、联络渠道、保留期限及接收方准确"
                    checked={confirmed}
                    onChange={(_, e) => setConfirmed(e.checked === true)}
                  />
                  <div className="row">
                    <Button
                      className={styles.actionBtn}
                      appearance="primary"
                      disabled={busy || !confirmed}
                      onClick={() => void send("publish")}
                    >
                      发布本版条款
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}

          {error && <p role="alert">{error}</p>}
          {!dirty && (
            <div className="row">
              <Button
                className={styles.actionBtn}
                disabled={busy}
                onClick={() => void send("open")}
              >
                重新读取条款
              </Button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
