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
  current: Policy | null;
  editor: { fields: Fields; process: Fields; template: { terms: string; privacy: string } };
  context: { flows: string; flowsDigest: string };
  preview: { missing: string[]; snapshot?: Policy };
};

function differences(before: string, after: string) {
  const old = new Set(before.split("\n").filter(Boolean));
  const next = new Set(after.split("\n").filter(Boolean));
  return [
    ...[...old].filter((l) => !next.has(l)).map((l) => `− ${l}`),
    ...[...next].filter((l) => !old.has(l)).map((l) => `+ ${l}`),
  ].join("\n");
}

export function LegalEditor({
  dream,
  digest,
  setupOnly = false,
  activeNav,
  hideSetupBanner = false,
}: {
  dream?: string;
  digest?: string;
  setupOnly?: boolean;
  activeNav?: string;
  hideSetupBanner?: boolean;
}) {
  const styles = useStyles();
  const [expanded, setExpanded] = useState(setupOnly);
  const [keys, identify] = useState<string[]>([]);
  const [openUses, setOpenUses] = useState<Record<string, boolean>>({});
  const [showDiff, setShowDiff] = useState(false);
  const [editor, load] = useState<Editor>();
  const [draft, update] = useState<Draft>();
  const [error, say] = useState("");
  const [dirty, dirtyState] = useState(false);
  const [busy, wait] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [done, finish] = useState<Policy>();
  const [focusedField, setFocusedField] = useState("");
  const [pendingFocus, setPendingFocus] = useState<string | null>(null);
  const [inProfileHeading, setInProfileHeading] = useState(false);
  const rootRef = useRef<HTMLElement>(null);
  const fieldRefs = useRef<Map<string, HTMLElement>>(new Map());
  const busyRef = useRef(false);
  const autoOpenedRef = useRef(false);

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
          load(undefined);
          return;
        }
        const data = await rpc<Editor>("legalEditor", scope);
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
        setFocusedField("");
      } catch {
        say("未能完成。请核对发布权限、酒店条款与签名，检查草稿是否已更新。");
      } finally {
        busyRef.current = false;
        wait(false);
      }
    },
    [dream, digest, editor, draft, confirmed, dirty, ready],
  );

  useEffect(() => {
    if (setupOnly && expanded && !editor && !done && !autoOpenedRef.current) {
      autoOpenedRef.current = true;
      void send("open");
    }
  }, [setupOnly, expanded, editor, done, send]);

  useEffect(() => {
    if (!pendingFocus) return;
    const node = fieldRefs.current.get(pendingFocus);
    if (!node) return;
    setPendingFocus(null);
    node.scrollIntoView?.({ behavior: "smooth", block: "center" });
    node.focus?.();
  }, [pendingFocus]);

  function registerRef(key: string) {
    return (el: HTMLElement | null) => {
      if (el) fieldRefs.current.set(key, el);
      else fieldRefs.current.delete(key);
    };
  }

  function modify(change: Partial<Draft>) {
    if (draft) update({ ...draft, ...change });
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
      if (detail === "唯一用途编号") return { refKey: `use:${idx}:code`, useIndex: idx };
      if (detail === "在线和副本清理期限")
        return { refKey: `use:${idx}:onlineDays`, useIndex: idx };
      if (detail === "必要性类型") return { refKey: `use:${idx}:optional`, useIndex: idx };
      const procMatch = editor.editor.process.find(([, text]) => text === detail);
      if (procMatch) return { refKey: `use:${idx}:${procMatch[0]}`, useIndex: idx };
    }
    if (label === "复核实际权限及数据流") return { refKey: "meta:reviewedFlows" };
    if (label === "语言") return { refKey: "meta:language" };
    if (label === "正文及必填事实表") return { refKey: "meta:terms" };
    return null;
  }

  function jumpToMissing(label: string) {
    const resolved = resolveMissingKey(label);
    if (!resolved) return;
    if (resolved.useIndex !== undefined) {
      const useKey = keys[resolved.useIndex];
      if (useKey) setOpenUses((prev) => ({ ...prev, [useKey]: true }));
    }
    setFocusedField(resolved.refKey);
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
  const missingLabels = new Set(!dirty && preview && !ready ? preview.missing : []);
  const shortFacts = editor?.editor.fields.filter(([k]) => SHORT_FACT_KEYS.has(k)) ?? [];
  const longFacts = editor?.editor.fields.filter(([k]) => !SHORT_FACT_KEYS.has(k)) ?? [];

  function toggleExpanded() {
    const next = !expanded;
    setExpanded(next);
    if (next && !editor && !done) void send("open");
  }

  return (
    <section ref={rootRef} className={styles.card} aria-label={title}>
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
              第 {editor.base} 次草稿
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
          <span>请先核对并发布酒店条款，然后退出并重新登录。发布前其他管理功能暂不可用。</span>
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
                {draft.mode === "custom" && (
                  <div className={styles.longGrid}>
                    <p>保留所有事实表标记。只支持纯文本及加粗，不能加入活动链接、脚本或图片。</p>
                    <Field
                      className={styles.singleField}
                      label="语言标识"
                      required
                      validationState={
                        missingLabels.has("语言") || focusedField === "meta:language"
                          ? "error"
                          : "none"
                      }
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
                    const invalid = missingLabels.has(label) || focusedField === refKey;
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
                      const invalid = missingLabels.has(label) || focusedField === refKey;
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
                                  missingLabels.has(`用途 ${index + 1} · 唯一用途编号`)) ||
                                focusedField === refKey;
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
                              const invalid =
                                missingLabels.has(`用途 ${index + 1} · 在线和副本清理期限`) ||
                                focusedField === refKey;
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
                              const invalid =
                                missingLabels.has(`用途 ${index + 1} · ${label}`) ||
                                focusedField === refKey;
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
                <div className={styles.flowsBox}>{context.flows}</div>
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

              {!dirty && preview && !ready && preview.missing.length > 0 && (
                <section className={styles.missingBar} aria-label="缺失必填项定位">
                  <output>
                    尚有 {preview.missing.length} 项必填内容待补充或核对（点击可快速跳转定位）：
                  </output>
                  <div className={styles.missingChips}>
                    {preview.missing.map((item) => (
                      <Button
                        key={item}
                        className={styles.actionBtn}
                        appearance="secondary"
                        onClick={() => jumpToMissing(item)}
                      >
                        定位：{item}
                      </Button>
                    ))}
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
