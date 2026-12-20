import { Button, Checkbox, Field, Input, Textarea } from "@fluentui/react-components";
import { useState } from "react";
import { type Policy, PolicyView } from "./LegalView";
import { rpc } from "./connection";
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
export function LegalEditor({ dream, digest }: { dream?: string; digest?: string }) {
  const [keys, identify] = useState<string[]>([]);
  const [editor, load] = useState<Editor>();
  const [draft, update] = useState<Draft>();
  const [error, say] = useState("");
  const [dirty, dirtyState] = useState(false);
  const [busy, wait] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [done, finish] = useState<Policy>();
  const { current, preview, context } = editor ?? {};
  const ready = preview?.snapshot;
  async function send(action: "open" | "save" | "publish") {
    if (busy) return;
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
      identify((data.draft?.uses ?? [{}]).map(() => crypto.randomUUID()));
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
    } catch {
      say("未能完成。请核对发布权限、酒店条款与签名，检查草稿是否已更新。");
    } finally {
      wait(false);
    }
  }
  function modify(change: Partial<Draft>) {
    if (draft) update({ ...draft, ...change });
    dirtyState(true);
    setConfirmed(false);
  }
  function updatePurpose(ix: number, change: Record<string, string | number | boolean>) {
    if (draft) modify({ uses: draft.uses.map((u, i) => (ix === i ? { ...u, ...change } : u)) });
  }
  const title = dream ? "梦境条款管理" : "酒店条款管理";
  return (
    <details
      className="panel"
      onToggle={(e) => {
        if (e.currentTarget.open && !editor && !done) void send("open");
      }}
    >
      <summary>{title}</summary>
      <div className="stack">
        {done && (
          <>
            <output>
              第 {done.revision} 版已发布。{!dream && "重新登录后按新版本确认。"}
            </output>
            <PolicyView policy={done} />
          </>
        )}
        {editor && draft && context && (
          <fieldset disabled={busy} className="stack">
            <legend>
              第 {editor.base} 次草稿 · {current ? `已发布第 ${current.revision} 版` : "尚未发布"}
            </legend>
            <p>
              请核对实际业务、处理流程、适用地区和联系地址。默认正文也需要运营方复核。草稿不对外生效。
            </p>
            <div className="row">
              {(["default", "custom"] as const).map((mode) => (
                <Button
                  key={mode}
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
              <>
                <p>保留所有事实表标记。只支持纯文本及加粗，不能加入活动链接、脚本或图片。</p>
                <Field label="语言标识">
                  <Input
                    value={draft.language}
                    onChange={(_, e) => modify({ language: e.value })}
                  />
                </Field>
                <Field label="协议正文">
                  <Textarea
                    value={draft.terms}
                    rows={10}
                    onChange={(_, e) => modify({ terms: e.value })}
                  />
                </Field>
                <Field label="隐私正文">
                  <Textarea
                    value={draft.privacy}
                    rows={10}
                    onChange={(_, e) => modify({ privacy: e.value })}
                  />
                </Field>
              </>
            )}
            <details>
              <summary>运营主体与服务事实</summary>
              <p>支持与隐私联络请填有效电子邮箱。未启用的服务也要明确说明。</p>
              {editor.editor.fields.map(([key, label]) => (
                <Field key={key} label={label}>
                  <Textarea
                    value={draft.facts[key] ?? ""}
                    onChange={(_, e) => modify({ facts: { ...draft.facts, [key]: e.value } })}
                  />
                </Field>
              ))}
            </details>
            {draft.uses.map((item, index) => (
              <details key={keys[index]}>
                <summary>
                  处理用途 {index + 1}　{String(item.code ?? "")}
                </summary>
                {editor.editor.process.map(([key, label]) => (
                  <Field key={key} label={label}>
                    <Textarea
                      value={String(item[key] ?? "")}
                      onChange={(_, e) => updatePurpose(index, { [key]: e.value })}
                    />
                  </Field>
                ))}
                <Checkbox
                  checked={item.optional === true}
                  label="可选处理，由旅者另行选择"
                  onChange={(_, e) => updatePurpose(index, { optional: e.checked === true })}
                />
                {(["onlineDays", "archiveDays"] as const).map((key) => (
                  <Field
                    key={key}
                    label={key === "onlineDays" ? "在线清理上限（天）" : "副本清理上限（天）"}
                  >
                    <Input
                      type="number"
                      min={1}
                      max={36500}
                      value={String(item[key] ?? "")}
                      onChange={(_, e) => updatePurpose(index, { [key]: Number(e.value) })}
                    />
                  </Field>
                ))}
                <Button
                  onClick={() => {
                    identify(keys.filter((_, i) => i !== index));
                    modify({ uses: draft.uses.filter((_, i) => i !== index) });
                  }}
                >
                  移除此用途
                </Button>
              </details>
            ))}
            <Button
              disabled={draft.uses.length >= 20}
              onClick={() => {
                identify([...keys, crypto.randomUUID()]);
                modify({ uses: [...draft.uses, { optional: false }] });
              }}
            >
              新增用途
            </Button>
            <div className="legal">{context.flows}</div>
            <Checkbox
              checked={draft.reviewedFlows === context.flowsDigest}
              onChange={(_, e) => modify({ reviewedFlows: e.checked ? context.flowsDigest : "" })}
              label="已对照实际权限、数据流和接收方核对处理清单"
            />
            <Button onClick={() => void send("save")}>保存草稿并预览</Button>
            {!dirty && preview && !ready && editor.base > 0 && (
              <output>请补充或核对　{preview.missing.join("、")}</output>
            )}
            {!dirty && ready && (
              <>
                <h3>旅者阅读预览</h3>
                <PolicyView policy={ready} />
                {current && (
                  <details>
                    <summary>查看与前版的差异</summary>
                    <div className="legal">{differences(current.terms, ready.terms)}</div>
                    <div className="legal">{differences(current.privacy, ready.privacy)}</div>
                  </details>
                )}
                <Checkbox
                  label="已完成适用性与内容复核，确认主体、联络渠道、保留期限及接收方准确"
                  checked={confirmed}
                  onChange={(_, e) => setConfirmed(e.checked === true)}
                />
                <Button
                  appearance="primary"
                  disabled={!confirmed}
                  onClick={() => void send("publish")}
                >
                  发布本版条款
                </Button>
              </>
            )}
          </fieldset>
        )}
        {error && <p role="alert">{error}</p>}
        {!dirty && (
          <Button disabled={busy} onClick={() => void send("open")}>
            重新读取条款
          </Button>
        )}
      </div>
    </details>
  );
}
