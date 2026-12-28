import { Button, Field, Input, Select, Textarea } from "@fluentui/react-components";
import { useState } from "react";
import { type Project, developer } from "../../../platform/sdk/src/developer";
import { ReceiptField, parseReceipt } from "./CreatorIdentity";
import { useDecision } from "./Decision";
import { StudioKits } from "./StudioKits";
import { rpc } from "./connection";

export type Run = (fn: () => Promise<unknown>) => void;
export type Current = Project & { about?: string; category?: string; unlisted?: boolean };
export const dev = developer(rpc);
export const isRevision = (value: string) => /^([a-f0-9]{40}|[a-f0-9]{64})$/.test(value);
export function sourceLabel(source: string) {
  return source.startsWith("forgejo:") ? `Forgejo · ${source.split(":").at(-1)}` : source;
}

const fields = [
  ["title", "名称", 90],
  ["slug", "路由短名", 50],
  ["category", "类型", 48],
  ["summary", "简介", 500],
] as const;
type Draft = Record<(typeof fields)[number][0] | "source", string>;
function repository(value: string, local: boolean, extra?: string) {
  const parts = value.split("/");
  if (parts.some((s) => s === "." || s === "..")) return false;
  const segment = (s: string) => /^[A-Za-z0-9._-]{1,100}$/.test(s);
  if (local) return parts.length === 2 && parts.every(segment);
  const base = ["https://github.com", extra].find((site) => site && value.startsWith(`${site}/`));
  if (!base) return false;
  const path = value
    .slice(base.length + 1)
    .replace(/\/$/, "")
    .split("/");
  const project = path[1]?.replace(/\.git$/, "");
  return (
    !!project &&
    project !== "." &&
    project !== ".." &&
    path.every(segment) &&
    (path.length === 2 || (path[2] === "tree" && path[3] === "HEAD" && path.length > 4))
  );
}
const fits = (value: string, max: number) =>
  !!value.trim() && new TextEncoder().encode(value.trim()).length <= max;
const emptyDraft: Draft = { title: "", slug: "", summary: "", category: "", source: "" };

export function NewProject({
  forge,
  publicGitOrigin,
  run,
  created,
}: { forge: boolean; publicGitOrigin?: string; run: Run; created: (id: string) => Promise<void> }) {
  const { ask, dialog } = useDecision();
  const [draft, edit] = useState<Draft>(emptyDraft);
  const [method, mode] = useState("github");
  const [receiptText, enter] = useState("");
  const reset = () => {
    edit(emptyDraft);
    mode("github");
    enter("");
  };
  const local = method === "forgejo";
  const importing = method === "import";
  const receipt = parseReceipt(receiptText);
  const [busy, wait] = useState(false);
  const source = draft.source.trim();
  const repo =
    repository(source, local, publicGitOrigin) &&
    fits(source, local ? 504 : 512) &&
    (!local || forge);
  const supported = publicGitOrigin ? `GitHub 或 ${publicGitOrigin}` : "GitHub";
  const ok = (field: (typeof fields)[number][0], max: number) =>
    fits(draft[field], max) && (field !== "slug" || /^[a-z0-9-]+$/.test(draft.slug));
  const valid = (importing ? !!receipt : repo) && fields.every(([k, , n]) => ok(k, n));
  return (
    <form
      className="creatorForm stack"
      onSubmit={(event) => {
        event.preventDefault();
        if (!valid || busy) return;
        wait(true);
        run(async () => {
          try {
            const { title, slug, summary, category } = draft;
            const result =
              importing && receipt
                ? await dev.importOrigin(receipt, { title, slug, summary, category })
                : await dev.create({ ...draft, source: local ? `forgejo:${source}` : source });
            reset();
            await created(result.id);
          } finally {
            wait(false);
          }
        });
      }}
    >
      <div>
        <h2>创建梦境</h2>
        <p>酒店为每个项目分配独立编号。先登记源码，再选择固定提交构建。</p>
      </div>
      <StudioKits />
      <div className="creatorFields">
        {fields.map(([k, label, max]) => {
          const invalid = !!draft[k] && !ok(k, max);
          const props = {
            name: k,
            required: true,
            disabled: busy,
            value: draft[k],
            maxLength: max,
          };
          return (
            <Field
              key={k}
              className={k === "summary" ? "creatorSpan" : undefined}
              label={label}
              required
              hint={k === "slug" ? "用于大厅路由。仅限小写英文字母、数字和短横线。" : undefined}
              validationState={invalid ? "error" : "none"}
              validationMessage={
                invalid
                  ? k === "slug"
                    ? "请检查短名格式。"
                    : `请填写内容，最多 ${max} 个 UTF-8 字节。`
                  : undefined
              }
            >
              {k === "summary" ? (
                <Textarea
                  {...props}
                  rows={2}
                  onChange={(_, v) => edit({ ...draft, [k]: v.value })}
                />
              ) : (
                <Input {...props} onChange={(_, v) => edit({ ...draft, [k]: v.value })} />
              )}
            </Field>
          );
        })}
      </div>
      <Field label="来源">
        <Select
          value={method}
          disabled={busy}
          onChange={(_, v) => {
            mode(v.value);
            enter("");
            edit({ ...draft, source: "" });
          }}
        >
          <option value="github">公开仓库</option>
          <option value="import">从其他酒店导入</option>
          {(forge || local) && (
            <option disabled={!forge} value="forgejo">
              酒店 Forgejo 仓库
            </option>
          )}
        </Select>
      </Field>
      {importing ? (
        <ReceiptField text={receiptText} change={enter} busy={busy} />
      ) : (
        <Field
          required
          label={local ? "Forgejo 作者与仓库名" : "公开仓库地址"}
          hint={
            local
              ? "只填写作者和仓库名。私有来源还须符合酒店的发布策略。"
              : `支持 ${supported}。请在仓库根目录放置 dream.json，或在地址末尾添加 /tree/HEAD/目录。`
          }
          validationState={source && !repo ? "error" : "none"}
          validationMessage={
            source && !repo
              ? local
                ? "请按 作者/仓库名 填写，确认酒店已启用 Forgejo。"
                : `请填写 ${supported} 的公开仓库地址，去掉令牌、查询参数和分支。`
              : undefined
          }
        >
          <Input
            name="source"
            required
            disabled={busy}
            maxLength={512}
            autoComplete="off"
            spellCheck={false}
            value={draft.source}
            placeholder={local ? "owner/project" : "https://github.com/owner/project"}
            onChange={(_, v) => edit({ ...draft, source: v.value })}
          />
        </Field>
      )}
      {dialog}
      {(receiptText || Object.values(draft).some(Boolean)) && (
        <Button
          type="button"
          disabled={busy}
          onClick={async () => {
            if (await ask("放弃创建草稿并清空本次填写的字段？")) reset();
          }}
        >
          放弃草稿
        </Button>
      )}
      <Button appearance="primary" type="submit" disabled={!valid || busy}>
        {busy ? "正在创建…" : importing ? "导入梦境" : "创建项目"}
      </Button>
    </form>
  );
}
