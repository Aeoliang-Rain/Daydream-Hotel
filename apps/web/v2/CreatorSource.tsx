import { Button, Field, Input, Select, Textarea } from "@fluentui/react-components";
import { useState } from "react";
import { type Project, developer } from "../../../platform/sdk/src/developer";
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
function repository(value: string, local: boolean) {
  const parts = value.split("/");
  if (parts.some((s) => s === "." || s === "..")) return false;
  const segment = (s: string) => /^[A-Za-z0-9._-]{1,100}$/.test(s);
  if (local) return parts.length === 2 && parts.every(segment);
  if (!value.startsWith("https://github.com/")) return false;
  const path = value
    .slice("https://github.com/".length)
    .replace(/\/$/, "")
    .replace(/\.git$/, "")
    .split("/");
  return (
    path.every(segment) &&
    (path.length === 2 || (path[2] === "tree" && path[3] === "HEAD" && path.length > 4))
  );
}
const fits = (value: string, max: number) =>
  !!value.trim() && new TextEncoder().encode(value.trim()).length <= max;
export function NewProject({
  forge,
  run,
  created,
}: { forge: boolean; run: Run; created: (id: string) => Promise<void> }) {
  const [draft, edit] = useState<Draft>({
    title: "",
    slug: "",
    summary: "",
    category: "",
    source: "",
  });
  const [local, mode] = useState(false);
  const [busy, wait] = useState(false);
  const source = draft.source.trim();
  const repo = repository(source, local) && fits(source, local ? 504 : 512) && (!local || forge);
  const ok = (field: (typeof fields)[number][0], max: number) =>
    fits(draft[field], max) && (field !== "slug" || /^[a-z0-9-]+$/.test(draft.slug));
  const valid = repo && fields.every(([k, , n]) => ok(k, n));
  return (
    <form
      className="creatorForm stack"
      onSubmit={(event) => {
        event.preventDefault();
        if (!valid || busy) return;
        wait(true);
        run(async () => {
          try {
            const result = await dev.create({
              ...draft,
              source: local ? `forgejo:${source}` : source,
            });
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
      {(forge || local) && (
        <Field label="来源">
          <Select
            value={local ? "forgejo" : "github"}
            disabled={busy}
            onChange={(_, v) => {
              mode(v.value === "forgejo");
              edit({ ...draft, source: "" });
            }}
          >
            <option value="github">公开 GitHub 仓库</option>
            <option disabled={!forge} value="forgejo">
              酒店 Forgejo 仓库
            </option>
          </Select>
        </Field>
      )}
      <Field
        required
        label={local ? "Forgejo 作者与仓库名" : "公开 GitHub 仓库地址"}
        hint={
          local
            ? "只填写作者和仓库名。私有来源还须符合酒店的发布策略。"
            : "仓库根目录需有 dream.json。子目录可用 /tree/HEAD/目录，版本由构建时的提交摘要决定。"
        }
        validationState={source && !repo ? "error" : "none"}
        validationMessage={
          source && !repo
            ? local
              ? "请按 作者/仓库名 填写，确认酒店已启用 Forgejo。"
              : "请使用公开 GitHub 仓库地址，去掉令牌、查询参数和分支。"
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
      <Button appearance="primary" type="submit" disabled={!valid || busy}>
        {busy ? "正在创建…" : "创建项目"}
      </Button>
    </form>
  );
}
