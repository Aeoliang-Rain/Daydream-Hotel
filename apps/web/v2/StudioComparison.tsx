import { Field, Input } from "@fluentui/react-components";
import { useState } from "react";
import type { Job } from "./CreatorRelease";
import { type Current, isRevision } from "./CreatorSource";

type Preview = {
  digest: string;
  inputSha256: string;
  compiled?: boolean;
  program: { version: string };
};

function sha256(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

export function StudioComparison({
  project,
  local,
  job,
}: {
  project: Current;
  local: Preview;
  job?: Job;
}) {
  const [revision, setRevision] = useState("");
  if (!job) return <small>在下方展开一条构建记录，可与当前预览对照。独立试跑无需选择构建。</small>;
  if (job.dream_id !== project.id || job.status !== "verified" || job.revoked !== false)
    return <p>此记录无法用于对照。请选择当前项目已构建且未撤销的版本。</p>;
  if (
    typeof job.revision !== "string" ||
    !isRevision(job.revision) ||
    !job.recipe ||
    job.recipe.revision !== job.revision ||
    !sha256(job.recipe.source) ||
    !sha256(job.digest) ||
    !sha256(local.inputSha256) ||
    !sha256(local.digest) ||
    !job.version
  )
    return <p>构建记录或预览信息不完整，无法核对。请刷新记录并重新选择运行包。</p>;

  const sameInput = local.inputSha256 === job.recipe.source;
  const samePackage = local.digest === job.digest && local.program.version === job.version;
  const valid = isRevision(revision);
  const message = !samePackage
    ? "预览包与所选构建不同。请核对包摘要和版本。"
    : !sameInput
      ? "包摘要相同，但构建输入不同。请核对原始文件或本机编译时使用的源码。"
      : !revision
        ? "输入与包摘要相同。本地提交尚未填写。"
        : !valid
          ? "请填写完整的本地提交摘要。"
          : revision !== job.revision
            ? "输入与包摘要相同，但手填提交与构建记录不同。"
            : "手填提交、输入摘要和包摘要均与所选构建相同。";
  return (
    <section className="stack" aria-label="预览与构建对照">
      <h3>预览与构建对照</h3>
      <output>{message}</output>
      <Field
        label="本地 Git 提交（选填）"
        hint="手填 40 或 64 位提交摘要。这里只比对数值，无法核实本地仓库或判断能否上架。"
        validationState={revision && (!valid || revision !== job.revision) ? "error" : "none"}
      >
        <Input
          autoComplete="off"
          spellCheck={false}
          value={revision}
          onChange={(_, v) => setRevision(v.value.trim().toLowerCase())}
        />
      </Field>
      <details>
        <summary>查看两份输入与包摘要</summary>
        <pre>
          {[
            `当前预览 · ${local.program.version}`,
            `${local.compiled ? "本机编译输入" : "本地文件"} SHA-256 ${local.inputSha256}`,
            `包摘要 ${local.digest}`,
            "",
            `所选构建 · ${job.version} · ${job.id}`,
            `固定提交 ${job.revision}`,
            `输入 SHA-256 ${job.recipe.source}`,
            `包摘要 ${job.digest}`,
          ].join("\n")}
        </pre>
      </details>
    </section>
  );
}
