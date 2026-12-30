import { Button, Checkbox, Field, Input, Select } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import { type Build, type PrivacyCorrection, developer } from "../../../platform/sdk/src/developer";
import { validResourcePrivacy } from "../../../platform/sdk/src/privacy-declaration";
import { type Program, supportsProgram } from "../../../platform/sdk/src/program";
import type { PublishedTables } from "../../../platform/sdk/src/records";
import { type Current, type Run, dev } from "./CreatorSource";
import { useDecision } from "./Decision";
import { LegalEditor } from "./LegalEditor";
import { StudioTools } from "./StudioTools";
import { effects, tableModes, tablePermissions } from "./TableDescriptions";
import { rpc } from "./connection";

export type Job = Build;
type Release = {
  digest: string;
  revision: string;
  manifest: Program;
  recordTables?: PublishedTables;
};
const levels = { frontend: "前端", local: "本地模块", cloud: "云函数" };
const changes = {
  compatible: ["兼容更新", "允许当前版本继续运行，提示旅者使用新版。"],
  deadline: ["限期更新", "在截止时间前提醒更新。到期后当前版本停止服务。"],
  force: ["强制更新", "当前版本的后续请求会被拒绝。请给旅者预留保存草稿的机会。"],
  revoke: ["紧急撤销当前版本", "立即停用当前包，且不能再发布该包。"],
} as const;
type Plan = keyof typeof changes;

export function ManifestReview({
  manifest: m,
  recordTables,
}: { manifest: Release["manifest"]; recordTables?: PublishedTables }) {
  const program = m;
  return (
    <div className="creatorDetails">
      <strong>
        {m.version} · {m.format}
      </strong>
      <p>
        SDK {m.sdkVersion} · 协议 {m.protocolVersion} · 清单格式 {m.manifestVersion}
      </p>
      {program && (
        <>
          <section>
            <h2>模块与依赖</h2>
            {Object.entries(program.layers).map(([k, layer]) => (
              <details key={k}>
                <summary>
                  {levels[layer.role]} · <bdi>{k}</bdi> · {layer.version} · 接口 {layer.interface}
                </summary>
                <p>
                  方式 {layer.kind} · 依赖{" "}
                  {Object.entries(layer.requires)
                    .map(([key, v]) => `${key} v${v}`)
                    .join("、") || "无"}
                </p>
                <code>SHA-256 {layer.sha256}</code>
              </details>
            ))}
          </section>
          <section>
            <h2>能力与动作</h2>
            <p>
              必需 {program.requirements.required.join("、") || "无"} · 可选{" "}
              {program.requirements.optional.join("、") || "无"}
            </p>
            {program.actions.map((a) => (
              <details key={a.name}>
                <summary>
                  {a.name} v{a.version} · {a.permission}
                </summary>
                <p>
                  来源 {a.layer} · 受众 {a.audience.join("、")} · 风险 {a.risk} · 副作用{" "}
                  {a.sideEffect}
                </p>
                <p>
                  输入 {Object.keys(a.input).join("、") || "无"} · 输出{" "}
                  {Object.keys(a.output).join("、") || "无"}
                </p>
                {(a.cloud?.operation === "record" || a.cloud?.operation === "merge") && (
                  <p>
                    表 {a.cloud.resource}.{a.cloud.table} ·{" "}
                    {a.cloud.operation === "record" ? effects[a.cloud.verb] : "合并"}
                    {" · "}
                    {a.cloud.elevate?.length
                      ? `申请额外权限 ${a.cloud.elevate.map((v) => effects[v]).join("、")}`
                      : "仅使用调用者权限"}
                  </p>
                )}
                {a.cloud?.operation === "connector" && (
                  <p>
                    外发至 <bdi>{a.cloud.target}</bdi> ·{" "}
                    {a.sideEffect === "external"
                      ? "零费用代发，单独授权"
                      : `每次最多 ${a.cloud.ceiling} 计费单位`}
                  </p>
                )}
              </details>
            ))}
          </section>
          <section>
            <h2>数据与隐私</h2>
            {!program.resources.length && <p>未声明数据库或文件夹。</p>}
            {program.resources.map((r) => (
              <div key={r.id} className="creatorResource">
                <strong>
                  <bdi>{r.label}</bdi> · {r.location === "cloud" ? "云端" : "本地"}
                  {r.kind === "folder" ? "文件夹" : "数据库"} ·{" "}
                  {r.classification === "private" ? "隐私" : "普通"}
                </strong>
                {!validResourcePrivacy(r) ? (
                  <p role="alert">请在源码中逐项说明隐私数据的用途和具体内容，修订后重新构建。</p>
                ) : (
                  <>
                    {r.privacy && (
                      <>
                        <p>用途 · {r.privacy.purpose}</p>
                        <p>具体内容 · {r.privacy.contents.join("、")}</p>
                      </>
                    )}
                    {r.schema?.kv && <p>存储方式 · 键值记录</p>}
                    {Object.entries(r.schema?.tables ?? {}).map(([table, description]) => {
                      const resolved = recordTables?.[r.id]?.[table];
                      const mode = resolved?.mode ?? description.mode ?? "strict";
                      const permission = resolved?.permission ?? description.permission ?? "own";
                      return (
                        <p key={table}>
                          表 {table} ·{" "}
                          {Object.keys(description.columns ?? {}).join("、") || "动态字段"}
                          {" · "}
                          {tableModes[mode]}结构 · {tablePermissions[permission]}
                        </p>
                      );
                    })}
                  </>
                )}
                <small>
                  编号 {r.id} · {r.encrypted ? "已声明加密" : "未声明加密"}
                  {r.privacy && ` · 隐私声明修订 ${r.privacy.revision}`}
                </small>
              </div>
            ))}
          </section>
        </>
      )}
    </div>
  );
}

function release(dream: string, digest: string, signal: AbortSignal) {
  return developer((cmd, data) => rpc(cmd, data, signal))
    .releaseDetails(dream, digest)
    .then((raw) => {
      const info = raw as unknown as Release;
      if (
        info.digest !== digest ||
        !info.manifest?.version ||
        !supportsProgram({ ...info.manifest })
      )
        throw Error("UNVERIFIED_BUILD");
      return info;
    });
}
function differences(candidate: Release, current?: Release) {
  const summarize = ({ manifest: m }: Release) => {
    return [
      ...m.requirements.required.map((x) => `必需 ${x}`),
      ...m.requirements.optional.map((x) => `可选 ${x}`),
      ...m.actions.map((a) => `动作 ${a.name} v${a.version} · ${a.permission} · ${a.sideEffect}`),
      ...m.resources.flatMap((r) =>
        Object.entries(r.schema?.tables ?? {}).map(([id, t]) =>
          [
            "表",
            `${r.id}.${id}`,
            `${tableModes[t.mode ?? "strict"]}结构`,
            tablePermissions[t.permission ?? "own"],
          ].join(" · "),
        ),
      ),
      ...m.actions.flatMap((a) =>
        a.cloud?.operation === "record" || a.cloud?.operation === "merge"
          ? [
              [
                "表操作",
                a.name,
                `${a.cloud.resource}.${a.cloud.table}`,
                a.cloud.operation === "merge" ? "合并" : effects[a.cloud.verb],
                a.cloud.elevate?.map((v) => effects[v]).join("、") || "仅使用调用者权限",
              ].join(" · "),
            ]
          : [],
      ),
      ...m.resources.map(
        (r) =>
          `数据 ${r.id} · ${r.location} · ${r.classification} · 隐私修订 ${r.privacy?.revision ?? 0}`,
      ),
    ];
  };
  const now = new Set(summarize(candidate));
  const old = new Set(current ? summarize(current) : []);
  return {
    added: [...now].filter((v) => !old.has(v)),
    removed: [...old].filter((v) => !now.has(v)),
  };
}

// Only the hotel can verify the durable scope history. A plausible typo
// still requires an explicit review of this exact pair of signed packages.
export function correctionReview(candidate: Release, previous?: Release) {
  const notices: {
    receipt: PrivacyCorrection;
    label: string;
    before: string[];
    after: string[];
    eligible: boolean;
  }[] = [];
  if (!previous) return notices;
  const current = previous.manifest.resources;
  for (const next of candidate.manifest.resources) {
    const old = current.find((r) => r.id === next.id && r.location === next.location);
    if (!old?.privacy || !next.privacy || !validResourcePrivacy(next) || !validResourcePrivacy(old))
      continue;
    const before = old.privacy.contents;
    const after = next.privacy.contents;
    if (
      old.privacy.revision < next.privacy.revision ||
      (old.privacy.revision === next.privacy.revision &&
        JSON.stringify(before) === JSON.stringify(after) &&
        old.privacy.purpose === next.privacy.purpose)
    )
      continue;
    let different = 0;
    const eligible =
      old.privacy.revision === next.privacy.revision &&
      old.kind === next.kind &&
      old.encrypted === next.encrypted &&
      old.access === next.access &&
      old.privacy.purpose === next.privacy.purpose &&
      before.length === after.length &&
      before.every((content, index) => {
        const original = Array.from(content);
        const changed = Array.from(after[index] ?? "");
        if (original.length !== changed.length) return false;
        different += changed.filter((char, i) => original[i] !== char).length;
        return different <= 1;
      }) &&
      different === 1;
    notices.push({
      receipt: { resource: next.id, fromDigest: previous.digest, toDigest: candidate.digest },
      label: next.label,
      before,
      after,
      eligible,
    });
  }
  return notices;
}

export function CreatorRelease({
  job,
  project,
  run,
  changed,
  debug,
}: { job: Job; project: Current; run: Run; changed: () => Promise<void>; debug: boolean }) {
  const digest = job.digest;
  const base = project.current_digest;
  const [plan, set] = useState<Plan>("compatible");
  const [deadline, until] = useState("");
  const [info, show] = useState<{ candidate: Release; previous?: Release }>();
  const [error, failed] = useState(false);
  const [attempt, retry] = useState(0);
  const [busy, wait] = useState(false);
  const [attested, mark] = useState<string[]>([]);
  const [note, announce] = useState("");
  const [terms, setTerms] = useState<"checking" | "ready" | "missing" | "stale" | "unknown">(
    "checking",
  );
  const [check, checkAgain] = useState(0);
  const [openRequest, openTerms] = useState(0);
  const [confirmStatus, requireRefresh] = useState(false);
  const current = base === digest;
  const { ask, dialog } = useDecision();
  const live = useRef(true);
  useEffect(() => {
    void attempt;
    live.current = true;
    const controller = new AbortController();
    const { signal } = controller;
    failed(false);
    mark([]);
    announce("");
    show(undefined);
    if (digest)
      Promise.all([
        release(project.id, digest, signal),
        base && !current ? release(project.id, base, signal) : undefined,
      ]).then(
        ([candidate, previous]) => {
          if (signal.aborted) return;
          if (
            candidate.revision !== job.revision ||
            (job.version && candidate.manifest.version !== job.version)
          ) {
            failed(true);
            return;
          }
          show({ candidate, previous });
        },
        () => {
          if (!signal.aborted) failed(true);
        },
      );
    return () => {
      live.current = false;
      controller.abort();
    };
  }, [job.revision, job.version, project.id, digest, base, current, attempt]);
  useEffect(() => {
    if (!digest || !info || current || debug || job.revoked) return;
    const controller = new AbortController();
    const { signal } = controller;
    void check;
    setTerms("checking");
    announce("");
    const scope = { dream: project.id, digest };
    void rpc<{ snapshot: { scope: string } }>("legalRead", scope, signal).then(
      (result) => {
        if (!signal.aborted)
          setTerms(result?.snapshot?.scope === `${project.id}@${digest}` ? "ready" : "unknown");
      },
      (e) => {
        if (signal.aborted) return;
        if (e instanceof Error && e.message === "POLICY_NOT_PUBLISHED") setTerms("missing");
        else if (e instanceof Error && e.message === "LEGAL_REVIEW_STALE") setTerms("stale");
        else setTerms("unknown");
      },
    );
    return () => controller.abort();
  }, [info, digest, project.id, current, debug, job.revoked, check]);
  const cutoff = Math.floor(Date.parse(deadline) / 1000);
  const timeOK = () => plan !== "deadline" || (cutoff > Date.now() / 1000 && cutoff < 4102444800);
  if (!digest || job.status !== "verified") return null;
  if (error)
    return (
      <div className="row">
        <output>无法核验此版本或当前发布包，请先检查构建记录。</output>
        <Button onClick={() => retry((v) => v + 1)}>重新核验</Button>
      </div>
    );
  if (
    !info ||
    info.candidate.digest !== digest ||
    (!current && (info.previous?.digest ?? null) !== (base ?? null))
  )
    return <output>正在核验签名与版本…</output>;
  const { candidate, previous } = info;
  const delta = differences(candidate, previous);
  const resources =
    candidate.manifest.format === "daydream.dream/1" ? candidate.manifest.resources : [];
  const corrections = correctionReview(candidate, previous);
  const reviewed =
    resources.every(validResourcePrivacy) &&
    corrections.every(
      ({ eligible, receipt }) => eligible && attested.includes(JSON.stringify(receipt)),
    );
  const privacyReview = resources.some((r) => r.classification === "private")
    ? "发布前请确认声明与实际存储字段及文件内容一致，新增用途已独立存放，新增内容类别已更新声明修订号。"
    : "";

  const name = job.published ? "重新发布" : "发布";
  const submit = async () => {
    if (
      !reviewed ||
      terms !== "ready" ||
      confirmStatus ||
      !timeOK() ||
      !live.current ||
      busy ||
      current ||
      !digest ||
      job.revoked ||
      debug
    )
      return;
    wait(true);
    announce("");
    let published = false;
    const policy = base ? plan : "compatible";
    const limit =
      policy === "deadline"
        ? new Date(cutoff * 1000).toLocaleString("zh-CN", { hour12: false })
        : "";
    const source = previous
      ? `替换 ${previous.manifest.version}，采用${changes[policy][0]}${limit}。`
      : "此版本将成为当前上架版本。";
    try {
      if (
        !(await ask(
          `确认${name}「${project.title}」${candidate.manifest.version}？${source}提交 ${job.revision}，包摘要 ${digest}。${privacyReview}`,
        )) ||
        !live.current
      )
        return;
      if (!timeOK()) {
        announce("截止时间已经过去，请重新选择。");
        return;
      }
      await dev.publish(
        project.id,
        digest,
        base,
        policy,
        policy === "deadline" ? cutoff : undefined,
        corrections.map((c) => c.receipt),
      );
      published = true;
      requireRefresh(true);
      await changed();
    } catch (e) {
      if (published) {
        announce("上架已成功。项目记录未刷新，请重新读取。");
        throw e;
      }
      if (e instanceof Error && e.message === "POLICY_NOT_PUBLISHED") {
        setTerms("missing");
        return;
      }
      if (e instanceof Error && e.message === "LEGAL_REVIEW_STALE") {
        setTerms("stale");
        return;
      }
      if (e instanceof Error && e.message === "WRITE_CONFLICT") {
        announce("当前版本已变化。请刷新，重新核对版本和策略。");
        return;
      }
      if (
        e instanceof Error &&
        [
          "PRIVACY_REVISION_REQUIRED",
          "PRIVACY_CORRECTION_REVIEW_REQUIRED",
          "PRIVACY_CONTEXT_CHANGED",
        ].includes(e.message)
      ) {
        announce(
          "酒店未通过隐私修订核验。请对照已发布版本，新增内容类别需提高声明修订号，新增用途请独立存放。",
        );
        return;
      }
      const reason = e instanceof Error ? e.message : "";
      if (reason === "DEADLINE") {
        announce("更新截止时间无效，请重新选择未来的日期。");
        return;
      }
      if (reason === "ALREADY_CURRENT") {
        announce("该包已是当前上架版本，请刷新项目。");
        requireRefresh(true);
        return;
      }
      if (reason === "DATA_MIGRATION_REQUIRED") {
        announce("需先完成数据迁移。请前往迁移页核对当前结构与目标版本。");
        return;
      }
      if (
        [
          "BUILD_REQUIRED",
          "VERSION_REVOKED",
          "PROTOCOL_DISABLED",
          "PROTOCOL_HELD",
          "PROTOCOL_INCOMPATIBLE",
          "DENIED",
          "PROCESSING_LIMITED",
          "VAULT_UNAVAILABLE",
          "BUILD_SETTINGS_CHANGED",
          "RUST_DISABLED",
          "WASM_DISABLED",
          "FORGE_DISABLED",
          "SOURCE_RECHECK_REQUIRED",
          "DATA_WRITES_BUSY",
          "SDK_INCOMPATIBLE",
          "MANIFEST_INCOMPATIBLE",
          "INVALID",
          "POLICY",
          "SIGNED_OUT",
          "ACCOUNT_CHANGED",
          "LEGAL_LOGIN_REQUIRED",
        ].includes(reason)
      ) {
        announce("酒店拒绝本次上架，请核对发布资格、构建与版本要求。");
      } else {
        requireRefresh(true);
        announce("发布状态未确认。请刷新项目并核对上架记录。");
      }
      throw e;
    } finally {
      if (live.current) wait(false);
    }
  };
  return (
    <section className="creatorReview stack">
      {dialog}
      <h2>版本详情 · 签名已核验</h2>
      <code>包摘要 {digest}</code>
      {!debug && (
        <StudioTools
          key={`tools-${digest}${base ?? ""}`}
          dream={project.id}
          digest={digest}
          revision={job.revision}
          base={base}
          publishable={
            !current && !job.revoked && reviewed && !corrections.length && terms === "ready"
          }
        />
      )}
      <ManifestReview manifest={candidate.manifest} recordTables={candidate.recordTables} />
      <LegalEditor
        key={digest}
        dream={project.id}
        digest={digest}
        openRequest={openRequest}
        onPublished={() => checkAgain((v) => v + 1)}
      />
      {!current && previous && (
        <div>
          <strong>与当前版本 {previous.manifest.version} 比较</strong>
          <p>新增声明 · {delta.added.join("、") || "无"}</p>
          <p>移除声明 · {delta.removed.join("、") || "无"}</p>
          <small>
            以上对比覆盖所需能力、动作权限与数据类别。请另行核对字段和迁移计划。重新发布旧包不会回档数据。
          </small>
        </div>
      )}
      {current ? (
        <p>这是当前上架版本。</p>
      ) : job.revoked ? (
        <p>该包已经撤销，无法重新发布。</p>
      ) : (
        !debug && (
          <>
            {corrections.map(({ receipt, label, before, after, eligible }) => {
              const key = JSON.stringify(receipt);
              return (
                <section key={key} className="creatorResource">
                  <strong>
                    核对隐私声明 · <bdi>{label}</bdi> · {receipt.resource}
                  </strong>
                  <p>
                    原声明 · <bdi>{before.join("、")}</bdi>
                  </p>
                  <p>
                    新声明 · <bdi>{after.join("、")}</bdi>
                  </p>
                  {eligible ? (
                    <>
                      <p>
                        已有免问选择可能继续生效。新增内容类别必须提高隐私声明修订号，新增用途请独立存放。
                      </p>
                      <Checkbox
                        disabled={busy}
                        label={`我已核对「${label}」的两份清单，仅修正错字，实际数据范围没有变化`}
                        checked={attested.includes(key)}
                        onChange={(_, data) =>
                          mark((old) =>
                            data.checked === true ? [...old, key] : old.filter((k) => k !== key),
                          )
                        }
                      />
                    </>
                  ) : (
                    <p role="alert">
                      此变更无法按错字修正发布。请检查声明修订号和用途，修改后重新构建。
                    </p>
                  )}
                </section>
              );
            })}
            {base && (
              <>
                <Field label="更新策略" hint={changes[plan][1]}>
                  <Select disabled={busy} value={plan} onChange={(_, v) => set(v.value as Plan)}>
                    {Object.entries(changes).map(([k, [label]]) => (
                      <option key={k} value={k}>
                        {label}
                      </option>
                    ))}
                  </Select>
                </Field>
                {plan === "deadline" && (
                  <Field
                    required
                    label="请在此时间前更新（本地时间）"
                    hint="请选择未来的时间，最晚到 2099 年底。"
                  >
                    <Input
                      type="datetime-local"
                      disabled={busy}
                      value={deadline}
                      onChange={(_, v) => until(v.value)}
                    />
                  </Field>
                )}
              </>
            )}
            {!confirmStatus && terms !== "ready" && (
              <div className="row">
                <output>
                  {terms === "checking"
                    ? "正在核对本版梦境条款…"
                    : terms === "missing"
                      ? "本版尚未发布有效的梦境条款。请先发布本版条款，再上架。"
                      : terms === "stale"
                        ? "实际接收方已变化。请重新核对并发布本版梦境条款。"
                        : "暂时无法核对本版梦境条款，请检查连接后重试。"}
                </output>
                {(terms === "missing" || terms === "stale") && (
                  <Button onClick={() => openTerms((n) => n + 1)}>前往梦境条款管理</Button>
                )}
                {terms !== "checking" && (
                  <Button onClick={() => checkAgain((n) => n + 1)}>重新核对条款</Button>
                )}
              </div>
            )}
            <Button
              appearance="primary"
              disabled={!reviewed || terms !== "ready" || confirmStatus || busy || !timeOK()}
              onClick={() => run(submit)}
            >
              {name}
            </Button>
            {note && <output>{note}</output>}
          </>
        )
      )}
    </section>
  );
}
