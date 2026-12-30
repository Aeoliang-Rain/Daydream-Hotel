import { Button, Field, Input, Textarea } from "@fluentui/react-components";
import { useState } from "react";
import type { OriginReceipt } from "../../../platform/sdk/src/developer";
import type { Current, Run, dev } from "./CreatorSource";

const fields = [
  "instanceId",
  "immutableUpstreamAppId",
  "source",
  "revision",
  "packageManifestDigest",
  "format",
  "signature",
] as const;

export function parseReceipt(text: string): OriginReceipt | undefined {
  try {
    const value = JSON.parse(text);
    if (
      !value ||
      value.format !== "daydream.dream/1" ||
      Object.keys(value).length !== fields.length ||
      !fields.every((k) => typeof value[k] === "string" && value[k].length) ||
      !/^[a-f0-9]{64}$/.test(value.packageManifestDigest) ||
      !/^([a-f0-9]{40}|[a-f0-9]{64})$/.test(value.revision)
    )
      return;
    return value;
  } catch {
    return;
  }
}

function OriginInfo({ receipt }: { receipt: OriginReceipt }) {
  return (
    <div className="stack" style={{ overflowWrap: "anywhere" }}>
      <small>
        来源酒店 <code>{receipt.instanceId}</code>
      </small>
      <small>
        上游梦境 <code>{receipt.immutableUpstreamAppId}</code>
      </small>
      <small>
        公开仓库 <bdi>{receipt.source}</bdi>
      </small>
      <small>
        固定提交 <code>{receipt.revision}</code>
      </small>
      <small>
        包摘要 <code>{receipt.packageManifestDigest}</code>
      </small>
    </div>
  );
}
export function ReceiptField({
  text,
  change,
  busy,
  current,
}: {
  text: string;
  change: (s: string) => void;
  busy: boolean;
  current?: OriginReceipt;
}) {
  const receipt = parseReceipt(text);
  const wrong = current && receipt && !sameOrigin(current, receipt);
  const issue = wrong
    ? "来源与当前梦境不符。"
    : text && !receipt
      ? "请粘贴完整的来源凭据。"
      : undefined;
  return (
    <>
      <Field
        label={current ? "新版来源凭据" : "来源凭据"}
        required
        validationState={issue ? "error" : "none"}
        validationMessage={issue}
        hint="由来源酒店的创建者从「身份与来源」导出。酒店将校验签名，导入后仍需本地构建和发布。"
      >
        <Textarea
          rows={3}
          maxLength={4096}
          disabled={busy}
          spellCheck={false}
          value={text}
          onChange={(_, v) => change(v.value)}
        />
      </Field>
      {receipt && !wrong && <OriginInfo receipt={receipt} />}
    </>
  );
}

function sameOrigin(a: OriginReceipt, b: OriginReceipt) {
  return (
    a.instanceId === b.instanceId &&
    a.immutableUpstreamAppId === b.immutableUpstreamAppId &&
    a.source === b.source
  );
}

export function CreatorIdentity({
  project,
  run,
  refresh,
  tools,
}: {
  project: Current;
  run: Run;
  refresh: () => Promise<void>;
  tools: typeof dev;
}) {
  const [slug, rename] = useState(project.slug);
  const [text, edit] = useState("");
  const [saved, show] = useState<OriginReceipt>();
  const [busy, wait] = useState(false);
  const [notice, tell] = useState("");
  const next = parseReceipt(text);
  const { origin, id } = project;
  const execute = (work: () => Promise<void>) => {
    if (busy) return;
    wait(true);
    tell("");
    run(async () => {
      try {
        await work();
      } finally {
        wait(false);
      }
    });
  };
  return (
    <details className="creatorBuildForm">
      <summary>身份与来源</summary>
      <div className="stack">
        <small>
          本地梦境 <code>{id}</code>
        </small>
        <Field label="路由短名" hint="修改后旧路由失效。梦境编号、授权和数据保留。">
          <Input value={slug} maxLength={50} disabled={busy} onChange={(_, v) => rename(v.value)} />
        </Field>
        <div>
          <Button
            disabled={busy || slug === project.slug || !/^[a-z0-9-]{1,50}$/.test(slug)}
            onClick={() =>
              execute(async () => {
                await tools.renameDream(id, project.slug, slug);
                await refresh();
                tell("路由已更新。");
              })
            }
          >
            保存路由
          </Button>
        </div>
        {origin && (
          <>
            <h3>上游来源</h3>
            <OriginInfo receipt={origin} />
            <ReceiptField text={text} change={edit} busy={busy} current={origin} />
            <div>
              <Button
                disabled={
                  busy ||
                  !next ||
                  !sameOrigin(next, origin) ||
                  next.packageManifestDigest === origin.packageManifestDigest
                }
                onClick={() =>
                  execute(async () => {
                    if (!next) return;
                    await tools.importOrigin(next, {
                      dream: id,
                      base: origin.packageManifestDigest,
                    });
                    edit("");
                    await refresh();
                    tell("已更新来源。请核对新提交，再构建和发布。");
                  })
                }
              >
                更新来源
              </Button>
            </div>
          </>
        )}
        {project.current_digest && !project.unlisted && !project.source.startsWith("forgejo:") && (
          <>
            <div>
              <Button
                disabled={busy}
                onClick={() => execute(async () => show(await tools.originReceipt(id)))}
              >
                导出当前版本来源凭据
              </Button>
            </div>
            {saved?.packageManifestDigest === project.current_digest && (
              <Field label="复制来源凭据" hint="仅包含公开来源和构建签名，不含登录凭据。">
                <Textarea
                  rows={4}
                  readOnly
                  value={JSON.stringify(saved)}
                  onFocus={(e) => e.currentTarget.select()}
                />
              </Field>
            )}
          </>
        )}
        {notice && <output>{notice}</output>}
      </div>
    </details>
  );
}
