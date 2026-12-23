import { Button, Checkbox } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import { ManualCopy, copyText, snapshot } from "./LegalNotice";
import { hostPlatform, rpc } from "./connection";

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
  state: State;
  snapshot: Policy;
  history: Pick<Policy, "revision" | "date" | "digest">[];
};

export function TextSnapshot({ value, title }: { value: string; title: string }) {
  const [copied, set] = useState<boolean>();
  return (
    <>
      <article className="legal">
        {value
          .split(/(\*\*[^*\n]+\*\*)/g)
          .map((s, i) =>
            s.startsWith("**") && s.endsWith("**") ? (
              <strong key={`${i}-${s}`}>{s.slice(2, -2)}</strong>
            ) : (
              s
            ),
          )}
      </article>
      {hostPlatform === "android" ? (
        <Button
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
        <Button onClick={() => snapshot(value, title)}>保存全文</Button>
      )}
      {copied && <output>全文已复制，请粘贴到本机文档保存。</output>}
      {copied === false && <ManualCopy text={value} />}
    </>
  );
}

export function PolicyView({
  policy,
  confirmed,
  review,
  busy = false,
}: { policy: Policy; confirmed?: boolean; review?: (v: Receipt) => void; busy?: boolean }) {
  const [opened, read] = useState("");
  const dream = policy.scope !== "hotel";
  const label = dream ? "梦境" : "酒店";
  return (
    <div className="stack">
      <h3>{policy.name}</h3>
      <div>
        <bdi>{policy.operator}</bdi> · 第 {policy.revision} 版 · {policy.date} UTC 生效
      </div>
      <details
        onToggle={(e) => {
          if (e.currentTarget.open) read(policy.digest);
        }}
      >
        <summary>阅读隐私规则</summary>
        <TextSnapshot value={policy.privacy} title={`${label}隐私规则.txt`} />
      </details>
      <details>
        <summary>阅读{label}使用协议</summary>
        <TextSnapshot value={policy.terms} title={`${label}使用协议.txt`} />
      </details>
      <details>
        <summary>权利请求及版本信息</summary>
        <p>{policy.rights}</p>
        <p>
          隐私联络　<bdi>{policy.contact}</bdi>
        </p>
        <p>未同意协议时，仍可联系上述渠道申请查阅、导出或处理已有资料。</p>
        <p className="legal">
          酒店编号　{policy.instance}
          {"\n"}版本摘要　{policy.digest}
        </p>
      </details>
      {review && !confirmed && (
        <>
          <p>阅读隐私规则后，可单独接受协议。可选用途和设备权限由你另外选择。</p>
          <Button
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
      {confirmed && <output>已接受第 {policy.revision} 版协议</output>}
    </div>
  );
}

function SavedEditions({
  page,
  dream,
  digest,
}: { page: Published; dream?: string; digest?: string }) {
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
    <details>
      <summary>查阅历史版本</summary>
      <p>仅供查阅与保存。服务许可始终以现行版本为准。</p>
      <div className="row">
        {older.map((item) => (
          <Button key={item.digest} disabled={waiting} onClick={() => void show(item.digest)}>
            第 {item.revision} 版 · {item.date}
          </Button>
        ))}
      </div>
      {error && <output>{error}</output>}
      {saved && (
        <section className="stack" key={saved.digest}>
          <h3>
            第 {saved.revision} 版 · {saved.name}
          </h3>
          <p>
            {saved.operator} · {saved.date}
          </p>
          <h4>历史隐私规则</h4>
          <TextSnapshot value={saved.privacy} title={`${saved.privacyDigest}.md`} />
          <h4>历史用户协议</h4>
          <TextSnapshot value={saved.terms} title={`${saved.agreementDigest}.md`} />
          <Button onClick={() => view(undefined)}>收起这一版</Button>
        </section>
      )}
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
  const [page, show] = useState<Published>();
  const [err, warn] = useState("");
  const [busy, wait] = useState(false);
  const [confirm, toggle] = useState(false);
  const [retry, again] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    show(undefined);
    if (retry > 0) warn("");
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
        <Button onClick={() => again(retry + 1)}>重新读取</Button>
      </div>
    ) : (
      <output>正在核对协议…</output>
    );
  const { state, snapshot: policy } = page;
  async function reply(operation: string, fields: object) {
    if (!page || busy) return;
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
      <SavedEditions key={policy.digest} page={page} dream={dream} digest={digest} />
      {state.accepted &&
        policy.optional.map((item) => (
          <div key={item.code}>
            <Checkbox
              checked={state.choices[item.code] === true}
              disabled={busy}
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
        (confirm ? (
          <div className="stack">
            <p>
              撤回会停止相关处理和待发送任务，清除对应的梦境授权，
              {dream ? "并关闭当前梦境。" : "并退出本次登录。"}已保存内容需另行申请删除。
            </p>
            <div className="row">
              <Button disabled={busy} onClick={() => toggle(false)}>
                取消
              </Button>
              <Button disabled={busy} onClick={() => void reply("legalWithdraw", {})}>
                确认撤回
              </Button>
            </div>
          </div>
        ) : (
          <Button disabled={busy} onClick={() => toggle(true)}>
            撤回{dream ? "梦境" : "酒店"}协议授权
          </Button>
        ))}
      {err && (
        <div className="row">
          <output>{err}</output>
          <Button onClick={() => again(retry + 1)}>重新读取</Button>
        </div>
      )}
    </section>
  );
}
