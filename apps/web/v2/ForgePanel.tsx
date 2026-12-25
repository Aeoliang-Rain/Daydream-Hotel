import { Button, Field, Input, Select } from "@fluentui/react-components";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  type ForgeDecision,
  type ForgeMode,
  type ForgePolicy,
  type ForgeRequest,
  type ForgeState,
  type SourcePreview,
  forge,
} from "../../../platform/sdk/src/forge";
import { useDecision } from "./Decision";
import { rpc } from "./connection";

const api = forge(rpc);
const modes = { request: "申请制", allow: "统一允许", deny: "统一拒绝" };
const scopes = { ongoing: "持续有效，直至撤销", once: "仅限本次版本与快照", until: "限期有效" };
const status = {
  approved: "已批准",
  pending: "待审批",
  revoked: "已撤销",
  used: "已使用",
  expired: "已过期",
  rejected: "已拒绝",
  superseded: "策略已变更",
};
type Run = (fn: () => Promise<unknown>) => void;
type Decide = (request: ForgeRequest, choice: ForgeDecision) => void;
function RecordRow({ item, decide }: { item: ForgeRequest; decide?: Decide }) {
  const [scope, setScope] = useState<keyof typeof scopes>("ongoing");
  const [date, setDate] = useState("");
  const until = Math.floor(Date.parse(date) / 1000);
  return (
    <article className="panel stack">
      <strong>
        {item.title} · {item.version} · {status[item.status]}
      </strong>
      <span>
        仓库 #{item.repository} ·{" "}
        {new Date(item.requested).toLocaleString("zh-CN", { hour12: false })}
      </span>
      {item.scope && (
        <span>
          {scopes[item.scope]}{" "}
          {item.expires && new Date(item.expires).toLocaleString("zh-CN", { hour12: false })}
        </span>
      )}
      <details>
        <summary>核对申请与源码</summary>
        <p>
          梦境编号 <code>{item.dream}</code>
        </p>
        <p>
          申请人 <code>{item.requestedBy}</code>
        </p>
        <p>
          申请编号 <code>{item.id}</code>
        </p>
        <p>
          提交 <code>{item.revision}</code>
        </p>
        <p>
          SHA-256 <code>{item.snapshot}</code>
        </p>
      </details>
      {decide && item.status === "pending" && (
        <div className="row">
          <Field label="许可范围">
            <Select value={scope} onChange={(e) => setScope(e.target.value as keyof typeof scopes)}>
              {Object.entries(scopes).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </Select>
          </Field>
          {scope === "until" && (
            <Field label="截至（本地时间）">
              <Input type="datetime-local" value={date} onChange={(e) => setDate(e.target.value)} />
            </Field>
          )}
          <Button
            appearance="primary"
            disabled={scope === "until" && !(until > Date.now() / 1000 && until < 4102444800)}
            onClick={() =>
              decide(
                item,
                scope === "until"
                  ? { status: "approved", scope, until }
                  : { status: "approved", scope },
              )
            }
          >
            批准
          </Button>
          <Button onClick={() => decide(item, { status: "rejected" })}>拒绝</Button>
        </div>
      )}
      {decide && item.status === "approved" && (
        <Button onClick={() => decide(item, { status: "revoked" })}>撤销许可</Button>
      )}
    </article>
  );
}

function Configure({ policy, change }: { policy: ForgePolicy; change: (m: ForgeMode) => void }) {
  const [mode, set] = useState(policy.mode);
  return (
    <>
      <div className="row">
        <Field label="私有仓库发布策略">
          <Select value={mode} onChange={(e) => set(e.target.value as ForgeMode)}>
            {Object.entries(modes).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </Select>
        </Field>
        <Button disabled={mode === policy.mode} onClick={() => change(mode)}>
          应用策略
        </Button>
      </div>
      <p>
        策略仅影响本酒店 Forgejo
        的私有来源。公开来源、仓库访问权和已上架版本保持原状。更改和审批需要在登录后两分钟内完成。
      </p>
    </>
  );
}

export function ForgePanel({
  run,
  dream,
  revision,
}: { run: Run; dream?: string; revision?: string }) {
  const { ask, dialog } = useDecision();
  const [state, set] = useState<ForgeState>();
  const [preview, show] = useState<SourcePreview>();
  const current = useRef(0);
  const refresh = useCallback(async () => {
    const epoch = ++current.current;
    const next = await api.state();
    if (epoch === current.current) {
      set(next);
      show(undefined);
    }
  }, []);
  useEffect(() => run(refresh), [refresh, run]);
  if (!state) return null;
  if (!state.enabled) return dream ? <p>酒店未连接 Forgejo，暂时无法从此来源发布。</p> : null;
  const data = preview?.dream === dream && preview?.revision === revision ? preview : undefined;
  const items = state.requests.filter((item) => !dream || item.dream === dream);
  const read = async () => {
    if (!dream || !revision) return;
    const epoch = ++current.current;
    show(undefined);
    const next = await api.preview(dream, revision);
    if (epoch === current.current) show(next);
  };
  const decide: Decide = (item, choice) => {
    const action =
      choice.status === "approved"
        ? `批准 · ${scopes[choice.scope]}${choice.scope === "until" ? ` ${new Date(choice.until * 1000).toLocaleString("zh-CN", { hour12: false })}` : ""}`
        : choice.status === "revoked"
          ? "撤销许可"
          : "拒绝申请";
    run(async () => {
      if (
        !(await ask(`${item.title} · 仓库 #${item.repository} · ${item.version}，确认${action}？`))
      )
        return;
      await api.decide(state, item.id, choice);
      await refresh();
    });
  };
  return (
    <section className="stack" style={{ overflowWrap: "anywhere" }}>
      {dialog}
      <div className="row">
        <h2>Forgejo 来源许可</h2>
        <Button onClick={() => run(refresh)}>刷新许可</Button>
      </div>
      {!dream && (
        <Configure
          key={state.generation}
          policy={state}
          change={(mode) =>
            run(async () => {
              if (
                !(await ask(
                  `切换为“${modes[mode]}”会撤销所有待审申请和已有许可。未发布的私有构建需重新核验。确认切换？`,
                ))
              )
                return;
              await api.configure(state, mode);
              await refresh();
            })
          }
        />
      )}
      {dream && (
        <>
          <p>
            私有仓库 · {modes[state.mode]}。
            {state.mode === "deny"
              ? "酒店禁止从私有仓库发布。"
              : state.mode === "allow"
                ? "可直接提交构建。"
                : "请先核对上方提交对应的源码快照。"}{" "}
            旅者可查阅运行包中的内容，请勿放入密钥或隐私数据。
          </p>
          <Button
            disabled={!revision || !/^([a-f0-9]{40}|[a-f0-9]{64})$/.test(revision)}
            onClick={() => run(read)}
          >
            核对来源
          </Button>
          {data && (
            <div className="panel stack">
              <strong>
                {data.name} · #{data.repository} · {data.version} · {data.private ? "私有" : "公开"}
              </strong>
              <code>SHA-256 {data.snapshot}</code>
              {data.generation !== state.generation || data.service !== state.service ? (
                <p>酒店策略已更新，请刷新许可。</p>
              ) : !data.private ? (
                <p>公开来源可直接提交构建。</p>
              ) : (
                data.mode === "request" &&
                !items.some(
                  (i) =>
                    (i.status === "pending" && i.revision === data.revision) ||
                    (i.status === "approved" &&
                      (i.scope !== "once" ||
                        (i.snapshot === data.snapshot && i.revision === data.revision))),
                ) && (
                  <Button
                    appearance="primary"
                    onClick={() =>
                      run(async () => {
                        if (
                          !(await ask(
                            `向酒店申请从 ${data.name} 发布 ${data.version}？管理员将看到提交与源码摘要。`,
                          ))
                        )
                          return;
                        await api.request(data);
                        await refresh();
                      })
                    }
                  >
                    申请私库许可
                  </Button>
                )
              )}
            </div>
          )}
        </>
      )}
      {items.length > 0 && (
        <details open={items.some((i) => i.status === "pending")}>
          <summary>许可记录 · {items.length}</summary>
          <div className="stack">
            {items.map((item) => (
              <RecordRow item={item} key={item.id} decide={dream ? undefined : decide} />
            ))}
          </div>
        </details>
      )}
    </section>
  );
}
