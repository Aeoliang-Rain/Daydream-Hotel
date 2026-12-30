import { Button, Field, Input, Select } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import {
  type ConnectorListing,
  type ReviewDecision,
  type ServiceAccounts,
  type ServicePayer,
  connectorAdministration,
  listConnectorPage,
} from "../../../platform/sdk/src/functions";
import { ConnectorTerms, errorText, payers } from "./ConnectorConsent";
import { useDecision } from "./Decision";
import { rpc } from "./connection";

type Access = Awaited<ReturnType<ReturnType<typeof connectorAdministration>["status"]>>;
const decisions = {
  pending: "待审批",
  approved: "已批准",
  denied: "已拒绝",
  returned: "已退回",
  revoked: "已撤销",
};
const stateText = { charged: "已结算", declined: "未受理", pending: "待结算" };
const indexOf = (t: ConnectorListing) =>
  JSON.stringify([t.dream, t.digest, t.name, t.actionVersion]);
function amount(v: string, min: number, max: number) {
  return /^[1-9]\d{0,12}$/.test(v) && Number(v) >= min && Number(v) <= max;
}
function Charges({
  ledger,
  disabled,
  revoke,
}: { ledger: ServiceAccounts; disabled: boolean; revoke: (id: string) => void }) {
  return (
    <div className="stack">
      {!ledger.accounts.length && <p>还没有为此来源设置密钥。</p>}
      {ledger.accounts.map((a) => (
        <div className="connectorAccount" key={a.id}>
          <strong>
            {a.active ? "使用中" : "已撤销"} · {a.id.slice(0, 8)}
          </strong>
          <p>
            预算 {a.budget} · 已结算 {a.spent} · 预留 {a.held} · 余额 {a.budget - a.spent - a.held}
          </p>
          {a.active && (
            <Button disabled={disabled} onClick={() => revoke(a.id)}>
              撤销密钥
            </Button>
          )}
        </div>
      ))}
      <details>
        <summary>最近账单（{ledger.charges.length}）</summary>
        {!ledger.charges.length ? (
          <p>暂无账单。</p>
        ) : (
          <>
            <p>最近最多 100 笔。预留在服务商确认结算后释放，待结算时请避免重复发起请求。</p>
            {ledger.charges.map((b) => (
              <div key={b.id} className="connectorAccount">
                <strong>
                  {stateText[b.state]} · 密钥 {b.key.slice(0, 8)}
                </strong>
                <p>
                  单次上限 {b.ceiling} · 实际费用 {b.cost ?? "待确认"}
                </p>
                <small>账单编号 {b.id}</small>
              </div>
            ))}
          </>
        )}
      </details>
    </div>
  );
}
function ConnectorAccount({ target, payer }: { target: ConnectorListing; payer: ServicePayer }) {
  const [status, show] = useState<Access>();
  const [ledger, set] = useState<ServiceAccounts>();
  const [limit, cap] = useState("");
  const [budget, edit] = useState("");
  const [busy, wait] = useState(false);
  const [note, report] = useState("");
  const [revision, retry] = useState(0);
  const pending = useRef(false);
  const live = useRef(false);
  const secret = useRef<HTMLInputElement>(null);
  const [credentialField, resetField] = useState(0);
  const { ask, dialog } = useDecision();
  const role = payers[payer];
  const source = target.uses.includes(payer);
  const { active, declared } = target;
  const service = connectorAdministration(rpc, target);
  const capOK = amount(limit, 1, declared.estimated);
  const budgetOK = amount(budget, declared.ceiling, 1_000_000_000_000);
  useEffect(() => {
    void revision;
    live.current = true;
    let current = true;
    const api = connectorAdministration(rpc, target);
    show(undefined);
    set(undefined);
    Promise.all([
      payer === "traveler" ? undefined : api.status(),
      source ? api.charges(payer) : undefined,
    ]).then(
      ([access, bills]) => {
        if (!current) return;
        show(access);
        set(bills);
        cap(String(access?.decision === "approved" ? access.limit : target.declared.estimated));
      },
      () => {
        if (current) report("暂时无法读取服务状态，请稍后重新读取。");
      },
    );
    return () => {
      current = false;
      live.current = false;
    };
  }, [revision, payer, source, target]);
  function refresh() {
    retry((v) => v + 1);
  }
  async function change(question: string, task: () => Promise<unknown>, done: string) {
    if (pending.current) return;
    pending.current = true;
    wait(true);
    try {
      if (!(await ask(question)) || !live.current) return;
      await task();
      if (live.current) {
        report(done);
        refresh();
      }
    } catch (error) {
      if (live.current) {
        report(errorText(error) ?? "操作结果未确认。请先重新读取状态，再决定是否重试。");
        show(undefined);
        set(undefined);
      }
    } finally {
      pending.current = false;
      if (live.current) wait(false);
    }
  }
  function decide(decision: ReviewDecision) {
    if (!status) return;
    const limitValue = decision === "approved" ? Number(limit) : undefined;
    const title = { approved: "批准", denied: "拒绝", returned: "退回", revoked: "撤销" }[decision];
    const quota = limitValue ? `每日最多 ${limitValue} 次，按 UTC 日跨旅者、付款方汇总。` : "";
    void change(
      `${title}「${target.title}」对 ${declared.target} 的联网申请？${quota}`,
      () => service.decide(status.revision, decision, limitValue),
      `申请${decisions[decision]}。`,
    );
  }
  function grant() {
    const field = secret.current;
    if (!field || !budgetOK || !field.reportValidity()) return;
    const credential = field.value;
    // Fluent Input also holds its own uncontrolled value. Remount it before confirming.
    field.value = "";
    resetField((n) => n + 1);
    const next = Number(budget);
    void change(
      `将${role}密钥授权给「${target.title}」的 ${target.name}？目标为 ${declared.target}，总预算 ${next} 计费单位，单次上限 ${declared.ceiling}。`,
      () => service.grant(payer, next, credential),
      "已设置密钥与预算。",
    );
  }
  return (
    <section className="stack" aria-label="服务与预算">
      <div className="row">
        <strong>
          <bdi>{target.title}</bdi> · {target.version} · <bdi>{target.name}</bdi> v
          {target.actionVersion}
        </strong>
        <Button
          appearance="subtle"
          disabled={busy}
          onClick={() => {
            report("");
            refresh();
          }}
        >
          重新读取
        </Button>
      </div>
      <details>
        <summary>核对梦境与包身份</summary>
        <p>梦境编号 {target.dream}</p>
        <p>包摘要 {target.digest}</p>
      </details>
      {!active && <p>历史版本。可以核对账单或撤销已有配置。</p>}
      <ConnectorTerms spec={declared} />
      {declared.payers.length > 0 ? (
        <p>可选付款方 · {declared.payers.map((k) => payers[k]).join("、")}</p>
      ) : (
        <p>此服务仅支持零费用代发，不使用付费凭据。</p>
      )}
      {status && (
        <section className="stack" aria-label="联网申请">
          <strong>联网申请 · {status.decision ? decisions[status.decision] : "未申请"}</strong>
          <small>审批结果仅在酒店采用申请制时用于联网判断。修订 {status.revision}</small>
          {status.decision === "approved" && (
            <p>每日上限 {status.limit} 次，按 UTC 日跨旅者和付款方汇总。</p>
          )}
          {payer === "creator" &&
            active &&
            status.decision !== "pending" &&
            status.decision !== "approved" && (
              <Button
                disabled={busy}
                onClick={() =>
                  void change(
                    `向酒店管理员申请访问 ${declared.target}，预计每日 ${declared.estimated} 次？`,
                    () => service.apply(status.revision),
                    "申请已提交。",
                  )
                }
              >
                提交联网申请
              </Button>
            )}
          {payer === "instance" && active && status.decision === "pending" && (
            <>
              <Field
                label="批准的每日次数"
                hint={`1 至 ${declared.estimated}，按 UTC 日跨旅者和付款方汇总`}
                validationState={capOK ? "none" : "error"}
              >
                <Input
                  disabled={busy}
                  inputMode="numeric"
                  value={limit}
                  onChange={(_, v) => cap(v.value)}
                />
              </Field>
              <div className="row">
                <Button disabled={busy || !capOK} onClick={() => decide("approved")}>
                  批准申请
                </Button>
                <Button disabled={busy} onClick={() => decide("returned")}>
                  退回申请
                </Button>
                <Button disabled={busy} onClick={() => decide("denied")}>
                  拒绝申请
                </Button>
              </div>
            </>
          )}
          {payer === "instance" && status.decision === "approved" && (
            <Button disabled={busy} onClick={() => decide("revoked")}>
              撤销批准
            </Button>
          )}
        </section>
      )}
      {source && ledger && (
        <>
          <h2>{role}密钥与账单</h2>
          <p>金额均以服务的整数计费单位表示。这里只显示这个来源的预算与账单。</p>
          <Charges
            ledger={ledger}
            disabled={busy}
            revoke={(id) =>
              void change(
                "撤销这把密钥？后续请求将无法再使用它，已发生的费用仍须结算。",
                () => service.revoke(payer, id),
                "密钥已撤销。",
              )
            }
          />
          {active && !ledger.accounts.some((a) => a.active) && (
            <>
              <Field
                label="总预算"
                hint={`${declared.ceiling} 至 1000000000000 的整数`}
                validationState={budget === "" || budgetOK ? "none" : "error"}
              >
                <Input
                  disabled={busy}
                  value={budget}
                  onChange={(_, v) => edit(v.value)}
                  inputMode="numeric"
                />
              </Field>
              <Field
                label={`${role}服务密钥`}
                hint="使用服务商签发的限额密钥。酒店加密保存，梦境无法读取。提交后输入框清空。"
              >
                <Input
                  key={credentialField}
                  ref={secret}
                  type="password"
                  required
                  pattern="[!-~]{16,4096}"
                  maxLength={4096}
                  disabled={busy}
                  autoComplete="off"
                  spellCheck={false}
                />
              </Field>
              <Button disabled={busy || !budgetOK} onClick={grant}>
                设置密钥与预算
              </Button>
            </>
          )}
        </>
      )}
      {note && <output>{note}</output>}
      {dialog}
    </section>
  );
}
type DirectoryProps = { payer: ServicePayer; dream?: string };
export function ConnectorSettings(props: DirectoryProps) {
  return <Directory key={JSON.stringify([props.payer, props.dream])} {...props} />;
}
function Directory({ payer, dream }: DirectoryProps) {
  const [open, expand] = useState(false);
  const [items, list] = useState<ConnectorListing[]>();
  const [id, select] = useState("");
  const [failed, fail] = useState(false);
  const [revision, retry] = useState(0);
  const [history, move] = useState<string[]>([]);
  const [next, setNext] = useState<string>();
  const after = history.at(-1);
  useEffect(() => {
    void revision;
    if (!open) return;
    const controller = new AbortController();
    list(undefined);
    fail(false);
    select("");
    setNext(undefined);
    listConnectorPage(
      <T,>(name: string, data?: unknown) => rpc<T>(name, data, controller.signal),
      dream,
      after,
    ).then(
      (page) => {
        if (controller.signal.aborted) return;
        setNext(page.after);
        const filtered = page.items.filter(
          (v) => (!dream || v.dream === dream) && (payer !== "traveler" || v.uses.includes(payer)),
        );
        list(filtered);
        if (filtered.length === 1) select(indexOf(filtered[0]!));
      },
      () => {
        if (!controller.signal.aborted) fail(true);
      },
    );
    return () => controller.abort();
  }, [dream, payer, revision, open, after]);
  const selected = items?.find((v) => indexOf(v) === id);
  return (
    <section className="stack connectorSettings" aria-label="付费服务管理">
      <div className="row">
        <h2>外部服务与账单</h2>
        <Button
          aria-expanded={open}
          onClick={() => {
            if (open) {
              list(undefined);
              select("");
              move([]);
            }
            expand(!open);
          }}
        >
          {open ? "收起服务" : "查看服务"}
        </Button>
        {open && (
          <Button
            appearance="subtle"
            onClick={() => {
              move([]);
              retry((v) => v + 1);
            }}
          >
            刷新列表
          </Button>
        )}
      </div>
      {open &&
        (failed ? (
          <output>无法读取可管理的服务，请核对当前账号和酒店连接。</output>
        ) : !items ? (
          <output>正在读取服务…</output>
        ) : !items.length ? (
          <p>{after || next ? "本页暂无可管理的服务。" : "当前暂无可管理的服务。"}</p>
        ) : (
          <>
            <Field label="服务动作">
              <Select value={id} onChange={(_, v) => select(v.value)}>
                <option value="">选择梦境与服务</option>
                {items.map((v) => (
                  <option key={indexOf(v)} value={indexOf(v)}>
                    {v.title} · {v.name} · {v.version} · {v.digest.slice(0, 8)}{" "}
                    {v.active ? "" : "（历史）"}
                  </option>
                ))}
              </Select>
            </Field>
            {selected && <ConnectorAccount key={id} target={selected} payer={payer} />}
          </>
        ))}
      {open && (after || next) && (
        <div className="row">
          <Button disabled={!after} onClick={() => move((pages) => pages.slice(0, -1))}>
            上一页
          </Button>
          <span>第 {history.length + 1} 页</span>
          <Button disabled={!next} onClick={() => next && move((pages) => [...pages, next])}>
            下一页
          </Button>
        </div>
      )}
    </section>
  );
}
