import { Button, Checkbox, Field, Select, Textarea } from "@fluentui/react-components";
import { useState } from "react";
import { snapshot } from "./LegalNotice";
import { rpc } from "./connection";
const kinds = {
  access: "查阅、导出",
  correct: "更正",
  erase: "删除资料",
  restrict: "限制处理",
  object: "提出异议",
  close: "注销账号",
  complaint: "投诉",
};
const states = {
  new: "等待核实",
  verified: "已核实",
  refused: "未通过",
  appeal: "等待其他管理员复核",
  cancelled: "申请已撤销",
  limited: "已限制处理，后续处置待核对",
  resolved: "已答复",
};
type Kind = keyof typeof kinds;
type Case = {
  id: string;
  kind: Kind;
  status: keyof typeof states;
  due: string;
  late: boolean;
  revision: number;
  reason: string;
  response: string;
  mine: boolean;
  previousReviewer: boolean;
  account?: string;
};
const sensitive = (kind: Kind) => kind === "restrict" || kind === "close";
export function LegalRights({ admin = false }: { admin?: boolean }) {
  const [items, set] = useState<Case[]>();
  const [kind, choose] = useState<Kind>("access");
  const [reason, describe] = useState("");
  const [answer, write] = useState<Record<string, string>>({});
  const [confirmed, setConfirmed] = useState<Record<string, boolean>>({});
  const [note, say] = useState("");
  const [busy, wait] = useState(false);
  async function submit(op: string, item?: Case) {
    if (busy) return;
    wait(true);
    say("");
    try {
      if (op === "export") {
        const profile = await rpc("legalRights", { op });
        snapshot(JSON.stringify(profile, null, 2), "旅者资料与授权记录.json");
      } else if (op !== "load") {
        await rpc("legalRights", {
          op,
          id: item?.id,
          revision: item?.revision,
          kind: item ? undefined : kind,
          reason: item ? undefined : reason,
          response: item ? answer[item.id] : undefined,
          confirm: confirmed[item?.id ?? "request"] ? (item?.kind ?? kind) : undefined,
        });
        if (!item) describe("");
        write({});
        setConfirmed({});
        say("已记录。");
      }
      set(await rpc<Case[]>("legalRights", { op: admin ? "queue" : "list" }));
    } catch (e) {
      const msg = e instanceof Error ? e.message : "";
      say(
        msg === "REAUTH_REQUIRED"
          ? "请重新登录后尽快完成此次操作。"
          : msg === "RIGHTS_EXPORT_TOO_LARGE"
            ? "资料较多，请提交单独的导出申请。"
            : "未能完成。请检查权限、工单状态及待移交的项目，再刷新重试。",
      );
    } finally {
      wait(false);
    }
  }
  function safety(key: string, request: Kind) {
    return sensitive(request) ? (
      <Checkbox
        checked={confirmed[key] === true}
        onChange={(_, v) => setConfirmed({ ...confirmed, [key]: v.checked === true })}
        label={
          request === "close"
            ? "确认要注销账号。核实执行后不能再用该账号登录，设备授权及梦境名片将失效。"
            : "确认限制处理。现有登录及梦境访问将受限，需联系酒店处理后续请求。"
        }
      />
    ) : null;
  }
  return (
    <details
      className="panel"
      onToggle={(e) => {
        if (e.currentTarget.open && !items) void submit("load");
      }}
    >
      <summary>{admin ? "个人信息权利工单" : "我的资料与权利申请"}</summary>
      <div className="stack">
        {!admin && (
          <>
            <Button disabled={busy} onClick={() => void submit("export")}>
              导出账号、梦境名片与条款决定
            </Button>
            <p>如需导出其他内容，可单独提交申请。请勿填写密码、令牌、身份证件或私密正文。</p>
            <Field label="申请类型">
              <Select
                value={kind}
                onChange={(e) => {
                  choose(e.target.value as Kind);
                  setConfirmed({});
                }}
              >
                {Object.entries(kinds).map(([k, label]) => (
                  <option key={k} value={k}>
                    {label}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="说明涉及的范围与请求">
              <Textarea maxLength={400} value={reason} onChange={(_, v) => describe(v.value)} />
            </Field>
            {safety("request", kind)}
            <Button
              disabled={busy || !reason.trim() || (sensitive(kind) && !confirmed.request)}
              onClick={() => void submit("request")}
            >
              提交请求
            </Button>
          </>
        )}
        <Button disabled={busy} onClick={() => void submit("load")}>
          刷新工单
        </Button>
        {note && <output>{note}</output>}
        {items?.length === 0 && <p>暂无工单。</p>}
        {items?.map((item) => {
          const canReview = admin && !item.mine;
          const ready = !!answer[item.id]?.trim();
          return (
            <div className="panel stack" key={item.id}>
              <h4>
                {kinds[item.kind]} · {states[item.status]}
              </h4>
              <p>编号　{item.id}</p>
              {item.account && <p>旅者编号　{item.account}</p>}
              <p>
                处理目标日期　{new Date(item.due).toLocaleString("zh-CN")}
                {item.late && ["new", "verified", "appeal"].includes(item.status) && " · 已逾期"}
              </p>
              <p>
                <bdi>{item.reason}</bdi>
              </p>
              {item.response && (
                <p>
                  回复　<bdi>{item.response}</bdi>
                </p>
              )}
              {canReview && ["new", "appeal", "verified"].includes(item.status) && (
                <>
                  <Field label="核实记录、处理结果或拒绝原因及复核渠道">
                    <Textarea
                      maxLength={400}
                      value={answer[item.id] ?? ""}
                      onChange={(_, v) => write({ ...answer, [item.id]: v.value })}
                    />
                  </Field>
                  {item.status === "verified" ? (
                    item.previousReviewer && (
                      <>
                        {safety(item.id, item.kind)}
                        <div className="row">
                          <Button
                            disabled={busy || !ready}
                            onClick={() => void submit("refuse", item)}
                          >
                            拒绝并告知原因
                          </Button>
                          <Button
                            disabled={
                              busy || !ready || (sensitive(item.kind) && !confirmed[item.id])
                            }
                            onClick={() => void submit("complete", item)}
                          >
                            {sensitive(item.kind) ? "执行限制并回复" : "登记处理结果并答复"}
                          </Button>
                        </div>
                      </>
                    )
                  ) : (
                    <Button
                      disabled={
                        busy || !ready || (item.status === "appeal" && item.previousReviewer)
                      }
                      onClick={() => void submit("verify", item)}
                    >
                      身份与范围已核实
                    </Button>
                  )}
                </>
              )}
              {!admin && ["new", "appeal", "verified"].includes(item.status) && (
                <Button disabled={busy} onClick={() => void submit("cancel", item)}>
                  撤销申请
                </Button>
              )}
              {!admin && ["refused", "resolved"].includes(item.status) && (
                <Button disabled={busy} onClick={() => void submit("appeal", item)}>
                  申请其他管理员复核
                </Button>
              )}
            </div>
          );
        })}
      </div>
    </details>
  );
}
