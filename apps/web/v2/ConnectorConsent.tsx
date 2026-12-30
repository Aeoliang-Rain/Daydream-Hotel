import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Field,
  Select,
} from "@fluentui/react-components";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  type ConnectorSpec,
  type FunctionReceipt,
  type ServicePayer,
  type ServiceResult,
  cloudFunctions,
} from "../../../platform/sdk/src/functions";
import { type Action, checkFields } from "../../../platform/sdk/src/program";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { usePersonalConfirmation } from "./PersonalConfirmation";
import { rpc } from "./connection";
import "./ConnectorPanel.css";

export const payers: Record<ServicePayer, string> = {
  traveler: "旅者个人",
  creator: "造梦者",
  instance: "酒店实例",
};
type Declared = Omit<ConnectorSpec, "operation">;
export const errorText = (error: unknown) => {
  const errors: Record<string, string> = {
    PERSONAL_CONFIRMATION_CANCELLED: "本次确认已取消或过期，未发起支付。",
    OUTBOUND_CONFIRMATION_REQUIRED: "本次代发尚未获准，请重新核对内容。",
    OUTBOUND_RESULT_UNKNOWN: "暂时无法确认对方是否收到，请先核实。酒店不会自动重发。",
    FUNCTION_CONSENT_REQUIRED: "请先核对云函数和代发授权。",
    PAYMENT_CONFIRMATION_REQUIRED: "单次确认已失效，请核对后重新发起操作。",
    BUDGET_EXCEEDED: "所选来源的可用预算不足，请先检查账单。",
    SERVICE_KEY_REQUIRED: "所选来源的密钥不可用。请由密钥持有人核对配置。",
    CONNECTOR_NOT_CONFIGURED: "酒店尚未配置此服务的连接。",
    EGRESS_DENIED: "酒店的联网策略未允许本次请求。",
    FUNCTION_RATE_LIMIT: "已达到调用上限，请稍后再试。",
    CONNECTOR_REVIEW_CHANGED: "审批状态已变化，请重新读取后核对。",
    REAUTH_REQUIRED: "这项操作需要近期登录。请重新登录后再操作。",
    CHARGE_PENDING: "服务商尚未确认结果，预留金额仍冻结。请核对账单，避免重复付款。",
    STALE: "当前页面或运行版本已变化，本次未继续。",
  };
  return error instanceof Error && Object.hasOwn(errors, error.message)
    ? errors[error.message]
    : undefined;
};
export function ConnectorTerms({ spec }: { spec: Declared }) {
  return (
    <dl className="connectorTerms">
      <dt>外部服务</dt>
      <dd>
        <bdi>{spec.service}</bdi>
      </dd>
      <dt>请求目标</dt>
      <dd dir="ltr">
        {spec.method} <bdi>{spec.target}</bdi>
      </dd>
      <dt>用途</dt>
      <dd dir="auto">{spec.purpose}</dd>
      <dt>外发类别</dt>
      <dd>
        {spec.categories.map((s, i) => (
          <bdi key={`${i}-${s}`}>
            {i ? "、" : ""}
            {s}
          </bdi>
        ))}
      </dd>
      <dt>每日预计</dt>
      <dd>{spec.estimated} 次，按 UTC 日统计</dd>
      <dt>单次上限</dt>
      <dd>
        <strong>{spec.ceiling === 0 ? "零费用代发" : `${String(spec.ceiling)} 计费单位`}</strong>
      </dd>
    </dl>
  );
}
const matches = (one: Declared, two?: Declared) =>
  !!two &&
  one.service === two.service &&
  one.method === two.method &&
  one.target === two.target &&
  one.purpose === two.purpose &&
  one.ceiling === two.ceiling &&
  one.estimated === two.estimated &&
  JSON.stringify(one.payers) === JSON.stringify(two.payers) &&
  JSON.stringify(one.categories) === JSON.stringify(two.categories);
type Proposal = {
  identity: RecordContext;
  source: string;
  spec: Action;
  input: Record<string, unknown>;
  valid: () => boolean;
};
type Pending = {
  spec: Declared;
  action: string;
  input: string;
  resolve: (payer?: ServicePayer) => void;
};
// Escape directional controls, including those inside supplied values. Never interpret
// untrusted text as markup. The displayed snapshot is reused by both signed steps.
const display = (input: unknown) =>
  JSON.stringify(input, null, 2).replace(
    /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
function Confirmation({
  proposal,
  close,
}: { proposal: Pending; close: (choice?: ServicePayer) => void }) {
  const [payer, select] = useState<ServicePayer | "">("");
  const { spec } = proposal;
  return (
    <DialogBody>
      <DialogTitle>核对外发内容与付款方</DialogTitle>
      <DialogContent>
        <p>本次将通过酒店把以下输入发给外部服务。请核对内容、用途、目标与付款方。</p>
        <p>
          动作 <bdi>{proposal.action}</bdi>
        </p>
        <ConnectorTerms spec={spec} />
        <strong>将发送的输入</strong>
        <pre dir="ltr">{proposal.input}</pre>
        <Field label="付款方" hint="下一步将在酒店独立页面确认本次操作。不会自动更换密钥来源。">
          <Select value={payer} onChange={(_, v) => select(v.value as ServicePayer)}>
            <option value="">选择付款方</option>
            {spec.payers.map((v) => (
              <option key={v} value={v}>
                {payers[v]}
              </option>
            ))}
          </Select>
        </Field>
        {payer && (
          <output>
            将从{payers[payer]}的预算预留至多 {spec.ceiling} 计费单位，结算后释放剩余额度。
          </output>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={() => close()}>取消</Button>
        <Button
          appearance="primary"
          disabled={!payer}
          onClick={(e) => {
            if (e.isTrusted && payer && spec.payers.includes(payer)) close(payer);
          }}
        >
          前往独立确认页
        </Button>
      </DialogActions>
    </DialogBody>
  );
}
export function useConnectorConsent() {
  const { confirm, prompt } = usePersonalConfirmation();
  const [proposal, show] = useState<Pending>();
  const [note, say] = useState("");
  const gate = useRef<Pending | undefined>(undefined);
  const locked = useRef(false);
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      gate.current?.resolve();
      gate.current = undefined;
    };
  }, []);
  const request = useCallback(
    async (payload: Proposal): Promise<FunctionReceipt<ServiceResult> | undefined> => {
      if (!mounted.current || locked.current) return;
      locked.current = true;
      const origin = document.activeElement;
      let prompted = false;
      let dispatched = false;
      const sending = payload.spec.sideEffect === "external";
      try {
        const { identity } = payload;
        const { source, spec, input } = structuredClone({
          source: payload.source,
          spec: payload.spec,
          input: payload.input,
        });
        const valid = () => mounted.current && payload.valid();
        if (!valid()) return;
        if (
          spec.cloud?.operation !== "connector" ||
          (!sending && spec.sideEffect !== "payment") ||
          !checkFields(spec.input, input) ||
          new TextEncoder().encode(JSON.stringify(input)).length > 4096
        ) {
          say(
            sending
              ? "代发内容与已发布的动作不符，未发送。"
              : "输入与已发布的付费动作不符，未发送。",
          );
          return;
        }
        say("正在核对酒店联网策略…");
        const remote = cloudFunctions(rpc, identity, source);
        const access = await remote.access(spec.name, spec.version);
        if (!valid()) throw Error("STALE");
        if (
          !access.enabled ||
          !access.network ||
          !["approval", "whitelist", "declared"].includes(access.network)
        ) {
          say("酒店未开放这项联网能力。");
          return;
        }
        const declaration = spec.cloud;
        if (!matches(declaration, access.connector)) {
          say("运行声明与酒店记录不符，请重新打开梦境。");
          return;
        }
        if (sending) {
          if (
            declaration.ceiling !== 0 ||
            declaration.payers.length ||
            typeof access.outboundPreallowed !== "boolean"
          )
            throw Error("OPERATION_DENIED");
          if (!access.allowed) {
            say("请先在上方允许此云函数及其固定目标。");
            return;
          }
          const request = crypto.randomUUID();
          if (!access.outboundPreallowed) {
            prompted = true;
            await confirm(
              "outboundSend",
              request,
              () => remote.requestSend(spec.name, spec.version, request, input),
              valid,
            );
          }
          if (!valid()) throw Error("STALE");
          say("正在等待对方回执，请勿重复提交。");
          dispatched = true;
          const response = await remote.invoke<ServiceResult>(
            spec.name,
            spec.version,
            input,
            request,
          );
          if (
            response.request !== request ||
            response.name !== spec.name ||
            response.version !== spec.version ||
            typeof response.value?.accepted !== "boolean" ||
            Object.hasOwn(response, "billing")
          )
            throw Error("RECEIPT");
          if (!valid()) return;
          say(response.value.accepted ? "对方已接收。" : "对方未接受这次请求。");
          return response;
        }
        if (!access.confirmEach) {
          say("运行声明与酒店记录不符，请重新打开梦境。");
          return;
        }
        prompted = true;
        const payer = await new Promise<ServicePayer | undefined>((resolve) => {
          const prompt = {
            spec: declaration,
            action: `${spec.name} · ${spec.version}`,
            input: display(input),
            resolve,
          };
          gate.current = prompt;
          show(prompt);
          say("");
        });
        if (!payer) return;
        if (!valid()) throw Error("STALE");
        const selection = { payer, request: crypto.randomUUID(), input };
        await confirm(
          "payment",
          selection.request,
          () => remote.requestCharge(spec.name, spec.version, selection),
          valid,
        );
        if (!valid()) throw Error("STALE");
        say("正在等待结算，请勿重复提交。");
        dispatched = true;
        const result = await remote.charge(spec.name, spec.version, selection);
        const bill = result.billing;
        if (
          result.request !== selection.request ||
          bill.payer !== payer ||
          bill.ceiling !== declaration.ceiling ||
          !Number.isSafeInteger(bill.cost) ||
          bill.cost < 0 ||
          bill.cost > declaration.ceiling ||
          !["charged", "declined"].includes(bill.state) ||
          result.value.accepted !== (bill.state === "charged")
        )
          throw Error("RECEIPT");
        if (!valid()) return;
        say(
          bill.state === "charged"
            ? `本次已从${payers[payer]}结算 ${bill.cost} 计费单位。`
            : "服务商未接受这次请求。",
        );
        return {
          name: result.name,
          version: result.version,
          value: { accepted: result.value.accepted },
          request: result.request,
          replay: result.replay,
        };
      } catch (error) {
        if (
          sending &&
          error instanceof Error &&
          error.message === "PERSONAL_CONFIRMATION_CANCELLED"
        ) {
          if (mounted.current) say("本次确认已取消或过期，未代发。");
          return;
        }
        if (mounted.current)
          say(
            errorText(error) ??
              (sending
                ? dispatched
                  ? "未能核实代发结果，请先联系收件方。系统不会自动重发。"
                  : "未能完成代发确认，请核对连接和授权。"
                : dispatched
                  ? "未能核实结算结果，请核对账单。系统不会自动重试。"
                  : "未能完成本次确认，请核对连接、密钥和策略。"),
          );
      } finally {
        locked.current = false;
        // The publisher may have disabled its trigger during approval. Allow React to
        // restore the controls first and leave any new focus or dialog untouched.
        if (prompted && origin instanceof HTMLElement)
          requestAnimationFrame(() => {
            if (
              mounted.current &&
              !locked.current &&
              origin.isConnected &&
              document.activeElement === document.body
            )
              origin.focus({ preventScroll: true });
          });
      }
    },
    [confirm],
  );
  const close = (choice?: ServicePayer) => {
    if (!proposal || gate.current !== proposal) return;
    gate.current = undefined;
    show(undefined);
    proposal.resolve(choice);
  };
  // Keep Fluent's focus manager mounted while the surface exits. Never retain
  // a prior input snapshot or payer selection in the closed surface.
  const dialog = (
    <>
      {prompt}
      {note && <output>{note}</output>}
      <Dialog
        modalType="alert"
        inertTrapFocus
        open={!!proposal}
        onOpenChange={(_, v) => {
          if (!v.open) close();
        }}
      >
        <DialogSurface className="connectorDialog">
          {proposal && <Confirmation proposal={proposal} close={close} />}
        </DialogSurface>
      </Dialog>
    </>
  );
  return { request, dialog };
}
