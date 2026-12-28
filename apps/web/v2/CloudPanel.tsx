import { Button, Field, Input, Select, Switch, makeStyles } from "@fluentui/react-components";
import { useEffect, useState } from "react";
import {
  type FunctionAccess,
  type FunctionPolicy,
  cloudFunctions,
  functionAdministration,
  functionApproval,
} from "../../../platform/sdk/src/functions";
import type { Action, Program } from "../../../platform/sdk/src/program";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { useDecision } from "./Decision";
import { rpc } from "./connection";
export { useConnectorConsent } from "./ConnectorConsent";
export { ConnectorSettings } from "./ConnectorSettings";

const useStyles = makeStyles({
  controls: {
    "& .fui-Input": {
      minHeight: "36px",
      maxWidth: "360px",
    },
    "& .fui-Input__input": {
      minHeight: "32px",
    },
    "& .fui-Select": {
      maxWidth: "360px",
    },
    "& .fui-Select__select": {
      minHeight: "36px",
    },
    "& .fui-Button": {
      minHeight: "36px",
      minWidth: "32px",
    },
    "& .fui-Switch": {
      minHeight: "36px",
      alignItems: "center",
    },
  },
});

export function cloudActions(program: Program, source?: string) {
  const ui = source && program.layers[source];
  if (!ui || ui.role !== "frontend") return [];
  return program.actions.filter((a) => {
    const target = program.layers[a.layer];
    const reachable =
      target &&
      Object.entries(ui.requires).some(([id, iface]) => {
        const mid = program.layers[id];
        return (
          mid?.role === "local" &&
          mid.interface === iface &&
          mid.requires[a.layer] === target.interface
        );
      });
    return (
      target?.role === "cloud" &&
      (a.cloud?.operation === "daily" ||
        a.cloud?.operation === "readOwn" ||
        a.cloud?.operation === "compute" ||
        a.cloud?.operation === "merge" ||
        (a.cloud?.operation === "connector" && a.sideEffect === "payment")) &&
      reachable &&
      ui.allow?.includes(a.name) &&
      a.audience.includes("ui")
    );
  });
}

export function FunctionConsent({
  source,
  spec,
  identity,
  locked,
  refresh,
}: { source: string; spec: Action; identity: RecordContext; locked: boolean; refresh: number }) {
  const [status, show] = useState<FunctionAccess>();
  const [pending, wait] = useState(false);
  const [message, report] = useState("");
  const { dream, digest, version, epoch, hostSdkVersion } = identity;
  const { name, version: actionVersion } = spec;
  const [attempt, retry] = useState(0);
  useEffect(() => {
    void refresh;
    void attempt;
    if (spec.cloud?.operation === "connector") return;
    let live = true;
    const check = () =>
      cloudFunctions(rpc, { dream, digest, version, epoch, hostSdkVersion }, source)
        .access(name, actionVersion)
        .then(
          (v) => {
            if (live) {
              show(v);
              report("");
            }
          },
          () => {
            if (live) {
              show(undefined);
              report("暂时无法核对授权，请检查连接与酒店策略。");
            }
          },
        );
    if (!pending) void check();
    return () => {
      live = false;
    };
  }, [
    source,
    spec.cloud?.operation,
    dream,
    digest,
    version,
    epoch,
    hostSdkVersion,
    name,
    actionVersion,
    pending,
    refresh,
    attempt,
  ]);
  if (spec.cloud?.operation === "connector")
    return <small>外部服务 · {spec.cloud.service} · 每次操作都需本人确认外发与付费。</small>;
  async function decide(allow: boolean) {
    wait(true);
    try {
      show(await functionApproval(rpc, identity, source)(name, actionVersion, allow));
      report("");
    } catch {
      show(undefined);
      report("授权变更未能确认，请重新核对。");
    } finally {
      wait(false);
    }
  }
  return (
    <section className="stack" aria-label={`酒店云函数 · ${spec.name}`}>
      <strong>酒店云函数 · {spec.name}</strong>
      <small>
        {spec.cloud?.operation === "daily"
          ? `每天按世界协调时结算，可向当前旅者账户发放 ${spec.cloud.amount} 积分。`
          : spec.cloud?.operation === "merge"
            ? `可在酒店读取并合并写入 ${spec.cloud.resource} 的 ${spec.cloud.table} 表。范围限你有权编辑的记录，字段为 ${spec.cloud.fields.join("、")}。`
            : spec.cloud?.operation === "readOwn"
              ? `只读取你本人在 ${spec.cloud.resource} 的 ${spec.cloud.key}。隐私数据仍按酒店规则提醒。`
              : "在酒店运行已发布的计算。"}{" "}
        授权仅对当前版本的此界面生效。
      </small>
      {status && !status.enabled && <output>酒店尚未开放这项能力。</output>}
      {message && <output>{message}</output>}
      <div className="row">
        {status?.enabled && (
          <Button disabled={locked || pending} onClick={() => void decide(!status.allowed)}>
            {status.allowed ? "撤销云函数授权" : "允许此云函数"}
          </Button>
        )}
        <Button appearance="subtle" disabled={pending} onClick={() => retry(attempt + 1)}>
          核对授权
        </Button>
      </div>
    </section>
  );
}

const admin = functionAdministration(rpc);
export function FunctionSettings({
  run,
  allow,
}: {
  run: (job: () => Promise<unknown>) => void;
  allow: (event: React.ChangeEvent<HTMLInputElement>) => boolean;
}) {
  const styles = useStyles();
  const [value, show] = useState<FunctionPolicy>();
  const [count, set] = useState("");
  const [mode, choose] = useState<FunctionPolicy["network"]>("off");
  const { ask, dialog } = useDecision();
  const [busy, wait] = useState(false);
  const [message, report] = useState("");
  function display(v: FunctionPolicy) {
    show(v);
    set(String(v.perMinute));
    choose(v.network);
  }
  const valid = /^(0|[1-9][0-9]{0,2})$/.test(count) && Number(count) <= 600;
  function save(enabled: boolean, setting: "availability" | "rate" | "network" = "availability") {
    if (!value || busy || (setting === "rate" && !valid)) return;
    const network = setting === "network" ? mode : value.network;
    const perMinute = setting === "rate" ? Number(count) : value.perMinute;
    wait(true);
    run(async () => {
      try {
        if (
          enabled &&
          network !== value.network &&
          network !== "off" &&
          !(await ask(
            "应用新的联网策略？这会改变已发布梦境可调用的服务范围。每次付费仍需旅者本人确认。",
          ))
        )
          return;
        const next = await admin.save({ ...value, enabled, network, perMinute });
        // The independent save buttons must never apply a draft from the other field.
        show(next);
        if (setting === "rate") set(String(next.perMinute));
        if (setting !== "rate") choose(next.network);
        report(enabled ? "已更新。每项云函数仍需旅者单独授权。" : "已停用并清除原有授权。");
      } catch {
        report("未能更新，请重新读取策略并核对修订。");
      } finally {
        wait(false);
      }
    });
  }
  return (
    <section className={`panel stack ${styles.controls}`} aria-label="酒店云函数管理">
      <h2>酒店云函数</h2>
      <p>默认关闭。停用会撤销旅者的已有授权，再次启用后须重新确认。</p>
      <div className="row">
        <Button
          disabled={busy}
          onClick={() =>
            run(async () => {
              display(await admin.settings());
              report("");
            })
          }
        >
          读取云函数策略
        </Button>
      </div>
      {value && (
        <>
          <p>
            联网默认关闭。白名单模式只放行酒店标记的服务，清单模式允许梦境已声明的服务，申请模式还须管理员按范围审批。
            三种联网模式都要求酒店已配置服务路由，每次付费调用还需旅者确认。
          </p>
          <Switch
            className="adminSwitch"
            label="开放酒店云函数"
            checked={value.enabled}
            disabled={busy}
            onChange={(event, d) => {
              if (allow(event)) save(d.checked);
            }}
          />
          <Field
            label="每分钟调用上限"
            hint="输入 0 至 600 的整数"
            validationState={valid ? "none" : "error"}
          >
            <Input
              inputMode="numeric"
              value={count}
              onChange={(_, d) => set(d.value)}
              disabled={busy}
            />
          </Field>
          <Field label="云函数联网策略" hint="所有模式均受酒店的服务路由和单次付款确认限制。">
            <Select
              disabled={busy || !value.enabled}
              value={mode}
              onChange={(_, v) => choose(v.value as FunctionPolicy["network"])}
            >
              <option value="off">禁止联网</option>
              <option value="whitelist">仅允许白名单</option>
              <option value="declared">允许清单声明的服务</option>
              <option value="approval">造梦者申请，管理员审批</option>
            </Select>
          </Field>
          <div className="row">
            <Button
              disabled={busy || mode === value.network || !value.enabled}
              onClick={() => save(value.enabled, "network")}
            >
              保存联网策略
            </Button>
            <Button
              disabled={!valid || busy || Number(count) === value.perMinute}
              onClick={() => save(value.enabled, "rate")}
            >
              保存调用上限
            </Button>
            <small>修订 {value.revision}</small>
          </div>
        </>
      )}
      <output>{message}</output>
      {dialog}
    </section>
  );
}
