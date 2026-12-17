import { Button, Field, Input, Switch } from "@fluentui/react-components";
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
import { rpc } from "./connection";

export function cloudActions(program: Program, source?: string) {
  const ui = source && program.layers[source];
  if (!ui || ui.role !== "frontend") return [];
  return program.actions.filter((a) => {
    const target = program.layers[a.layer];
    return (
      target?.role === "cloud" &&
      (a.cloud?.operation === "daily" || a.cloud?.operation === "compute") &&
      ui.requires[a.layer] === target.interface &&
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
export function FunctionSettings({ run }: { run: (job: () => Promise<unknown>) => void }) {
  const [value, show] = useState<FunctionPolicy>();
  const [count, set] = useState("");
  const [busy, wait] = useState(false);
  const [message, report] = useState("");
  function display(v: FunctionPolicy) {
    show(v);
    set(String(v.perMinute));
  }
  const valid = /^(0|[1-9][0-9]{0,2})$/.test(count) && Number(count) <= 600;
  function save(enabled: boolean) {
    if (!value || !valid || busy) return;
    wait(true);
    run(async () => {
      try {
        display(await admin.save({ ...value, enabled, perMinute: Number(count) }));
        report(enabled ? "已更新。每项云函数仍需旅者单独授权。" : "已停用并清除原有授权。");
      } catch {
        report("未能更新，请重新读取策略并核对修订。");
      } finally {
        wait(false);
      }
    });
  }
  return (
    <section className="stack" aria-label="酒店云函数管理">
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
          <Switch
            label="开放酒店云函数"
            checked={value.enabled}
            disabled={busy || !valid}
            onChange={(_, d) => save(d.checked)}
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
          <div className="row">
            <Button
              disabled={!valid || busy || Number(count) === value.perMinute}
              onClick={() => save(value.enabled)}
            >
              保存调用上限
            </Button>
            <small>修订 {value.revision}</small>
          </div>
        </>
      )}
      <output>{message}</output>
    </section>
  );
}
