import { Button, Checkbox, Field, Input, Select } from "@fluentui/react-components";
import { AddRegular, DeleteRegular } from "@fluentui/react-icons";
import { useState } from "react";
import { validDataMigrations } from "../../../platform/sdk/src/data-rules";
import type { DataPermission, MigrationStep } from "../../../platform/sdk/src/migration";
import { fieldName } from "./MigrationFiles";
import { type Maintenance, grants, labels, when } from "./MigrationSession";

const choices = {
  rename: "重命名字段",
  booleanState: "已读标记转状态",
  stateBoolean: "状态转已读标记",
  default: "补全缺失字段",
} as const;
type Rule = {
  row: string;
  op: MigrationStep["op"];
  field: string;
  target: string;
  type: "string" | "number" | "boolean";
};
const fresh = (): Rule => ({
  row: crypto.randomUUID(),
  op: "rename",
  field: "",
  target: "",
  type: "string",
});
export function makeStep(r: Rule): MigrationStep | undefined {
  const { op, field, type, target } = r;
  if (!fieldName(field)) return;
  if (op !== "default")
    return fieldName(target) && field !== target ? { op, field, target } : undefined;
  if (
    type === "number" &&
    (!target.trim() ||
      !Number.isFinite(Number(target)) ||
      Math.abs(Number(target)) > Number.MAX_SAFE_INTEGER)
  )
    return;
  if (type === "boolean" && !["true", "false"].includes(target)) return;
  return {
    op,
    field,
    value: type === "number" ? Number(target) : type === "boolean" ? target === "true" : target,
  };
}

export function MigrationRules({ m, close }: { m: Maintenance; close: () => void }) {
  const from = m.data.schema;
  const [to, pick] = useState(String(from + 1));
  const [digest, bind] = useState("");
  const [steps, show] = useState<Rule[]>([fresh()]);
  const [batch, reset] = useState(() => crypto.randomUUID());
  const forward = Number(to) > from;
  const reverse = Number(to) < from;
  const valid =
    /^[1-9]\d{0,5}$/.test(to) &&
    Number(to) <= 100000 &&
    Math.abs(Number(to) - from) <= 1 &&
    (!digest || (m.can("publish") && /^[a-f0-9]{64}$/.test(digest)));
  const rules = steps.map(makeStep);
  const complete =
    rules.every((r) => r !== undefined) &&
    validDataMigrations([{ from, to: Number(to), steps: rules }]);
  const replace = (next: Rule[]) => {
    show(next);
    reset(crypto.randomUUID());
  };
  function start() {
    if (!valid || !complete) return;
    m.run(async ({ api }) => {
      await api.begin(batch, {
        kind: "migrate",
        rules: { from, to: Number(to), steps: rules, ...(digest && { package: digest }) },
      });
      close();
      return "已登记规则。请在任务中预演并核对兼容性。";
    });
  }
  return (
    <div className="transferPane stack">
      <h3>结构迁移与修复</h3>
      <div className="transferFields">
        <Field
          label="目标结构版本"
          hint={
            valid
              ? `当前 v${from} · ${forward ? "向前迁移" : reverse ? "反向迁移，需核查后续数据" : "保持结构版本，修复数据"}`
              : "结构版本每次只能增减 1 或保持不变。请检查版本号及包摘要。"
          }
        >
          <Input
            inputMode="numeric"
            value={to}
            disabled={m.busy}
            onChange={(_, v) => {
              pick(v.value);
              reset(crypto.randomUUID());
            }}
          />
        </Field>
        {m.can("publish") && (
          <Field
            label="联动发布的签名包摘要"
            hint="可选。填写完整 SHA-256 后，激活时还将发布该版本。"
          >
            <Input
              disabled={m.busy}
              value={digest}
              onChange={(_, v) => {
                bind(v.value);
                reset(crypto.randomUUID());
              }}
            />
          </Field>
        )}
      </div>
      <p>
        按步骤顺序执行。已读和未读分别对应 read 和
        unread，反向转换仅接受这两种值。只允许变更业务字段。
      </p>
      {steps.map((r, i) => {
        function set(fields: Partial<Rule>) {
          replace(steps.map((v, n) => (n === i ? { ...r, ...fields } : v)));
        }
        return (
          <div className="transferFields" key={r.row}>
            <Field label={`步骤 ${i + 1}`}>
              <Select
                value={r.op}
                disabled={m.busy}
                onChange={(_, v) => set({ op: v.value as Rule["op"], target: "", type: "string" })}
              >
                {Object.entries(choices).map(([k, v]) => (
                  <option value={k} key={k}>
                    {v}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="字段名">
              <Input
                value={r.field}
                disabled={m.busy}
                onChange={(_, v) => set({ field: v.value })}
              />
            </Field>
            {r.op === "default" && (
              <Field label="默认类型">
                <Select
                  value={r.type}
                  disabled={m.busy}
                  onChange={(_, v) => set({ type: v.value as Rule["type"], target: "" })}
                >
                  <option value="string">文本</option>
                  <option value="number">数值</option>
                  <option value="boolean">布尔值</option>
                </Select>
              </Field>
            )}
            <Field
              label={r.op === "default" ? "默认值" : "目标字段"}
              hint={r.op === "default" && r.type === "boolean" ? "true 或 false" : undefined}
            >
              <Input
                value={r.target}
                disabled={m.busy}
                onChange={(_, v) => set({ target: v.value })}
              />
            </Field>
            <Button
              icon={<DeleteRegular />}
              disabled={m.busy || steps.length === 1}
              onClick={() => replace(steps.filter((_, n) => i !== n))}
            >
              移除步骤 {i + 1}
            </Button>
          </div>
        );
      })}
      <div className="row">
        <Button
          icon={<AddRegular />}
          disabled={m.busy || steps.length >= 32}
          onClick={() => replace([...steps, fresh()])}
        >
          添加步骤
        </Button>
        <Button appearance="primary" disabled={m.busy || !valid || !complete} onClick={start}>
          登记迁移规则
        </Button>
        <Button disabled={m.busy} onClick={close}>
          取消编辑
        </Button>
      </div>
    </div>
  );
}

const permissionKeys = Object.keys(grants) as DataPermission[];
const traveler = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
export function MigrationMembers({ m }: { m: Maintenance }) {
  const [actor, change] = useState("");
  const [permissions, select] = useState<DataPermission[]>(["read"]);
  const [duration, limit] = useState("24");
  const hours = Number(duration);
  const valid = traveler.test(actor) && /^\d+$/.test(duration) && hours >= 1 && hours <= 8760;
  function apply(member: string, remove: boolean) {
    m.run(async ({ api, signal }) => {
      const note = remove
        ? `撤销旅者 ${member} 的全部数据委派。该旅者当前的暂存任务将被清除，已下载副本无法收回。`
        : `将旅者 ${member} 的数据委派设为 ${labels(permissions)}，有效期 ${hours} 小时。此操作会覆盖该旅者原有的数据委派并清除其暂存任务。`;
      if (!(await m.confirm(note))) return;
      signal.throwIfAborted();
      await api.grant(m.data.authority, member, remove ? [] : permissions, remove ? 0 : hours);
      change("");
      select(["read"]);
      limit("24");
      return remove ? "已撤销数据委派。" : "已更新数据委派。";
    });
  }
  return (
    <div className="transferPane stack">
      <h3>委派维护者</h3>
      <p>
        维护者须已获造梦者资格。按旅者编号授权当前梦境的正式数据。回档请在“数据回档”单独委派。联动发布仅适用于本次数据迁移所需的签名包，不授予仓库写入或独立上架权限。
      </p>
      {m.data.delegates.map((v) => (
        <div key={v.actor} className="creatorNow">
          <div>
            <code>{v.actor}</code>
            <p>
              {labels(v.permissions)} · {when(v.expires)} 到期
            </p>
          </div>
          <Button
            disabled={m.busy}
            onClick={() => {
              change(v.actor);
              select(v.permissions);
            }}
          >
            调整委派
          </Button>
          <Button disabled={m.busy} onClick={() => apply(v.actor, true)}>
            撤销委派
          </Button>
        </div>
      ))}
      <div className="transferFields">
        <Field label="维护者旅者编号">
          <Input
            disabled={m.busy}
            value={actor}
            onChange={(_, v) => {
              change(v.value.trim());
              select(["read"]);
            }}
          />
        </Field>
        <Field label="授权小时数" hint="1 至 8760 小时，从保存时开始计算。">
          <Input
            disabled={m.busy}
            value={duration}
            inputMode="numeric"
            onChange={(_, v) => limit(v.value)}
          />
        </Field>
      </div>
      <div className="row">
        {permissionKeys.map((k) => (
          <Checkbox
            disabled={
              k === "read" || m.busy || (!m.data.enabled && k !== "policy" && k !== "quota")
            }
            key={k}
            checked={permissions.includes(k)}
            label={grants[k]}
            onChange={(_, v) =>
              select(v.checked ? [...permissions, k] : permissions.filter((value) => value !== k))
            }
          />
        ))}
      </div>
      <small>梦境策略包含权限规则和角色分配。成员额度仅作用于本梦境。受托者不能再转授。</small>
      {permissions.includes("publish") && !permissions.includes("migrate") && (
        <output>还需选择“迁移结构”才能联动发布。</output>
      )}
      <Button
        appearance="primary"
        disabled={
          m.busy ||
          !valid ||
          (!m.data.enabled && !permissions.some((k) => k === "policy" || k === "quota")) ||
          (permissions.includes("publish") && !permissions.includes("migrate"))
        }
        onClick={() => apply(actor, false)}
      >
        保存委派
      </Button>
    </div>
  );
}
