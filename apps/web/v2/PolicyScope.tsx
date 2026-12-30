import { Button, Field, Input, Select } from "@fluentui/react-components";
import { useState } from "react";
import type {
  Action,
  DirectoryEntry,
  Level,
  Mode,
  PermissionDecision,
  PermissionView,
  Rule,
  RuntimeBudget,
  Settings,
  manage,
} from "../../../platform/sdk/src/policy";

type Workspace = {
  data: Settings;
  api: ReturnType<typeof manage>;
  execute: (action: () => Promise<unknown>) => void;
};
const status = {
  applied: "生效",
  forced: "强制禁止",
  blocked: "被强制禁止覆盖",
  broader: "被更具体的规则覆盖",
  sameLevelDeny: "同级有禁止规则",
};
const ranks = {
  forced: "强制禁止",
  person: "个人",
  membership: "角色和用户组",
  everyone: "所有人",
  default: "默认",
};
const effects = { Block: "强制禁止", Allow: "允许", Deny: "禁止" };
export function subjectName(data: Settings, r: Rule) {
  if (r.who === "Everyone") return "所有人";
  const who = r.who;
  if ("Person" in who) return data.people?.find((p) => p.id === who.Person)?.name ?? who.Person;
  const id = "Role" in who ? who.Role : who.Group;
  const kind = "Role" in who ? "role" : "group";
  const name = data.directory?.find((s) => s.kind === kind && s.id === id)?.label ?? id;
  return `${kind === "role" ? "角色" : "用户组"} · ${name}`;
}
function Decision({
  title,
  data,
  result,
}: { title: string; data: Settings; result: PermissionDecision }) {
  const { layer } = result;
  return (
    <div className="stack">
      <strong>
        {title} · {result.allowed ? "通过策略检查" : "拒绝"}
      </strong>
      <span>
        本层采用{ranks[layer.level]}
        {layer.conflict ? "，同级冲突时禁止优先" : ""}。
        {!result.admission && "尚未满足实例开放条件。"}
        {result.otherAllowed === false && "另一层策略也有限制。"}
      </span>
      {layer.matched
        .filter((x, i, all) => all.findIndex((y) => JSON.stringify(y) === JSON.stringify(x)) === i)
        .map((x) => (
          <span key={JSON.stringify(x.rule)}>
            {subjectName(data, x.rule)} · {effects[x.rule.effect]} · {status[x.status]}
          </span>
        ))}
    </div>
  );
}
export function Preview({
  api,
  data,
  cap,
  mode,
  rules,
  scope,
  needsTarget,
}: {
  api: Workspace["api"];
  data: Settings;
  cap: Action;
  mode: Mode;
  rules: Rule[];
  scope: string;
  needsTarget: boolean;
}) {
  const [person, pick] = useState("");
  const [target, choose] = useState("");
  const [proof, show] = useState<{ token: string; view?: PermissionView }>();
  const token = JSON.stringify({
    person,
    target,
    cap,
    rules,
    mode,
    scope,
    revision: data.revision,
  });
  const selected = scope || target;
  const preview = async () => {
    try {
      const view = await api.preview(person, cap, selected || undefined, {
        mode,
        rules,
        targeted: Boolean(scope),
      });
      show({ token, view: view.revision === data.revision ? view : undefined });
    } catch {
      show({ token });
    }
  };
  return (
    <details>
      <summary>旅者权限预览</summary>
      <div className="stack">
        <Field label="检查旅者">
          <Select value={person} onChange={(e) => pick(e.target.value)}>
            <option value="">选择旅者</option>
            {data.people?.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name ?? p.id}
              </option>
            ))}
          </Select>
        </Field>
        {needsTarget && !scope && (
          <Field label="检查梦境">
            <Select value={target} onChange={(e) => choose(e.target.value)}>
              <option value="">选择梦境</option>
              {data.dreams?.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </Select>
          </Field>
        )}
        <Button disabled={!person || (needsTarget && !selected)} onClick={() => void preview()}>
          对比当前规则和草稿
        </Button>
        {proof?.token === token &&
          (proof.view ? (
            <div className="stack">
              <Decision title="当前" data={data} result={proof.view.current} />
              {proof.view.proposed && (
                <Decision title="保存后" data={data} result={proof.view.proposed} />
              )}
            </div>
          ) : (
            <p role="alert">无法预览，请重新读取策略。</p>
          ))}
        <small>此处只检查选中操作的策略。实际调用仍需旅者授权、可用设备与剩余额度。</small>
      </div>
    </details>
  );
}
function Checks({
  entries,
  selected,
  name,
}: { entries: DirectoryEntry[]; selected: string[]; name: string }) {
  return (
    <div className="row">
      {entries.map((r) => (
        <label key={r.id}>
          <input
            type="checkbox"
            name={name}
            defaultChecked={selected.includes(r.id)}
            value={r.id}
          />
          {r.label}
        </label>
      ))}
    </div>
  );
}
const checked = (f: FormData, k: string) => f.getAll(k).map(String);
export function Directory({ api, data, execute, dream }: Workspace & { dream?: string }) {
  const [kind, set] = useState<"role" | "group">("role");
  const [key, choose] = useState("");
  const [person, pick] = useState("");
  const [batch, toggle] = useState(false);
  const rows = data.directory ?? [];
  const roles = rows.filter((r) => r.kind === "role");
  const groups = rows.filter((r) => r.kind === "group");
  const current = rows.find((r) => r.kind === kind && r.id === key);
  const row = data.memberships?.find((m) => m.person === person);
  const inherited = new Set(
    groups.filter((g) => row?.groups.includes(g.id)).flatMap((g) => g.roles),
  );
  return (
    <details>
      <summary>
        角色和用户组 · {roles.length} 个角色，{groups.length} 个组
      </summary>
      <div className="stack">
        <Field label="管理名录">
          <Select
            value={kind}
            onChange={(e) => {
              set(e.target.value as typeof kind);
              choose("");
            }}
          >
            <option value="role">角色</option>
            <option value="group">用户组</option>
          </Select>
        </Field>
        <Field label="编辑对象">
          <Select value={key} onChange={(e) => choose(e.target.value)}>
            <option value="">新建</option>
            {rows
              .filter((r) => r.kind === kind)
              .map((r) => (
                <option value={r.id} key={r.id}>
                  {r.label}
                </option>
              ))}
          </Select>
        </Field>
        <form
          className="stack"
          key={kind + key + data.revision}
          onSubmit={(e) => {
            e.preventDefault();
            const f = new FormData(e.currentTarget);
            const fixed =
              dream && kind === "role" && !key
                ? String(f.get("roleId") ?? "")
                    .trim()
                    .toLowerCase()
                : "";
            if (fixed && roles.some((role) => role.id === fixed)) {
              const input = e.currentTarget.elements.namedItem("roleId");
              if (input instanceof HTMLInputElement) {
                input.setCustomValidity("这个角色编号已存在，请在编辑对象中选择已有角色。");
                input.reportValidity();
              }
              return;
            }
            execute(() =>
              api.directory(data.revision, {
                id: key || fixed || crypto.randomUUID(),
                kind,
                label: String(f.get("label")),
                roles: checked(f, "roles"),
              }),
            );
          }}
        >
          <Field label="名称">
            <Input name="label" required maxLength={96} defaultValue={current?.label ?? ""} />
          </Field>
          {dream &&
            kind === "role" &&
            (key ? (
              <small>角色编号 {key}</small>
            ) : (
              <Field
                label="角色编号（可选）"
                hint="云函数按编号识别角色。可填写开发者提供的 UUID，留空会自动生成。"
              >
                <Input
                  name="roleId"
                  maxLength={36}
                  pattern="[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
                  onInput={(event) => event.currentTarget.setCustomValidity("")}
                />
              </Field>
            ))}
          {kind === "group" && (
            <fieldset>
              <legend>整组分配角色</legend>
              <Checks entries={roles} selected={current?.roles ?? []} name="roles" />
            </fieldset>
          )}
          <Button type="submit">{kind === "group" ? "保存用户组" : "保存角色"}</Button>
        </form>
        <Field label="分配对象">
          <Select
            value={person}
            onChange={(e) => {
              pick(e.target.value);
              toggle(false);
            }}
          >
            <option value="">选择成员</option>
            {data.people?.map((p) => (
              <option value={p.id} key={p.id}>
                {p.name ?? p.id}
              </option>
            ))}
          </Select>
        </Field>
        {person && (
          <form
            className="stack"
            key={person + data.revision}
            onSubmit={(e) => {
              e.preventDefault();
              const f = new FormData(e.currentTarget);
              execute(() =>
                api.memberships(
                  data.revision,
                  [person, ...checked(f, "people")],
                  checked(f, "roles"),
                  checked(f, "groups"),
                ),
              );
            }}
          >
            <fieldset>
              <legend>直接分配的角色</legend>
              <Checks entries={roles} selected={row?.roles ?? []} name="roles" />
            </fieldset>
            <fieldset>
              <legend>所属用户组</legend>
              <Checks entries={groups} selected={row?.groups ?? []} name="groups" />
            </fieldset>
            {inherited.size > 0 && (
              <small>
                当前从用户组继承的角色有{" "}
                {roles
                  .filter((r) => inherited.has(r.id))
                  .map((r) => r.label)
                  .join("、")}
                。
              </small>
            )}
            <label>
              <input type="checkbox" checked={batch} onChange={(e) => toggle(e.target.checked)} />{" "}
              批量分配给其他成员
            </label>
            {batch && (
              <fieldset>
                <legend>同时替换所选成员的角色和用户组</legend>
                <div className="row">
                  {data.people
                    ?.filter((p) => p.id !== person)
                    .map((p) => (
                      <label key={p.id}>
                        <input type="checkbox" name="people" value={p.id} />
                        {p.name ?? p.id}
                      </label>
                    ))}
                </div>
              </fieldset>
            )}
            <Button type="submit">保存成员关系</Button>
          </form>
        )}
      </div>
    </details>
  );
}
const fields: [keyof RuntimeBudget, string, number, number][] = [
  ["subscriptions", "同时订阅数", 0, 1000000],
  ["intervalMs", "最短订阅间隔（毫秒）", 250, 60000],
  ["backgroundSeconds", "限时后台时长（秒，0 关闭所有后台计算）", 0, 3600],
  ["backgroundIntervalMs", "后台计算最短间隔（毫秒）", 1000, 60000],
  ["computeSlots", "并行计算任务数", 0, 8],
  ["computeMemoryMiB", "计算内存上限（MiB）", 0, 16],
  ["computeBuffer", "计算任务总缓冲上限（字节）", 0, 262144],
  ["computeTimeMs", "单步最大耗时（毫秒）", 0, 30000],
  ["computeIdleMs", "计算会话闲置上限（毫秒）", 1000, 300000],
  ["computeInput", "每步输入上限（字节）", 0, 16384],
  ["computeOutput", "每步输出上限（字节）", 0, 65536],
  ["recordsPerMinute", "每分钟记录操作数", 0, 10000000],
  ["functionsPerMinute", "每分钟云函数次数", 0, 10000000],
  ["connectorCallsPerMinute", "每分钟云端外联次数（含对账）", 0, 10000000],
  ["connectorCostPerDay", "每日外联费用总额（服务计费单位，UTC）", 0, Number.MAX_SAFE_INTEGER],
  ["locationIntervalMs", "最短定位间隔（毫秒）", 1000, 600000],
  ["clipboardBytes", "单次剪贴板上限（字节）", 0, 8388608],
  ["uploadBytes", "单个附件上限（字节）", 0, 1073741824],
  ["connections", "并发设备网络连接", 0, 4096],
  ["streams", "其中持续连接", 0, 4096],
  ["traffic", "设备每分钟收发总量（字节）", 0, 1073741824],
];
export function Budget({
  api,
  data,
  execute,
  scope,
  target,
}: Workspace & { scope: Level; target: string | null }) {
  const own = data.budgets?.find((x) => x.scope === scope && x.target === target);
  const base = own ?? data.budgets?.find((x) => x.scope === scope && !x.target);
  return (
    <form
      className="stack"
      onSubmit={(e) => {
        e.preventDefault();
        const f = new FormData(e.currentTarget);
        const limits = Object.fromEntries(
          fields.map(([id]) => [id, f.get(id) === "" ? null : Number(f.get(id))]),
        );
        execute(() => api.runtime(data.revision, scope, target, limits));
      }}
    >
      <strong>运行额度</strong>
      {scope === "instance" && (
        <small>
          订阅、记录操作、云函数、云端外联和设备联网按全酒店合计。每次操作和每台设备的限制仍单独生效。
          外联费用包括已结算金额和待结算预留，按发起日期计入。
        </small>
      )}
      <small>
        {own ? "已单独设置" : base ? "继承默认额度" : "本层未设置"}
        。保存将替换此范围的整组额度，留空表示本层不限制该项。其他层与平台各自的限制仍有效。收紧后将中止超额上传，订阅需重新核验。
      </small>
      <div className="row">
        {fields.map(([id, label, min, max]) => (
          <Field key={id} label={label}>
            <Input
              type="number"
              name={id}
              min={min}
              max={max}
              defaultValue={String(base?.runtime[id] ?? "")}
              placeholder="不限制"
            />
          </Field>
        ))}
      </div>
      <div className="row">
        <Button type="submit">保存运行额度</Button>
        {own && (
          <Button
            type="button"
            onClick={() => execute(() => api.runtime(data.revision, scope, target, null))}
          >
            {scope === "instance"
              ? "移除全酒店运行额度"
              : target
                ? "恢复继承运行额度"
                : "移除默认运行额度"}
          </Button>
        )}
      </div>
    </form>
  );
}
const actions: Record<string, string> = {
  setSdkPolicy: "更新策略",
  setMembership: "调整角色和组",
  setQuota: "调整额度",
  trustReader: "调整版本信任",
  decideAccess: "处理开放权限",
  requestAccess: "提交开放申请",
};
export function Audit({ data, names }: { data: Settings; names: Record<Action, string> }) {
  return (
    <details>
      <summary>最近的策略变更</summary>
      {data.audit?.length ? (
        <ol>
          {data.audit.map((e) => (
            <li key={e.revision}>
              <time dateTime={e.at}>
                {new Date(e.at).toLocaleString("zh-CN", { hour12: false })}
              </time>{" "}
              · {actions[e.action]}
              {e.cap && ` · ${names[e.cap]}`} · 修订 {e.revision}
            </li>
          ))}
        </ol>
      ) : (
        <p>暂无策略变更。</p>
      )}
    </details>
  );
}
