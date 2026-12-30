import { Button, Field, Input, Select } from "@fluentui/react-components";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  type Action,
  type Decision,
  type Entity,
  type Level,
  type Mode,
  type Rule,
  type Settings,
  manage,
} from "../../../platform/sdk/src/policy";
import { NetworkPanel } from "./NetworkPanel";
import { NumberStepper } from "./NumberStepper";
import { Audit, Budget, Directory, Preview, subjectName } from "./PolicyScope";
import { RecordPolicyPanel } from "./RecordPolicyPanel";
import { VaultPolicyPanel } from "./VaultPolicyPanel";
import { rpc } from "./connection";
const names: Record<Action, string> = {
  open: "打开梦境",
  cloudCompute: "运行酒店云函数",
  localCompute: "运行本地计算模块",
  mediaPlayback: "控制本机音频播放",
  localState: "保存本机梦境记录",
  fileRead: "读取有权访问的附件",
  fileUpload: "上传附件",
  fileDelete: "移除附件",
  e2eeRead: "授权读取加密正文",
  automationAction: "工具调用已声明动作",
  automationOpen: "工具打开梦境与传参",
  automationRead: "工具读取公开控件",
  automationControl: "工具操作公开控件",
  automationVisual: "工具获取梦境画面",
  automationPoint: "工具按画面位置操作",
  dreamInvoke: "跨梦境委托调用",
  backgroundTask: "限时后台计算",
  backgroundLong: "长期后台计算",
  backgroundMedia: "关闭窗口后继续播放",
  netPublic: "公网服务",
  netLan: "局域网指定服务",
  netLocal: "设备本机指定服务",
  netPlain: "明文 HTTP 与 WS",
  netRequest: "普通网络请求",
  netStream: "流式上传与接收",
  netSse: "服务器发送事件",
  netSocket: "WebSocket 消息",
  notifyInstant: "运行中通知",
  notifyScheduled: "本地定时提醒",
  notifyRemote: "远程推送",
  captureMicrophone: "麦克风",
  captureCamera: "摄像头",
  captureScreen: "共享屏幕",
  captureBackgroundMicrophone: "后台麦克风",
  captureBackgroundCamera: "后台摄像头",
  captureBackgroundScreen: "后台共享屏幕",
  locationOnce: "单次定位",
  locationForeground: "前台连续定位",
  locationBackground: "酒店内后台连续定位",
  locationCoarse: "粗略位置",
  locationPrecise: "精确位置",
  memberDirectory: "查询梦境成员名录",
  memberSelect: "在宿主窗口选择旅者",
  memberProfile: "经授权展示梦境昵称和头像",
  clipboardRead: "从剪贴板粘贴",
  clipboardWrite: "复制到剪贴板",
  clipboardReadText: "粘贴纯文本",
  clipboardReadRich: "粘贴富文本",
  clipboardReadImage: "粘贴图片",
  clipboardReadFile: "粘贴文件",
  clipboardWriteText: "复制纯文本",
  clipboardWriteRich: "复制富文本",
  clipboardWriteImage: "复制图片",
  clipboardWriteFile: "复制文件",
  e2eeExport: "导出加密附件的明文副本",
  e2eeSend: "发送加密消息",
  read: "读取记录",
  write: "写入与删除记录",
  favorites: "整理收藏",
  review: "发表评价",
  create: "创建项目",
  queue: "提交构建",
  publish: "发布版本",
};
const types: Record<Mode, string> = {
  disabled: "禁用",
  specified: "指定开放",
  approval: "申请开放",
  open: "全部开放",
};
const decisions = {
  pending: "待审批",
  approved: "已批准",
  specified: "已指定",
  revoked: "已撤销",
  rejected: "已拒绝",
};
const groups: { scope: "dream" | "traveler" | "studio"; name: string; actions: Action[] }[] = [
  {
    name: "梦境 SDK",
    scope: "dream",
    actions: [
      "open",
      "cloudCompute",
      "localCompute",
      "mediaPlayback",
      "localState",
      "read",
      "write",
      "fileRead",
      "fileUpload",
      "fileDelete",
      "e2eeSend",
      "e2eeRead",
      "e2eeExport",
      "dreamInvoke",
      "backgroundMedia",
      "backgroundTask",
      "backgroundLong",
    ],
  },
  {
    name: "自动化",
    scope: "dream",
    actions: [
      "automationAction",
      "automationOpen",
      "automationRead",
      "automationControl",
      "automationVisual",
      "automationPoint",
    ],
  },
  {
    name: "设备联网",
    scope: "dream",
    actions: [
      "netPublic",
      "netLan",
      "netLocal",
      "netPlain",
      "netRequest",
      "netStream",
      "netSse",
      "netSocket",
    ],
  },
  {
    name: "通知与提醒",
    scope: "dream",
    actions: ["notifyInstant", "notifyScheduled", "notifyRemote"],
  },
  {
    name: "媒体采集",
    scope: "dream",
    actions: [
      "captureMicrophone",
      "captureCamera",
      "captureScreen",
      "captureBackgroundMicrophone",
      "captureBackgroundCamera",
      "captureBackgroundScreen",
    ],
  },
  {
    name: "地理定位",
    scope: "dream",
    actions: [
      "locationOnce",
      "locationForeground",
      "locationBackground",
      "locationCoarse",
      "locationPrecise",
    ],
  },
  {
    name: "剪贴板",
    scope: "dream",
    actions: [
      "clipboardRead",
      "clipboardWrite",
      "clipboardReadText",
      "clipboardReadRich",
      "clipboardReadImage",
      "clipboardReadFile",
      "clipboardWriteText",
      "clipboardWriteRich",
      "clipboardWriteImage",
      "clipboardWriteFile",
    ],
  },
  { name: "客户端 SDK", scope: "traveler", actions: ["favorites", "review"] },
  { name: "开发者 SDK", scope: "studio", actions: ["create", "queue", "publish"] },
];
const effects = { Deny: "禁止", Allow: "允许", Block: "强制禁止" };
const levels = { person: "旅者总额", dream: "梦境总额", member: "本梦境内的个人额度" };
type Run = (fn: () => Promise<unknown>) => void;
type Execute = (fn: () => Promise<unknown>) => void;
type Api = ReturnType<typeof manage>;
function label(who: Entity) {
  return who.name ? `${who.name} · ${who.id.slice(0, 8)}` : who.id;
}
function Choices({ items }: { items: Entity[] }) {
  return items.map((x) => (
    <option key={x.id} value={x.id}>
      {label(x)}
    </option>
  ));
}
function ApprovedReaders({ api, execute, data }: { api: Api; execute: Execute; data: Settings }) {
  const [selection, pick] = useState("");
  const [reviewed, review] = useState(false);
  const target = data.readers?.find((x) => `${x.dream}.${x.digest}` === selection);
  return (
    <section className="stack">
      <Field label="单独核准可读取正文的版本">
        <Select
          value={selection}
          onChange={(_, d) => {
            pick(d.value);
            review(false);
          }}
        >
          <option value="">选择已发布的版本</option>
          {data.readers?.map((x) => (
            <option key={`${x.dream}.${x.digest}`} value={`${x.dream}.${x.digest}`}>
              {x.approved ? "已核准" : "未核准"} · {x.name} {x.version} · {x.digest.slice(0, 12)}
              {!x.current && "（旧版）"}
            </option>
          ))}
        </Select>
      </Field>
      {target && (
        <>
          <p style={{ overflowWrap: "anywhere" }}>
            代码来源 <bdi>{target.source}</bdi>
            <br />
            包摘要 <code>{target.digest}</code>
          </p>
          {!target.approved && (
            <label>
              <input
                type="checkbox"
                checked={reviewed}
                onChange={(e) => review(e.target.checked)}
              />{" "}
              我已核验发布者、此版本源码和数据外发路径。获授权的梦境能保留已读内容。
            </label>
          )}
          <div>
            <Button
              disabled={!target.approved && !reviewed}
              onClick={() =>
                execute(() =>
                  api.trustReader(data.revision, target.dream, target.digest, !target.approved),
                )
              }
            >
              {target.approved ? "撤销此版本" : "核准此版本"}
            </Button>
          </div>
        </>
      )}
    </section>
  );
}
function FieldRules({
  data,
  items,
  list,
  edit,
}: { data: Settings; items: Entity[]; list: Rule[]; edit: (a: Rule[]) => void }) {
  const [level, set] = useState("Everyone");
  const [who, pick] = useState("");
  const [effect, choose] = useState<Rule["effect"]>("Deny");
  const subjects = { Everyone: "所有人", Person: "单个旅者", Group: "用户组", Role: "角色" };
  return (
    <div className="stack">
      <p>同级禁止优先。强制禁止始终优先，允许仍受上层策略和旅者授权限制。</p>
      {list.map((r, i) => {
        return (
          <div key={JSON.stringify(r)} className="row">
            <strong>{effects[r.effect]}</strong> {subjectName(data, r)}
            <Button onClick={() => edit(list.filter((_, j) => i !== j))}>移除</Button>
          </div>
        );
      })}
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          const rule: Rule = {
            who:
              level === "Everyone"
                ? "Everyone"
                : level === "Person"
                  ? { Person: who }
                  : level === "Role"
                    ? { Role: who }
                    : { Group: who },
            effect,
          };
          if (!list.some((x) => JSON.stringify(x) === JSON.stringify(rule))) edit([...list, rule]);
        }}
      >
        <Field label="适用对象">
          <Select
            value={level}
            onChange={(e) => {
              set(e.target.value);
              pick("");
            }}
          >
            {Object.entries(subjects).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </Select>
        </Field>
        {level === "Person" ? (
          <Field label="旅者">
            <Select required value={who} onChange={(e) => pick(e.target.value)}>
              <option value="">选择旅者</option>
              <Choices items={items} />
            </Select>
          </Field>
        ) : level !== "Everyone" ? (
          <Field label={level === "Role" ? "角色" : "用户组"}>
            <Select required value={who} onChange={(e) => pick(e.target.value)}>
              <option value="">从名录选择</option>
              {data.directory
                ?.filter((x) => x.kind === (level === "Role" ? "role" : "group"))
                .map((x) => (
                  <option key={x.id} value={x.id}>
                    {x.label}
                  </option>
                ))}
            </Select>
          </Field>
        ) : null}
        <Field label="规则效果">
          <Select value={effect} onChange={(e) => choose(e.target.value as Rule["effect"])}>
            {Object.entries(effects).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </Select>
        </Field>
        <Button type="submit">加入草稿</Button>
      </form>
    </div>
  );
}
function Operation({
  api,
  execute,
  cap,
  data,
  admin,
  dream,
}: { api: Api; execute: Execute; cap: Action; data: Settings; admin: boolean; dream?: string }) {
  const current = data.modes.find((x) => x.cap === cap)?.mode ?? "open";
  const [mode, pick] = useState(current);
  const [rules, edit] = useState(data.policies?.find((p) => p.cap === cap)?.rules ?? []);
  const [reason, set] = useState("");
  const scoped = groups.some((g) => g.scope === "dream" && g.actions.includes(cap));
  const choices = (scoped ? data.dreams : data.people) ?? [];
  const [target, select] = useState("");
  const { revision } = data;
  const [scope, scopeTo] = useState("");
  const [more, extra] = useState<Action[]>([]);
  const batchOptions =
    groups.find((g) => g.actions.includes(cap))?.actions.filter((v) => v !== cap) ?? [];
  const changedMode =
    admin &&
    !scope &&
    [cap, ...more].some((k) => (data.modes.find((x) => x.cap === k)?.mode ?? "open") !== mode);
  const entries = data.access.filter(
    (a) => a.cap === cap && (admin || a.target === (scoped ? dream : data.self)),
  );
  const decide = (id: string, x: Decision) => execute(() => api.decide(revision, cap, id, x));
  const pending = entries.some((x) => x.status === "pending" || x.status === "approved");
  return (
    <div className="stack">
      <strong>实例当前策略 · {types[current]}</strong>
      {admin && scoped && (
        <Field label="实例规则适用范围">
          <Select
            value={scope}
            onChange={(e) => {
              const id = e.target.value;
              scopeTo(id);
              edit(
                (id
                  ? data.targets?.find((x) => x.cap === cap && x.dream === id)
                  : data.policies?.find((x) => x.cap === cap)
                )?.rules ?? [],
              );
              pick(current);
              extra([]);
            }}
          >
            <option value="">所有梦境</option>
            <Choices items={data.dreams ?? []} />
          </Select>
        </Field>
      )}
      {admin && !scope && (
        <Field label="开放方式">
          <Select value={mode} onChange={(e) => pick(e.target.value as Mode)}>
            {Object.entries(types).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </Select>
        </Field>
      )}
      {(admin || (dream && scoped)) && (
        <>
          <details>
            <summary>
              {admin ? "实例规则" : "梦境内规则"} · {rules.length} 条
            </summary>
            <FieldRules data={data} list={rules} items={data.people ?? []} edit={edit} />
          </details>
          <Preview
            key={scope}
            api={api}
            data={data}
            cap={cap}
            mode={mode}
            rules={rules}
            scope={scope}
            needsTarget={Boolean(admin && scoped)}
          />
          <details>
            <summary>同时应用到其他操作 · 已选 {more.length} 项</summary>
            <p>保存时将覆盖所选操作在当前范围的规则。权限预览只针对主操作。</p>
            <div className="row">
              {batchOptions.map((x) => (
                <label key={x}>
                  <input
                    type="checkbox"
                    checked={more.includes(x)}
                    onChange={(e) =>
                      extra(e.target.checked ? [...more, x] : more.filter((v) => v !== x))
                    }
                  />{" "}
                  {names[x]}
                </label>
              ))}
            </div>
          </details>
          {changedMode && (
            <p role="alert">
              更改开放方式会撤销相应操作的指定、批准和待审批申请。若变更涉及授权读取加密正文，还会清除该操作已核准的版本。
            </p>
          )}
          <div>
            <Button
              appearance="primary"
              onClick={() =>
                execute(() =>
                  api.batch(revision, cap, [cap, ...more], mode, rules, scope || undefined),
                )
              }
            >
              保存{admin ? "实例" : "梦境"}规则{more.length > 0 && ` · ${1 + more.length} 项操作`}
            </Button>
          </div>
        </>
      )}
      {admin && cap === "e2eeRead" && (
        <>
          <p>梦境需通过版本核验，旅者还须单独授权。切换开放方式会清除全部已核准版本。</p>
          {current !== "disabled" && <ApprovedReaders api={api} execute={execute} data={data} />}
        </>
      )}
      {admin && current === "specified" && (
        <div className="row">
          <Field label={scoped ? "指定梦境" : "指定旅者"}>
            <Select value={target} onChange={(e) => select(e.target.value)}>
              <option value="">选择对象</option>
              <Choices items={choices} />
            </Select>
          </Field>
          <Button disabled={!target} onClick={() => decide(target, "specified")}>
            指定开放
          </Button>
        </div>
      )}
      {!admin && data.management?.owner !== false && current === "approval" && !pending && (
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            execute(() => api.request(revision, cap, reason));
          }}
        >
          <Field label="申请理由">
            <Input required maxLength={150} value={reason} onChange={(e) => set(e.target.value)} />
          </Field>
          <Button type="submit">提交申请</Button>
        </form>
      )}
      {entries.map((x) => (
        <div className="row" key={x.target}>
          <strong>{choices.find((y) => y.id === x.target)?.name ?? x.target}</strong>
          {decisions[x.status]} · {x.reason}
          {admin && x.status === "pending" && (
            <>
              <Button onClick={() => decide(x.target, "approved")}>批准</Button>
              <Button onClick={() => decide(x.target, "rejected")}>拒绝</Button>
            </>
          )}
          {admin && ["approved", "specified"].includes(x.status) && (
            <Button onClick={() => decide(x.target, "revoked")}>撤销</Button>
          )}
        </div>
      ))}
    </div>
  );
}
function Limits({
  api,
  execute,
  data,
  admin,
}: { api: Api; execute: Execute; data: Settings; admin: boolean }) {
  const [scope, change] = useState<Level>(admin ? "person" : "member");
  const [key, pick] = useState("");
  const shared = scope === "instance";
  const target = shared ? null : key || null;
  const items = (scope === "dream" ? data.dreams : data.people) ?? [];
  const record = data.quotas?.find((q) => q.scope === scope && q.target === target);
  const base = data.quotas?.find((q) => q.scope === scope && !q.target);
  const current = shared ? data.instanceUsage : items.find((x) => x.id === target);
  const used = current?.used ?? 0;
  const reserved = current?.reserved ?? 0;
  const quota = record ?? base;
  const [preview, setPreview] = useState<{
    scope: Level;
    target: string | null;
    revision: number;
    bytes: number;
  }>();
  const after =
    preview?.scope === scope && preview.target === target && preview.revision === data.revision
      ? preview.bytes
      : undefined;
  return (
    <details>
      <summary>运行与存储额度</summary>
      <div className="stack">
        <div className="row">
          {admin && (
            <Field label="额度范围">
              <Select
                value={scope}
                onChange={(e) => {
                  change(e.target.value as Level);
                  pick("");
                }}
              >
                <option value="instance">全酒店合计</option>
                <option value="person">旅者总额</option>
                <option value="dream">梦境总额</option>
              </Select>
            </Field>
          )}
          {shared ? (
            <p>
              所有旅者和梦境共同使用这份额度。旅者总额和梦境总额分别限制每一位旅者和每一个梦境。
            </p>
          ) : (
            <Field label={admin ? "额度对象" : levels.member}>
              <Select value={key} onChange={(e) => pick(e.target.value)}>
                <option value="">{admin ? "默认额度" : "选择本梦境成员"}</option>
                <Choices items={items} />
              </Select>
            </Field>
          )}
        </div>
        {(admin || key) && (
          <form
            key={`quota-form-${scope}-${key}-${data.revision}`}
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              const f = new FormData(e.currentTarget);
              execute(() =>
                api.quota(data.revision, {
                  scope,
                  target,
                  item: Number(f.get("item")),
                  bytes: Number(f.get("bytes")),
                }),
              );
            }}
          >
            <p>
              {record ? "已单独设置" : base ? "继承默认值" : "本层未限制总量"}
              {current && (
                <>
                  {" "}
                  · 已用 {Math.max(0, used - reserved).toLocaleString()} B · 在途预留{" "}
                  {reserved.toLocaleString()} B
                  {quota && <> · 本层剩余 {Math.max(0, quota.bytes - used).toLocaleString()} B</>}
                </>
              )}
              。记录、附件和密文投递按逻辑大小合计，历史另计。收紧后保留已有内容，可能取消在途上传。可新增量取各层剩余额度的最小值。
            </p>
            <div className="row">
              <Field label="存储总量（字节）">
                <Input
                  name="bytes"
                  onChange={(_, entry) =>
                    setPreview(
                      entry.value
                        ? { scope, target, revision: data.revision, bytes: Number(entry.value) }
                        : undefined,
                    )
                  }
                  type="number"
                  min={0}
                  max={Number.MAX_SAFE_INTEGER}
                  required
                  defaultValue={String(record?.bytes ?? base?.bytes ?? "")}
                />
              </Field>
              <Field label="单条记录上限（字节）">
                <NumberStepper
                  key={data.revision}
                  name="item"
                  ariaLabel="单条记录上限（字节）"
                  min={0}
                  max={65536}
                  value={record?.item ?? base?.item ?? 65536}
                />
              </Field>
              {current && after !== undefined && Number.isSafeInteger(after) && after >= 0 && (
                <output>
                  按当前用量，调整后本层{after >= used ? "剩余" : "超出"}{" "}
                  {Math.abs(after - used).toLocaleString()} B
                </output>
              )}
              <Button type="submit">保存额度</Button>
              {record && (
                <Button
                  type="button"
                  onClick={() =>
                    execute(() => api.quota(data.revision, { scope, target, inherit: true }))
                  }
                >
                  {shared ? "移除全酒店存储额度" : key ? "恢复继承" : "移除默认额度"}
                </Button>
              )}
            </div>
          </form>
        )}
        {(admin || key) && (
          <Budget
            key={`quota-budget-${scope}-${key}-${data.revision}`}
            api={api}
            data={data}
            execute={execute}
            scope={scope}
            target={target}
          />
        )}
      </div>
    </details>
  );
}
export function PolicyPanel({
  product,
  dream,
  run,
  initial,
  onLoaded,
}: {
  product: "admin" | "studio" | "traveler";
  dream?: string;
  run: Run;
  initial?: Settings;
  onLoaded?: (next: Settings) => void;
}) {
  const admin = product === "admin";
  const api = useMemo(() => manage(rpc, dream), [dream]);
  const [data, set] = useState<Settings | undefined>(initial);
  const [busy, wait] = useState(false);
  const [done, notify] = useState(false);
  const choices = groups.filter(
    (g) =>
      admin ||
      (product === "studio"
        ? (g.scope === "studio" && data?.management?.owner !== false) ||
          (dream && g.scope === "dream")
        : g.scope === "traveler"),
  );
  const [cap, pick] = useState<Action>(choices[0]?.actions[0] ?? "open");
  const refresh = useCallback(async () => {
    try {
      const next = await api.get();
      set(next);
      onLoaded?.(next);
    } catch (e) {
      set(undefined);
      throw e;
    }
  }, [api, onLoaded]);
  useEffect(() => run(refresh), [refresh, run]);
  const execute: Execute = (fn) => {
    run(async () => {
      wait(true);
      notify(false);
      try {
        try {
          await fn();
        } catch (e) {
          if (e instanceof Error && e.message === "DENIED") set(undefined);
          throw e;
        }
        await refresh();
        notify(true);
      } finally {
        wait(false);
      }
    });
  };
  return (
    <section className="panel stack">
      <div className="row">
        <h2>{product === "traveler" ? "功能申请" : "SDK 能力管理"}</h2>
        <Button disabled={busy} onClick={() => run(refresh)}>
          重新读取
        </Button>
      </div>
      {done && <output>已更新，后续请求按当前策略执行。</output>}
      {data && (
        <fieldset
          className="stack"
          disabled={busy}
          style={{ border: 0, margin: 0, padding: 0, minWidth: 0, overflowWrap: "anywhere" }}
        >
          {data.management?.policy !== false && (
            <>
              <Field label="业务操作">
                <Select
                  value={cap}
                  onChange={(e) => {
                    pick(e.target.value as Action);
                    notify(false);
                  }}
                >
                  {choices.map((g) => (
                    <optgroup key={g.name} label={g.name}>
                      {g.actions.map((k) => (
                        <option key={k} value={k}>
                          {names[k]}
                        </option>
                      ))}
                    </optgroup>
                  ))}
                </Select>
              </Field>
              <Operation
                key={cap + data.revision}
                api={api}
                execute={execute}
                cap={cap}
                data={data}
                admin={admin}
                dream={dream}
              />
            </>
          )}
          {product !== "traveler" && <RecordPolicyPanel admin={admin} />}
          {product !== "traveler" && <VaultPolicyPanel product={admin ? "admin" : "studio"} />}
          {(admin || dream) && (
            <>
              {data.management?.policy && (
                <Directory api={api} execute={execute} data={data} dream={dream} />
              )}
              {data.management?.quota && (
                <Limits api={api} execute={execute} data={data} admin={admin} />
              )}
              {data.management?.owner && (
                <NetworkPanel product={product} dream={dream} dreams={data.dreams} />
              )}
              <Audit data={data} names={names} />
            </>
          )}
        </fieldset>
      )}
    </section>
  );
}
