import { Button, Checkbox, Field, Input, Select, Textarea } from "@fluentui/react-components";
import { useEffect, useRef, useState } from "react";
import type { Account, Listing } from "../../../platform/sdk/src/client";

import {
  type Inspector,
  type ListingState,
  type Selection,
  type Tool,
  type View,
  authorization,
  feedback,
  scopeLinks,
  supportedAction,
  targetFields,
  viewLabel,
} from "./AutomationPolicy";
import { ObjectDescription, ObjectSelector } from "./ObjectSelector";
import { post, rpc, windowsClient } from "./connection";
import { startVisiblePoll } from "./useVisiblePoll";
import "./AutomationPanel.css";
type Operation = "changeObject" | "revoke" | "pause" | "cancel" | "resume";
const operations = {
  changeObject: "更换对象",
  revoke: "撤销",
  pause: "暂停",
  resume: "恢复",
  cancel: "中止当前请求",
};
const term = {
  once: "单次请求（十分钟内）",
  timed: "限时",
  session: "本次客户端会话（最长一年）",
  persistent: "长期（最长一年，退出登录即失效）",
};
const actions = { none: "仅计算", write: "写入数据", device: "控制设备" };
function human(code: string) {
  const value = {
    ...operations,
    ok: "成功",
    completed: "已完成",
    interrupted: "已中断",
    unknown: "结果未明，请先核对",
    failed: "失败",
    denied: "已拒绝",
    authorize: "授权",
    invoke: "调用声明动作",
    ...Object.fromEntries(Object.keys(scopeLinks).map((v) => [v, viewLabel(v as View)])),
  };
  return Object.hasOwn(value, code) ? (value as Record<string, string>)[code] : "其他";
}
function label(raw: string) {
  return /dhr1_|bearer\s|[a-z0-9_-]{40,}/i.test(raw) ? "未显示名称" : raw;
}
function remaining(seconds: number) {
  return seconds >= 86400
    ? `约 ${Math.ceil(seconds / 86400)} 天`
    : seconds >= 60
      ? `约 ${Math.ceil(seconds / 60)} 分钟`
      : `${Math.max(seconds, 0)} 秒`;
}
function reason(e: unknown) {
  return (
    (e instanceof Error && Object.hasOwn(feedback, e.message) && feedback[e.message]) ||
    "无法完成操作，请检查酒店连接与授权是否有效。"
  );
}
function Approval({
  persistent,
  tool,
  items,
  more,
  done,
  report,
}: {
  persistent: boolean;
  tool: Tool;
  items: Listing[];
  more?: () => void;
  done: (approved: boolean) => void;
  report: (msg: string) => void;
}) {
  const [selected, choose] = useState("");
  const [scope, edit] = useState<Selection>();
  const [review, display] = useState<ReturnType<typeof authorization>>();
  const [busy, wait] = useState(false);
  const [match, compare] = useState(false);
  const [notice, tell] = useState("");
  const abort = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => abort.current?.abort(), []);
  const target = items.find((v) => v.id === selected);
  const code = tool.id.slice(-8);
  const heading = useRef<HTMLHeadingElement>(null);
  const message = useRef<HTMLOutputElement>(null);
  const reviewing = !!review;
  useEffect(() => {
    if (reviewing || !scope) heading.current?.focus();
  }, [reviewing, scope]);
  useEffect(() => {
    if (notice) message.current?.focus();
  }, [notice]);
  async function inspect() {
    if (!target || busy) return;
    const cancel = new AbortController();
    abort.current = cancel;
    tell("");
    wait(true);
    edit(undefined);
    display(undefined);
    try {
      const caps = await rpc<string[]>("permissions", { dream: target.id }, cancel.signal);
      if (!caps.includes("open")) throw Error("DENIED");
      const info: Inspector = await post(
        "automation",
        { op: "inspect", ...targetFields(target) },
        cancel.signal,
      );
      if (cancel.signal.aborted) return;
      edit({ target, info, duration: "once", minutes: 10, rate: 6, views: [], args: new Map() });
    } catch (e) {
      if (!cancel.signal.aborted) tell(reason(e));
    } finally {
      if (!cancel.signal.aborted) wait(false);
    }
  }
  async function approve() {
    if (!review || !scope || busy || !match) return;
    wait(true);
    tell("");
    try {
      const result = await post("automation", { op: "requestGrant", id: tool.id, ...review });
      if (result?.ok !== true) throw Error("REJECTED");
      done(true);
    } catch (e) {
      tell(reason(e));
      display(undefined);
      compare(false);
    } finally {
      wait(false);
    }
  }
  function patch(changes: Partial<Selection>) {
    if (scope) edit({ ...scope, ...changes });
    display(undefined);
    compare(false);
    tell("");
  }
  function limit() {
    if (!scope || !target) return;
    try {
      display(authorization(scope));
      tell("");
    } catch (e) {
      tell(reason(e));
    }
  }
  return (
    <section className="stack authorizationForm" aria-label="新授权">
      <h3 ref={heading} tabIndex={-1}>
        {review ? "核对授权范围" : "核对配对请求"} · <bdi>{label(tool.caller)}</bdi>
      </h3>
      <p>
        确认这是你刚启动的工具。请对照工具显示的配对编号，末八位为 <code>{code}</code>
        。未发起配对时请拒绝。
      </p>
      {review && scope ? (
        <div className="stack">
          <p>
            {scope.target.title} · {scope.target.version} · 包摘要{" "}
            {scope.target.digest.slice(0, 12)}… · 数据代次 {review.epoch}
          </p>
          <p>
            {term[scope.duration]}
            {review.seconds ? ` ${review.seconds / 60} 分钟` : ""} · 每分钟最多 {scope.rate} 次
          </p>
          {review.object && <ObjectDescription item={review.object} />}
          {review.views.length > 0 && (
            <ul>
              {review.views.map((v) => (
                <li key={v}>
                  {viewLabel(v)}　{scopeLinks[v]}
                </li>
              ))}
            </ul>
          )}
          {review.actions.map((a) => (
            <div key={a.name}>
              <strong>
                {a.name} · v{a.version}
              </strong>
              <p>工具只能使用下方参数，并会收到这个动作的结果。</p>
              <pre>{JSON.stringify(a.input, null, 2)}</pre>
            </div>
          ))}
          <p>
            请在独立的「工具授权确认」窗口核对并提交。授权仅适用于当前账号与该版本的梦境。请确认工具可信且不会外传画面或数据。此授权不允许工具代答系统提示。
          </p>
          <Checkbox
            label={`已核对工具的配对编号末八位 ${code}、目标及权限范围`}
            checked={match}
            onChange={(_, d) => compare(d.checked === true)}
          />
          <div className="row">
            <Button appearance="primary" disabled={!match || busy} onClick={() => void approve()}>
              {busy ? "请在独立窗口中核对" : "前往工具授权确认"}
            </Button>
            <Button disabled={busy} onClick={() => patch({})}>
              修改范围
            </Button>
          </div>
        </div>
      ) : (
        <>
          <Field label="选择梦境">
            <Select
              value={selected}
              disabled={busy}
              onChange={(_, d) => {
                choose(d.value);
                edit(undefined);
                tell("");
              }}
            >
              <option value="">请选择梦境</option>
              {items.map((i) => (
                <option key={i.id} value={i.id}>
                  {i.title} · {i.version} · {i.slug}
                </option>
              ))}
            </Select>
          </Field>
          <div className="row">
            {more && (
              <Button disabled={busy} onClick={more}>
                加载更多梦境
              </Button>
            )}
            <Button disabled={busy || !target} onClick={() => void inspect()}>
              核对版本与声明动作
            </Button>
          </div>
          {scope && (
            <>
              <p>
                用于当前包 {scope.target.digest.slice(0, 12)}… 和数据代次 {scope.info.epoch}
                。先在梦境详情中授权打开。请分别核对启动、声明动作与画面权限。
              </p>
              {scope.info.actions.some((a) => a.localState) && (
                <p>带本机账本的声明动作使用当前账号手动操作时的数据，具体动作和参数须单独确认。</p>
              )}
              <ObjectSelector scope={scope} patch={patch} />
              <fieldset>
                <legend>声明动作</legend>
                {!scope.info.actions.length && (
                  <p>没有可用的声明动作。若梦境支持本机动作，请先打开梦境并保持运行。</p>
                )}
                {scope.info.actions.map((a) => {
                  const enabled = scope.args.has(a.name);
                  return (
                    <div key={a.name}>
                      <Checkbox
                        checked={enabled}
                        disabled={!supportedAction(a)}
                        label={`${a.name} · v${a.version} · ${actions[a.sideEffect]}`}
                        onChange={(_, d) => {
                          const args = new Map(scope.args);
                          if (d.checked) args.set(a.name, "{}");
                          else args.delete(a.name);
                          patch({ args });
                        }}
                      />
                      {!supportedAction(a) && (
                        <small>此动作的风险、参数或返回字段不符合自动化授权条件。</small>
                      )}
                      {enabled && (
                        <>
                          <p>返回字段　{Object.keys(a.output).join("、") || "无"}</p>
                          {Object.keys(a.input).length > 0 && (
                            <Field
                              label="固定参数 JSON"
                              hint={Object.entries(a.input)
                                .map(([k, t]) => `${k}（${t}）`)
                                .join("、")}
                            >
                              <Textarea
                                value={scope.args.get(a.name)}
                                maxLength={4096}
                                autoComplete="off"
                                spellCheck={false}
                                onChange={(_, d) =>
                                  patch({ args: new Map(scope.args).set(a.name, d.value) })
                                }
                              />
                            </Field>
                          )}
                        </>
                      )}
                    </div>
                  );
                })}
              </fieldset>
              <fieldset>
                <legend>前台与画面</legend>
                <p>
                  只有没有私有资源与额外能力的纯展示梦境可供读取和操作。界面输入经本人确认后只填入草稿，随后停止自动化读取。
                </p>
                {(Object.keys(scopeLinks) as View[])
                  .filter((v) => v !== "requestMicrophone" || scope.info.microphone)
                  .map((v) => (
                    <div key={v}>
                      <Checkbox
                        checked={scope.views.includes(v)}
                        label={`${viewLabel(v)}　${scopeLinks[v]}${v === "requestMicrophone" ? ` 用途 · ${scope.info.microphone}` : ""}`}
                        onChange={(_, d) =>
                          patch({
                            views: d.checked
                              ? [...scope.views, v]
                              : scope.views.filter((x) => x !== v),
                          })
                        }
                      />
                    </div>
                  ))}
              </fieldset>
              <Field label="授权期限">
                <Select
                  value={scope.duration}
                  onChange={(_, d) => patch({ duration: d.value as Selection["duration"] })}
                >
                  {Object.entries(term)
                    .filter(([key]) => key !== "persistent" || persistent)
                    .map(([value, name]) => (
                      <option key={value} value={value}>
                        {name}
                      </option>
                    ))}
                </Select>
              </Field>
              {scope.duration === "persistent" && (
                <p>
                  重启后，使用同一台设备和已保存的登录时可继续使用。最多接受 4096
                  次请求，随时可撤销。不会自动启动梦境。
                </p>
              )}
              {scope.duration === "timed" && (
                <Field label="持续分钟数">
                  <Input
                    type="number"
                    min={1}
                    max={1440}
                    value={String(scope.minutes || "")}
                    onChange={(_, d) => patch({ minutes: Number(d.value) })}
                  />
                </Field>
              )}
              <Field label="每分钟最多请求次数">
                <Input
                  type="number"
                  min={1}
                  max={60}
                  value={String(scope.rate || "")}
                  onChange={(_, d) => patch({ rate: Number(d.value) })}
                />
              </Field>
              <div>
                <Button appearance="primary" disabled={busy} onClick={limit}>
                  预览授权范围
                </Button>
              </div>
            </>
          )}
        </>
      )}
      {notice && (
        <output ref={message} tabIndex={-1}>
          {notice}
        </output>
      )}
      <div>
        <Button
          disabled={busy}
          onClick={() => {
            report("");
            done(false);
          }}
        >
          取消设置
        </Button>
      </div>
    </section>
  );
}
export function AutomationPanel({ account }: { account: Account }) {
  const activeContext =
    account.product === "traveler" && windowsClient ? account.context : undefined;
  const [state, set] = useState<ListingState>();
  const [items, catalog] = useState<Listing[]>([]);
  const [offset, page] = useState(0);
  const [more, hasMore] = useState(false);
  const [selected, choose] = useState("");
  const [msg, report] = useState("");
  const [error, fail] = useState("");
  const [busy, wait] = useState(false);
  const [order, refresh] = useState(0);
  const [seen, mark] = useState(0);
  const heading = useRef<HTMLHeadingElement>(null);
  const previous = useRef("");
  useEffect(() => {
    if (!selected && previous.current) heading.current?.focus();
    previous.current = selected;
  }, [selected]);
  useEffect(() => {
    if (!activeContext) return;
    const control = new AbortController();
    const poller = startVisiblePoll(
      async (signal) => {
        try {
          const status: ListingState = await post("automation", { op: "list" }, signal);
          if (signal.aborted) return false;
          set(status);
          mark(Date.now());
          fail("");
          choose((v) => (status.tools.some((t) => t.id === v && !t.approval) ? v : ""));
        } catch (e) {
          if (!signal.aborted) fail(reason(e));
        }
      },
      { intervalMs: 4000, immediate: true },
    );
    void order;
    if (!account.disconnected)
      void rpc<Listing[]>("catalog", { limit: 24, offset, protocol: 5 }, control.signal)
        .then((data) => {
          if (control.signal.aborted) return;
          hasMore(data.length === 24);
          catalog((old) => {
            const entries = new Map((offset === 0 ? [] : old).map((v) => [v.id, v]));
            for (const entry of data) if (entry.manifest.sdk === 5) entries.set(entry.id, entry);
            return [...entries.values()];
          });
        })
        .catch((e) => {
          if (!control.signal.aborted) report(reason(e));
        });
    return () => {
      poller.stop();
      control.abort();
    };
  }, [activeContext, order, account.disconnected, offset]);
  if (!activeContext) return null;
  const active = state?.tools.find((t) => t.id === selected && !t.approval);
  async function apply(tool: Tool, op: Operation) {
    if (busy) return;
    wait(true);
    try {
      const response = await post("automation", { op, id: tool.id });
      if (response?.ok !== true) throw Error("REJECTED");
      report(`已处理请求 · ${operations[op]}。`);
      if (op === "revoke") heading.current?.focus();
      window.dispatchEvent(new Event("hotel-login-tool"));
    } catch (e) {
      report(reason(e));
    } finally {
      wait(false);
      refresh((v) => v + 1);
    }
  }
  const exampleCmd = `daydream-agent ${location.port} MyTool`;
  return (
    <section className="automationPanel stack" aria-label="自动化授权">
      <div className="row">
        <h2 tabIndex={-1} ref={heading}>
          自动化授权
        </h2>
        <Button
          disabled={busy}
          onClick={() => {
            page(0);
            refresh((v) => v + 1);
          }}
        >
          刷新请求
        </Button>
      </div>
      <p>
        本机端口 <code className="automationCmdPill">{location.port}</code>。用 SDK
        工具发起配对，工具名称由对方提供，请在两边核对配对编号。只允许可信工具操作指定梦境，不要分享登录凭据。
      </p>
      <div className="automationCmdRow">
        <code className="automationCmdPill" dir="ltr">
          {exampleCmd}
        </code>
        <Button
          appearance="outline"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(exampleCmd);
              report("已复制配对命令。");
            } catch {
              report("无法自动复制，请手动选择上方命令。");
            }
          }}
        >
          复制命令
        </Button>
      </div>
      {state?.storageError && (
        <output>
          无法确认本机长期授权记录。请检查安全存储、磁盘空间和系统时间，恢复后核对授权。退出登录可使旧授权失效。
        </output>
      )}
      {account.disconnected && <output>已离线。恢复连接前无法批准请求。</output>}
      {error && <output>{error}</output>}
      {msg && <output>{msg}</output>}
      {active && !account.disconnected && !error && (
        <Approval
          key={active.id}
          tool={active}
          persistent={
            !!state?.persistent && state.tools.filter((t) => t.approval?.persistent).length < 2
          }
          items={items}
          more={
            more
              ? () => {
                  hasMore(false);
                  page((n) => n + 24);
                }
              : undefined
          }
          report={report}
          done={(v) => {
            choose("");
            if (v) report("已完成授权，请回到梦境核对操作。可在此随时暂停或撤销。");
            refresh((k) => k + 1);
          }}
        />
      )}
      {!!state && !state.tools.length && <p>目前没有配对请求或有效授权。</p>}
      {state?.tools.map((tool) => {
        const g = tool.approval;
        const dream = g && items.find((i) => i.id === g.dream && i.digest === g.digest);
        return (
          <section className="automationTool" key={tool.id}>
            <h3>
              <bdi>{label(tool.caller)}</bdi> · {tool.id.slice(-8)}
              {tool.selectedAtLogin && " · 本次登录已选"}
            </h3>
            <p>
              {g ? (g.paused ? "已暂停" : g.active ? "正在执行" : "已授权") : "等待核对"} · 剩余{" "}
              {remaining(tool.expiresIn)}
            </p>
            {g && (
              <>
                <p>
                  {dream ? `${dream.title} · ${dream.version}` : "当前目录未匹配该版本"} · 包摘要{" "}
                  {g.digest.slice(0, 12)}…
                </p>
                {g.object && <ObjectDescription item={g.object} />}
                {g.object && !g.active && !g.paused && (
                  <Button disabled={busy} onClick={() => void apply(tool, "changeObject")}>
                    结束当前授权，重新选择范围
                  </Button>
                )}
                {tool.pendingRead && (
                  <Button
                    appearance="primary"
                    disabled={busy || account.disconnected}
                    onClick={async () => {
                      wait(true);
                      try {
                        await post("automation", {
                          op: "reviewObject",
                          id: tool.id,
                          pendingRead: tool.pendingRead,
                        });
                      } catch (e) {
                        fail(reason(e));
                      } finally {
                        wait(false);
                        refresh((v) => v + 1);
                      }
                    }}
                  >
                    {g.object?.cloud ? "查看酒店隐私请求" : "查看本地隐私请求"}
                  </Button>
                )}
                <p>{[...g.views.map(viewLabel), ...g.actions.map(label)].join("、")}</p>
                <p>
                  {g.once ? "限一次请求" : g.persistent ? "长期授权" : "有效期内可重复请求"} ·
                  每分钟最多 {g.perMinute} 次 · 当前可用 {g.remaining} 次
                </p>
              </>
            )}
            <div className="row">
              {g ? (
                <>
                  <Button
                    disabled={busy || !!(g.paused && account.disconnected)}
                    onClick={() => void apply(tool, g.paused ? "resume" : "pause")}
                  >
                    {g.paused ? "恢复" : "暂停"}
                  </Button>
                  {g.active && (
                    <Button disabled={busy} onClick={() => void apply(tool, "cancel")}>
                      中止当前请求
                    </Button>
                  )}
                </>
              ) : (
                <Button
                  disabled={busy || account.disconnected || !!error || !!active}
                  onClick={() => {
                    report("");
                    choose(tool.id);
                  }}
                >
                  核对配对请求
                </Button>
              )}
              <Button disabled={busy} onClick={() => void apply(tool, "revoke")}>
                {g ? "撤销授权" : "拒绝配对"}
              </Button>
            </div>
          </section>
        );
      })}
      {!!seen && (
        <small>
          更新于 {new Date(seen).toLocaleTimeString("zh-CN", { hour12: false })} · 每 4 秒刷新
        </small>
      )}
      <details>
        <summary>本次会话操作记录</summary>
        {!state?.history.length && <p>暂无记录。</p>}
        <ol>
          {state?.history
            .slice(-40)
            .reverse()
            .map((r, i) => (
              <li key={`${r.at}-${i}`}>
                {new Date(r.at * 1000).toLocaleTimeString("zh-CN", { hour12: false })} ·{" "}
                {r.grant.slice(-8)} · {human(r.operation)} · {human(r.state)}
              </li>
            ))}
        </ol>
      </details>
    </section>
  );
}
