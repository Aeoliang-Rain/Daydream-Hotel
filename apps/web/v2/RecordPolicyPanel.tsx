import { Button, Checkbox, Field, Select, Textarea } from "@fluentui/react-components";
import { useState } from "react";
import {
  type RecordPolicy,
  type RecordSchema,
  type TableMode,
  type TablePermission,
  recordAdministration,
} from "../../../platform/sdk/src/records";
import { rpc } from "./connection";

import { tableModes as labels, tablePermissions } from "./TableDescriptions";

const api = recordAdministration(rpc);

const modes: TableMode[] = ["strict", "mixed", "free"];
const names = (allowed: TableMode[]) =>
  modes
    .filter((x) => allowed.includes(x))
    .map((x) => labels[x])
    .join("、") || "无";
const example = (mode: TableMode, permission: TablePermission) =>
  JSON.stringify(
    {
      version: 1,
      tables: {
        journey: {
          mode,
          permission,
          columns:
            mode === "free"
              ? {}
              : {
                  title: { type: "text", required: true },
                  ...(mode === "mixed" ? { extra: { type: "json" } } : {}),
                },
        },
      },
    },
    null,
    2,
  );

export function StudioTables({ settings }: { settings: RecordPolicy }) {
  const allowed = modes.filter((x) => settings.modes.includes(x));
  const [selected, pick] = useState<TableMode | undefined>(
    allowed.includes("strict") ? "strict" : undefined,
  );
  const [permission, setPermission] = useState<TablePermission>("own");
  const [draft, edit] = useState(selected ? example(selected, "own") : "");
  const [changed, mark] = useState(false);
  const [protectedData, protect] = useState(false);
  const [busy, wait] = useState(false);
  const [status, report] = useState("");
  const [approved, show] = useState("");
  const reset = () => {
    report("");
    show("");
  };
  async function validate() {
    reset();
    let schema: RecordSchema;
    try {
      schema = JSON.parse(draft);
    } catch {
      report("结构定义需要使用有效的 JSON。");
      return;
    }
    wait(true);
    try {
      const result = await api.draft(schema, protectedData);
      if (result.revision !== settings.revision) throw Error("REVIEW_REQUIRED");
      const summary = Object.entries(result.tables)
        .map(([id, { mode, permission }]) =>
          [id, `${labels[mode]}结构`, tablePermissions[permission]].join(" · "),
        )
        .join("，");
      show(summary || "仅使用键值存储");
    } catch (error) {
      const reason = error instanceof Error ? error.message : "";
      report(
        reason === "TABLE_MODE_DISABLED" || reason === "REVIEW_REQUIRED"
          ? "酒店已调整开放范围，请保留草稿并重新读取。"
          : reason === "INVALID_RECORD"
            ? "校验失败。请检查表名、字段类型、结构模式和表权限。"
            : "未能校验，请检查连接或重新读取。",
      );
    } finally {
      wait(false);
    }
  }
  return (
    <div className="stack">
      <span>本酒店允许的表结构 · {names(allowed)}</span>
      {allowed.length > 0 ? (
        <>
          <Field label="新建表示例的结构模式">
            <Select
              disabled={busy || changed}
              value={selected && allowed.includes(selected) ? selected : ""}
              onChange={(e) => {
                const next = e.target.value as TableMode;
                pick(next);
                if (!changed) {
                  edit(example(next, permission));
                  reset();
                }
              }}
            >
              {!allowed.includes("strict") && (
                <option value="" disabled>
                  严格结构未开放，请选择结构
                </option>
              )}
              {allowed.map((x) => (
                <option value={x} key={x}>
                  {labels[x]}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="新建表示例的权限" hint="未指定时为本人读写。结构模式不改变访问权限。">
            <Select
              value={permission}
              disabled={busy || changed}
              onChange={(event) => {
                const next = event.target.value as TablePermission;
                setPermission(next);
                if (selected) edit(example(selected, next));
                reset();
              }}
            >
              {Object.entries(tablePermissions).map(([key, label]) => (
                <option key={key} value={key}>
                  {label}
                </option>
              ))}
            </Select>
          </Field>
        </>
      ) : (
        <p>管理员尚未开放数据表，可校验仅使用键值存储的定义。</p>
      )}
      <small>
        严格模式只接受已声明的字段。混合模式只在指定 JSON
        字段中扩展。自由模式允许动态字段。平台保留身份、权限和版本字段。
      </small>
      <Field
        label="数据库结构草稿"
        hint="可粘贴发布清单中的 schema。仅填写结构，勿提交实际数据或密钥。"
      >
        <Textarea
          rows={8}
          resize="vertical"
          value={draft}
          disabled={busy}
          onChange={(_, d) => {
            edit(d.value);
            mark(true);
            reset();
          }}
        />
      </Field>
      {changed && (
        <small>
          正在编辑草稿。每张表可分别设置 mode 和
          permission，省略时默认为严格结构和本人读写。以酒店校验结果为准。
        </small>
      )}
      <Checkbox
        label="按隐私数据库校验，仅限本人"
        checked={protectedData}
        disabled={busy}
        onChange={(_, d) => {
          protect(d.checked === true);
          reset();
        }}
      />
      <div className="row">
        <Button disabled={busy || !draft.trim()} appearance="primary" onClick={validate}>
          校验结构
        </Button>
      </div>
      {status && <output>{status}</output>}
      {approved && (
        <output>
          校验通过 · {approved}
          。请将草稿纳入源码中的发布清单。签名发布时酒店会再次核验，此处不修改已发布的表。
        </output>
      )}
    </div>
  );
}

type Preview = Awaited<ReturnType<typeof api.preview>>;
function AdminTables({
  settings,
  saved,
}: { settings: RecordPolicy; saved: (policy: RecordPolicy) => void }) {
  const [selected, choose] = useState(settings.modes);
  const [review, show] = useState<Preview>();
  const [busy, wait] = useState(false);
  const [note, tell] = useState("");
  const latest =
    review && review.revision === settings.revision && review.databases.length === review.affected;
  async function execute(mode: "preview" | "more" | "save") {
    wait(true);
    tell("");
    try {
      if (mode === "save") {
        if (!latest || !review) return;
        saved(await api.save({ ...settings, modes: selected }, review.affected));
      } else {
        const prior = mode === "more" ? review : undefined;
        const next = await api.preview(selected, prior?.databases.length);
        if (next.revision !== settings.revision || (prior && prior.affected !== next.affected))
          throw Error("RECORD_POLICY_REVIEW");
        show({ ...next, databases: [...(prior?.databases ?? []), ...next.databases] });
      }
    } catch {
      show(undefined);
      tell("无法确认当前影响范围。请重新读取设置后再试。");
    } finally {
      wait(false);
    }
  }
  return (
    <div className="stack">
      <span>当前开放 · {names(settings.modes)}</span>
      <div className="row">
        {modes.map((x) => (
          <Checkbox
            key={x}
            label={labels[x]}
            checked={selected.includes(x)}
            disabled={busy}
            onChange={(_, data) => {
              choose(data.checked === true ? [...selected, x] : selected.filter((k) => k !== x));
              show(undefined);
              tell("");
            }}
          />
        ))}
      </div>
      <small>
        收紧后，相关表的访问、创建与发布会受限。酒店保留已有内容，不会自动转换数据。重新开放后可继续访问。
      </small>
      <div className="row">
        <Button
          onClick={() => execute("preview")}
          disabled={busy || names(selected) === names(settings.modes)}
        >
          检查影响范围
        </Button>
      </div>
      {note && <output>{note}</output>}
      {review && (
        <>
          <output>受影响数据库 · {review.affected}</output>
          {review.databases.map((db) => (
            <div key={`${db.dream}/${db.resource}`}>
              <bdi>
                {db.dream} / {db.resource}
              </bdi>
              <ul>
                {Object.entries(db.tables)
                  .filter(([, { mode }]) => !selected.includes(mode))
                  .map(([name, { mode, permission }]) => (
                    <li key={name}>
                      <bdi>{name}</bdi> · {labels[mode]}结构 · {tablePermissions[permission]}
                    </li>
                  ))}
              </ul>
            </div>
          ))}
          <div className="row">
            {!latest && (
              <Button onClick={() => execute("more")} disabled={busy}>
                继续查看
              </Button>
            )}
            <Button appearance="primary" disabled={!latest || busy} onClick={() => execute("save")}>
              确认开放范围
            </Button>
          </div>
        </>
      )}
    </div>
  );
}

export function RecordPolicyPanel({ admin }: { admin: boolean }) {
  const [policy, set] = useState<RecordPolicy>();
  const [status, tell] = useState("");
  const [busy, wait] = useState(false);
  async function reload() {
    wait(true);
    tell("");
    try {
      set(await api.settings());
    } catch {
      tell("无法读取数据表策略，请稍后重试。");
    } finally {
      wait(false);
    }
  }
  return (
    <details
      onToggle={(e) => {
        if (e.currentTarget.open && !policy && !busy) void reload();
      }}
    >
      <summary>数据表结构与权限</summary>
      <div className="stack" style={{ minWidth: 0, overflowWrap: "anywhere" }}>
        <div className="row">
          <Button disabled={busy} onClick={reload}>
            重新读取设置
          </Button>
        </div>
        {status && <output>{status}</output>}
        {policy &&
          (admin ? (
            <AdminTables
              key={policy.revision}
              settings={policy}
              saved={(next) => {
                set(next);
                tell("数据表策略已更新。");
              }}
            />
          ) : (
            <StudioTables settings={policy} />
          ))}
      </div>
    </details>
  );
}
