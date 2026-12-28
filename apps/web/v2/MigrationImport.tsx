import { Button, Checkbox, Field, Input, Textarea } from "@fluentui/react-components";
import { ArrowDownloadRegular, ArrowUploadRegular } from "@fluentui/react-icons";
import { useEffect, useRef, useState } from "react";
import type { DataTask } from "../../../platform/sdk/src/migration";
import {
  type Mapping,
  type Prepared,
  demand,
  maxPackage,
  newSecret,
  prepareImport,
  save,
  upload,
  validSource,
} from "./MigrationFiles";
import { type Maintenance, amount, message } from "./MigrationSession";

function mapping(key: string, columns: string): Mapping {
  const rows = columns
    .split(/\r?\n/)
    .map((v) => v.trim())
    .filter(Boolean)
    .map((v) => v.split("=").map((k) => k.trim()));
  demand(
    rows.every((r) => r.length === 2 && r[0] && r[1]) &&
      new Set(rows.map((r) => r[0])).size === rows.length,
    "INVALID_MAPPING",
  );
  return { key: key.trim(), rename: Object.fromEntries(rows) };
}
function validKey(s: string) {
  return /^[a-zA-Z0-9_-]{43}$/.test(s);
}
export function MigrationImport({
  m,
  resume,
  close,
}: { m: Maintenance; resume?: DataTask; close: () => void }) {
  const [file, choose] = useState<File>();
  const [secret, unlock] = useState<File>();
  const [source, name] = useState(resume?.source ?? m.data.source ?? "");
  const [digest, bind] = useState("");
  const publishable = !resume && m.data.currentDigest === null && m.can("publish");
  const validPackage = !digest || (publishable && /^[a-f0-9]{64}$/.test(digest));
  const [column, change] = useState("id");
  const [fields, edit] = useState("");
  const [prepared, stage] = useState<Prepared>();
  const [batch, reset] = useState(() => resume?.batch ?? crypto.randomUUID());
  const [issue, warn] = useState("");
  const [checked, approve] = useState(false);
  const [loading, wait] = useState(false);
  const checking = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => checking.current?.abort(), []);
  const busy = m.busy || loading;
  const csv = file && /\.csv$/i.test(file.name);
  function clear() {
    checking.current?.abort();
    stage(undefined);
    unlock(undefined);
    warn("");
    approve(false);
    reset(resume?.batch ?? crypto.randomUUID());
  }
  async function check() {
    if (!file || busy) return;
    clear();
    const controller = new AbortController();
    checking.current = controller;
    wait(true);
    try {
      const data = await prepareImport(
        file,
        m.data.schema,
        csv ? mapping(column, fields) : { key: "id", rename: {} },
        controller.signal,
      );
      controller.signal.throwIfAborted();
      if (resume)
        demand(
          data.sha256 === resume.sha256 && data.bytes.length === resume.total,
          "BATCH_CONFLICT",
        );
      stage(data);
    } catch (e) {
      if (controller.signal.aborted) return;
      warn(
        e instanceof SyntaxError || e instanceof TypeError
          ? "无法读取文件。请检查 UTF-8 编码和数据格式。"
          : message(e),
      );
    } finally {
      if (checking.current === controller) {
        checking.current = undefined;
        wait(false);
      }
    }
  }
  async function start() {
    if (!prepared || !checked || !validSource(source) || !validPackage) return;
    await m.run(async ({ api, tick, signal }) => {
      let key: string | undefined;
      if (prepared.encrypted && !resume) {
        demand(secret && secret.size <= 64);
        key = (await secret.text()).trim();
        demand(validKey(key));
      }
      const task =
        resume ??
        (await api.begin(batch, {
          kind: "import",
          bytes: prepared.bytes.length,
          sha256: prepared.sha256,
          source,
          secret: key,
          ...(digest && { package: digest }),
        }));
      tick(task, task.progress);
      const done = await upload(api, task, prepared, signal, (next) => tick(next, next.progress));
      demand(done.state === "ready", "REVIEW_REQUIRED");
      close();
      return "分片已暂存。请在任务中预演并校验全包，正式数据尚未变更。";
    });
  }
  return (
    <div className="stack transferPane">
      <h3>{resume ? "续传原批次" : "导入或更新内容"}</h3>
      <p>
        仅上传已获授权的业务数据。先在来源端移除凭据、旧权限及不相关个人资料。按来源和稳定编号合并，缺少的记录保留。仅更新内容无需发布代码。
      </p>
      <div className="transferFields">
        <Field label="来源名称" hint="相同来源沿用原名。请勿填写网址或连接串。">
          <Input
            disabled={busy || !!resume}
            value={source}
            maxLength={80}
            onChange={(_, v) => {
              name(v.value);
              clear();
            }}
          />
        </Field>
        <Field
          label="来源文件"
          hint="选择 UTF-8 CSV、JSONL、JSON 清单或酒店密文包，最多 5000 条记录、256 个附件，单包上限 32 MiB。"
        >
          <input
            type="file"
            aria-label="来源文件"
            disabled={busy}
            accept=".csv,.jsonl,.ndjson,.json,.ddh"
            onChange={(e) => {
              choose(e.currentTarget.files?.[0]);
              clear();
            }}
          />
        </Field>
      </div>
      {publishable && (
        <Field
          label="随内容上架的签名包摘要"
          hint="可选。仅当当前未上架时可用，需填写已验签且声明公开内容读取的版本 SHA-256。生效时同步上架。"
        >
          <Input
            value={digest}
            disabled={busy}
            onChange={(_, v) => {
              bind(v.value);
              clear();
            }}
          />
        </Field>
      )}
      {!validPackage && <output>请清空联动发布选项，或填写完整小写 SHA-256 摘要。</output>}
      <details>
        <summary>字段、附件与成员映射</summary>
        <p>
          CSV
          首行是列名。除稳定编号外的列都按文本处理，空格和空字符串保留。精度、时区、外键和空值请先在来源端统一。JSONL
          每行一个对象，数值和布尔值保留类型。
        </p>
        <code>{'{"id":"book1","data":{"title":"海风","read":false}}'}</code>
        <p>
          含附件的 JSON 请使用 daydream.source/1 清单，结构版本需为 {m.data.schema}
          。附件以稳定编号引用并校验长度和 SHA-256，单个文件上限 8
          MiB。已有附件可沿用酒店中的编号。每个附件须有内容记录引用。成员字段只接受本梦境已登记的成员编号，成员记录不附带文件。未确认的归属会单独隔离。
        </p>
        <code>
          {JSON.stringify({
            format: "daydream.source/1",
            schema: m.data.schema,
            records: [{ id: "book1", data: { title: "海风" }, files: [] }],
            files: [],
          })}
        </code>
      </details>
      {csv && (
        <div className="transferFields">
          <Field label="稳定编号列">
            <Input
              disabled={busy}
              value={column}
              onChange={(_, v) => {
                change(v.value);
                clear();
              }}
            />
          </Field>
          <Field label="字段映射" hint="每行填写 原列名=目标字段，例如 书名=title。其余沿用列名。">
            <Textarea
              disabled={busy}
              value={fields}
              onChange={(_, v) => {
                edit(v.value);
                clear();
              }}
            />
          </Field>
        </div>
      )}
      {source && !validSource(source) && (
        <output>来源需在 80 个字符、240 字节以内，不能包含网址、账号标记或首尾空白。</output>
      )}
      {file && file.size > maxPackage && <output>文件超过 32 MiB。请在来源端拆分。</output>}
      {issue && <div role="alert">{issue}</div>}
      {prepared && (
        <>
          <div>
            批次 <code>{batch}</code> · {amount(prepared.bytes.length)} ·{" "}
            {prepared.encrypted
              ? "加密包，暂存后由酒店解密并核验"
              : `${prepared.records} 条记录 · ${prepared.attachments} 个附件 · ${prepared.members} 条含成员编号`}
          </div>
          {!!prepared.existing && (
            <output>有 {prepared.existing} 个附件引用需通过酒店预演核实。</output>
          )}
          <code>SHA-256 · {prepared.sha256}</code>
          {prepared.encrypted && !resume && (
            <Field label="独立密钥文件">
              <input
                disabled={busy}
                type="file"
                aria-label="独立密钥文件"
                accept=".key"
                onChange={(e) => unlock(e.currentTarget.files?.[0])}
              />
            </Field>
          )}
          <Checkbox
            checked={checked}
            disabled={busy}
            label="已核对来源、范围与字段，不含登录信息或未授权资料"
            onChange={(_, v) => approve(!!v.checked)}
          />
        </>
      )}
      <div className="row">
        <Button
          disabled={
            busy || !file || file.size > maxPackage || !validSource(source) || !validPackage
          }
          onClick={check}
        >
          本机校验
        </Button>
        <Button
          icon={<ArrowUploadRegular />}
          appearance="primary"
          disabled={
            busy ||
            !validPackage ||
            !prepared ||
            !checked ||
            !!(prepared.encrypted && !resume && !secret)
          }
          onClick={start}
        >
          {resume ? "继续上传" : "上传至私有暂存"}
        </Button>
        <Button
          disabled={m.busy}
          onClick={() => {
            clear();
            close();
          }}
        >
          {loading ? "取消检查" : "放弃本机选择"}
        </Button>
      </div>
    </div>
  );
}

export function MigrationExport({ m, close }: { m: Maintenance; close: () => void }) {
  const [key, generate] = useState<{ batch: string; secret: string }>();
  const [safe, check] = useState(false);
  function keep() {
    const next = key ?? { batch: crypto.randomUUID(), secret: newSecret() };
    save(next.secret, `daydream-${next.batch}.key`);
    generate(next);
  }
  function start() {
    if (!safe || !key) return;
    m.run(async ({ api, signal }) => {
      if (!(await m.confirm("生成本梦境自有内容与附件的加密包。已下载副本无法通过撤权收回。")))
        return;
      signal.throwIfAborted();
      await api.begin(key.batch, { kind: "export", secret: key.secret });
      close();
      return "加密包已生成。请在任务列表核对批次，再保存密文包。";
    });
  }
  return (
    <div className="stack transferPane">
      <h3>导出加密包</h3>
      <p>
        导出当前项目自有业务记录中的稳定编号、字段及附件。排除成员数据、身份、权限与登录信息。导出时由酒店固定数据快照。
      </p>
      {m.data.exportable && (
        <div className="transferReview">
          可导出 {m.data.exportable.records} 条记录 · {m.data.exportable.files} 个附件 ·{" "}
          {amount(m.data.exportable.bytes)}
          <p>字段 · {m.data.exportable.fields.join("、") || "无"}</p>
        </div>
      )}
      <p>
        先保存独立密钥文件。请移至安全位置，与稍后下载的密文包分开保管。密钥丢失将无法解开数据包。
      </p>
      <Button disabled={m.busy} icon={<ArrowDownloadRegular />} onClick={keep}>
        {key ? "再次保存密钥" : "生成并保存独立密钥"}
      </Button>
      {key && (
        <>
          <code>批次 · {key.batch}</code>
          <Checkbox
            disabled={m.busy}
            checked={safe}
            onChange={(_, v) => check(!!v.checked)}
            label="密钥已单独保存，且已核对导出范围"
          />
        </>
      )}
      <div className="row">
        <Button appearance="primary" disabled={m.busy || !key || !safe} onClick={start}>
          生成加密包
        </Button>
        <Button disabled={m.busy} onClick={close}>
          取消导出
        </Button>
      </div>
    </div>
  );
}
