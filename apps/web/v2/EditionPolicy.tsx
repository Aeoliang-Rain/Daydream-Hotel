import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Field,
  Input,
  Select,
} from "@fluentui/react-components";
import { useState } from "react";
import type { Listing } from "../../../platform/sdk/src/client";
import { rpc } from "./connection";

type Edition = {
  digest: string;
  version: string;
  deadline: number | null;
  held: boolean;
  expired: boolean;
  revoked: boolean;
};
type Page = { items: Edition[]; more: boolean };
type Props = {
  apps: Listing[];
  run: (fn: () => Promise<unknown>) => void;
  refresh: () => Promise<void>;
};
const time = (seconds: number) =>
  new Date(seconds * 1000).toLocaleString("zh-CN", { hour12: false });
const state = (e: Edition) =>
  e.revoked
    ? "已撤销"
    : e.expired
      ? "必须更新"
      : e.deadline
        ? `更新期限 ${time(e.deadline)}`
        : "可继续运行";

export function EditionPolicy({ apps, run, refresh }: Props) {
  const [id, select] = useState("");
  const app = apps.find((a) => a.id === id);
  return (
    <section className="stack">
      <h2>旧版梦境</h2>
      <Field label="已上架的梦境">
        <Select value={app?.id ?? ""} onChange={(_, v) => select(v.value)}>
          <option value="">选择梦境</option>
          {apps.map((a) => (
            <option key={a.id} value={a.id}>
              {a.title} · {a.slug}
            </option>
          ))}
        </Select>
      </Field>
      {app && <History key={app.id + app.digest} app={app} run={run} refresh={refresh} />}
    </section>
  );
}
function History({ app, run, refresh }: { app: Listing } & Pick<Props, "run" | "refresh">) {
  const [page, setPage] = useState<Page>();
  const [busy, setBusy] = useState(false);
  const [item, choose] = useState<Edition>();
  const [policy, change] = useState("revoke");
  const [date, setDate] = useState("");
  const [result, saved] = useState("");
  const target = { dream: app.id, base: app.digest };
  const until = Math.floor(Date.parse(date) / 1000);
  const valid =
    policy !== "deadline" ||
    (until > Date.now() / 1000 && until < 4102444800 && (!item?.deadline || until < item.deadline));
  function work(task: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    run(async () => {
      try {
        await task();
      } finally {
        setBusy(false);
      }
    });
  }
  async function load(previous?: Page) {
    const next = await rpc<Page>("editionHistory", {
      ...target,
      after: previous?.items.at(-1)?.digest,
    });
    setPage(previous ? { ...next, items: [...previous.items, ...next.items] } : next);
  }
  return (
    <>
      <div className="row">
        <span>
          当前版本 {app.version} · {app.digest.slice(0, 12)}
        </span>
        <Button
          disabled={busy}
          onClick={() =>
            work(async () => {
              await refresh();
              await load();
            })
          }
        >
          {page ? "刷新旧版" : "查看旧版"}
        </Button>
      </div>
      {result && <output>{result}</output>}
      {page && !page.items.length && <p>没有已发布的旧版本。</p>}
      {page?.items.map((e) => (
        <div className="row" key={e.digest}>
          <span title={e.digest}>
            {e.version} · {e.digest.slice(0, 12)}
          </span>
          <span>
            {state(e)}
            {e.held ? " · 已禁止重新上架" : ""}
          </span>
          {!e.revoked && (
            <Button
              disabled={busy}
              onClick={() => {
                choose(e);
                change(e.expired ? "revoke" : "deadline");
                setDate("");
                saved("");
              }}
            >
              收紧限制
            </Button>
          )}
        </div>
      ))}
      {page?.more && (
        <Button disabled={busy} onClick={() => work(() => load(page))}>
          显示更多版本
        </Button>
      )}
      <Dialog
        open={!!item}
        onOpenChange={(_, v) => {
          if (!v.open && !busy) choose(undefined);
        }}
      >
        <DialogSurface>
          {item && (
            <DialogBody>
              <DialogTitle>
                限制《{app.title}》旧版 {item.version}
              </DialogTitle>
              <DialogContent className="stack">
                <p style={{ overflowWrap: "anywhere" }}>包摘要 {item.digest}</p>
                <p>
                  当前状态为{state(item)}
                  。限制影响使用此包的所有旅者，生效后造梦者无法重新上架此包。
                </p>
                <Field label="处理方式">
                  <Select value={policy} onChange={(_, v) => change(v.value)} disabled={busy}>
                    {!item.expired && <option value="deadline">缩短可用期限</option>}
                    {!item.expired && <option value="force">立即要求更新</option>}
                    <option value="revoke">紧急撤销</option>
                  </Select>
                </Field>
                {policy === "deadline" ? (
                  <Field
                    label="新的截止时间（本地时间）"
                    validationMessage={
                      valid || !date ? undefined : "请填写未来且早于原期限的时间。"
                    }
                  >
                    <Input
                      type="datetime-local"
                      value={date}
                      onChange={(_, v) => setDate(v.value)}
                      disabled={busy}
                    />
                  </Field>
                ) : (
                  <p>
                    {policy === "revoke"
                      ? "联网宿主收到撤销后立即停止运行，未保存的内容可能丢失。此操作不可撤销。"
                      : "即刻拒绝旧包的新请求，宿主将短暂保留整理草稿的时间。"}
                  </p>
                )}
              </DialogContent>
              <DialogActions>
                <Button disabled={busy} onClick={() => choose(undefined)}>
                  取消
                </Button>
                <Button
                  appearance="primary"
                  disabled={busy || !valid}
                  onClick={() =>
                    work(async () => {
                      try {
                        await rpc("restrictEdition", {
                          ...target,
                          digest: item.digest,
                          policy,
                          until: policy === "deadline" ? until : undefined,
                        });
                        saved(`已限制 ${item.version} · ${item.digest.slice(0, 12)}`);
                        setPage(undefined);
                        await load();
                      } finally {
                        choose(undefined);
                      }
                    })
                  }
                >
                  {policy === "revoke" ? "确认撤销" : "确认限制"}
                </Button>
              </DialogActions>
            </DialogBody>
          )}
        </DialogSurface>
      </Dialog>
    </>
  );
}
