import {
  Button,
  Checkbox,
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
import { useCallback, useRef, useState } from "react";
import { type Listing, catalogPageSize, client } from "../../../platform/sdk/src/client";
import type { Peer, PeerSpec } from "../../../platform/sdk/src/peer";
import type { Source } from "./PeerBridge";
import { browserBackend } from "./browser/connection";
import { native, rpc } from "./connection";
import { useDialogFocusRestore } from "./dialogFocus";

export function usePeerFile() {
  const [offer, setOffer] = useState<{
    entry: Pick<Peer, "spec"> | { spec: { name: string; version: number } };
    title: string;
    local?: boolean;
  }>();
  const [file, setFile] = useState<File>();
  const pending = useRef<((file?: File) => void) | undefined>(undefined);
  const finish = useCallback((choice?: File) => {
    pending.current?.(choice);
    pending.current = undefined;
    setFile(undefined);
    setOffer(undefined);
  }, []);
  const selectFile = useCallback(
    async (entry: Peer | { title: string; spec: { name: string; version: number } }) => {
      if (pending.current) throw Error("BUSY");
      const file = await new Promise<File | undefined>((resolve) => {
        pending.current = resolve;
        if ("title" in entry) {
          setOffer({ entry, title: entry.title, local: true });
          return;
        }
        setOffer({ entry, title: entry.target });
        void client(rpc)
          .listing(entry.target)
          .then((listing) => {
            const name = listing?.title;
            if (name && pending.current === resolve) setOffer({ entry, title: name });
          })
          .catch(() => {});
      });
      if (!file || !file.size || file.size > 8192) throw Error("FILE_CANCELLED");
      return btoa(String.fromCharCode(...new Uint8Array(await file.arrayBuffer())))
        .replaceAll("+", "-")
        .replaceAll("/", "_")
        .replace(/=+$/, "");
    },
    [],
  );
  useDialogFocusRestore(!!offer);
  return {
    selectFile,
    cancelFile: finish,
    dialog: (
      <Dialog
        modalType="alert"
        inertTrapFocus
        open={!!offer}
        onOpenChange={(_, d) => {
          if (!d.open) finish();
        }}
      >
        <DialogSurface>
          {offer && (
            <DialogBody>
              <DialogTitle>仅交给这个梦境读取一次？</DialogTitle>
              <DialogContent>
                <p>
                  {offer.title} · {offer.entry.spec.name} v{offer.entry.spec.version}
                </p>
                {offer.local ? (
                  <p>
                    所选文件的内容将交给这个梦境的计算模块。梦境可以处理并返回其中的信息，请确认文件中没有敏感内容。
                  </p>
                ) : (
                  <p>
                    仅此操作可以读取文件内容，结果将交给当前梦境。授权 30
                    秒后失效。请先确认文件中没有敏感信息。
                  </p>
                )}
                {!native && (
                  <p>
                    {browserBackend()
                      ? "文件在此浏览器内交给目标梦境。酒店会核对梦境身份和操作。"
                      : "兼容性 Web 会上传文件到运行酒店本地后端的服务器。"}
                  </p>
                )}
                <Field
                  label="选择文件（最多 8 KiB）"
                  validationMessage={
                    file && (!file.size || file.size > 8192)
                      ? "请选择 1 至 8192 字节的文件"
                      : undefined
                  }
                >
                  <input type="file" onChange={(e) => setFile(e.target.files?.[0])} />
                </Field>
              </DialogContent>
              <DialogActions>
                <Button onClick={() => finish()}>取消</Button>
                <Button
                  appearance="primary"
                  disabled={!file?.size || file.size > 8192}
                  onClick={() => finish(file)}
                >
                  允许读取一次
                </Button>
              </DialogActions>
            </DialogBody>
          )}
        </DialogSurface>
      </Dialog>
    ),
  };
}

type Grant = Peer & { layer: string; source: string; seconds: number };
export function PeerPanel({
  from,
  names,
  title,
}: { from: Source; names: string[]; title: string }) {
  const [list, setList] = useState<Listing[]>([]);
  const [page, setPage] = useState<{ offset: number; next?: number }>({ offset: 0 });
  const [target, setTarget] = useState("");
  const [name, setName] = useState(names[0] ?? "");
  const [version, setVersion] = useState(1);
  const [seconds, duration] = useState(300);
  const [preferred, prefer] = useState(false);
  const [approved, show] = useState<Grant[]>([]);
  const [spec, review] = useState<PeerSpec>();
  const [busy, wait] = useState(false);
  const [note, tell] = useState("");
  const item = list.find((l) => l.id === target);
  const to = item && {
    dream: item.id,
    digest: item.digest,
    version: item.version,
    epoch: from.epoch,
    hostSdkVersion: from.hostSdkVersion,
  };
  const reload = async () => {
    const { grants } = await rpc<{ grants: Grant[] }>("peer", { op: "list" });
    show(grants.filter((g) => g.source === from.dream && g.layer === from.layer));
  };
  const run = async (fn: () => Promise<void>) => {
    if (busy) return;
    wait(true);
    tell("");
    try {
      await fn();
    } catch {
      tell("当前无法委托，请确认双方已获得运行许可、操作开放且版本匹配。");
    } finally {
      wait(false);
    }
  };
  const load = (offset = 0) =>
    run(async () => {
      review(undefined);
      const result = await client(rpc).catalogPage({ protocol: 5, offset });
      setPage({ offset, next: result.next });
      const entries = result.items.filter((e) => e.id !== from.dream && e.manifest.sdk === 5);
      setList(entries);
      setTarget(entries[0]?.id ?? "");
      await reload();
    });
  return (
    <details
      onToggle={(e) => {
        if (e.currentTarget.open) void load();
      }}
    >
      <summary>梦境委托</summary>
      <div className="stack">
        <p>只允许「{title}」使用你指定的操作。请先从大厅打开目标梦境，并确认运行权限。</p>
        <Field label="目标梦境">
          <Select
            disabled={busy}
            value={target}
            onChange={(e) => {
              review(undefined);
              setTarget(e.target.value);
            }}
          >
            {list.map((l) => (
              <option key={l.id} value={l.id}>
                {l.title} · {l.slug} · {l.version}
              </option>
            ))}
          </Select>
        </Field>
        {(page.offset > 0 || page.next !== undefined) && (
          <div className="row">
            <Button
              disabled={busy || !page.offset}
              onClick={() => load(Math.max(0, page.offset - catalogPageSize))}
            >
              上一页目标
            </Button>
            <Button disabled={busy || page.next === undefined} onClick={() => load(page.next)}>
              下一页目标
            </Button>
          </div>
        )}
        <Field label="允许的操作">
          <Select
            disabled={busy}
            value={name}
            onChange={(e) => {
              review(undefined);
              setName(e.target.value);
            }}
          >
            {names.map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="接口版本">
          <Input
            type="number"
            min={1}
            disabled={busy}
            value={String(version)}
            onChange={(_, d) => {
              review(undefined);
              const parsed = Number.parseInt(d.value, 10);
              setVersion(Number.isFinite(parsed) && parsed >= 1 ? parsed : 1);
            }}
          />
        </Field>
        <Button
          disabled={busy || !to}
          onClick={() =>
            run(async () => {
              review(await rpc<PeerSpec>("peer", { op: "inspect", from, to, name, version }));
            })
          }
        >
          核对操作
        </Button>
        {spec && (
          <>
            <p>
              允许{spec.kind === "route" ? "打开指定页面" : "读取操作结果"} · {spec.name} v
              {spec.version}
            </p>
            <p>
              传入字段 {Object.keys(spec.input).join("、") || "无"} · 返回字段{" "}
              {Object.keys(spec.output).join("、") || "无"}
            </p>
            <Field label="有效期（最晚在会话结束时失效）">
              <Select
                value={seconds}
                disabled={busy}
                onChange={(e) => duration(Number(e.target.value))}
              >
                <option value="60">1 分钟</option>
                <option value="300">5 分钟</option>
                <option value="3600">1 小时</option>
              </Select>
            </Field>
            <Checkbox
              label="设为此操作的默认梦境"
              checked={preferred}
              disabled={busy}
              onChange={(_, data) => prefer(data.checked === true)}
            />
            <Button
              appearance="primary"
              disabled={busy}
              onClick={() =>
                run(async () => {
                  await rpc("peer", {
                    op: "approve",
                    from,
                    to,
                    name,
                    version,
                    spec,
                    preferred,
                    seconds,
                  });
                  review(undefined);
                  prefer(false);
                  await reload();
                  tell("已允许指定操作");
                })
              }
            >
              允许此操作
            </Button>
          </>
        )}
        {note && <output>{note}</output>}
        {approved.map((g) => (
          <div key={g.id}>
            <p>
              {list.find((l) => l.id === g.target)?.title ?? g.target} · {g.spec.name} v
              {g.spec.version} {g.preferred ? "（默认）" : ""}
            </p>
            <Button
              disabled={busy}
              onClick={() =>
                run(async () => {
                  await rpc("peer", { op: "prefer", from, id: g.id, preferred: !g.preferred });
                  await reload();
                  tell("已更新默认选择，有效期保持不变");
                })
              }
            >
              {g.preferred ? "取消默认" : "设为默认"} {g.spec.name}
            </Button>
            <Button
              disabled={busy}
              onClick={() =>
                run(async () => {
                  await rpc("peer", { op: "revoke", id: g.id });
                  await reload();
                  tell("已撤销授权");
                })
              }
            >
              撤销 {g.spec.name}
            </Button>
          </div>
        ))}
        <Button disabled={busy} onClick={() => load()}>
          刷新授权
        </Button>
      </div>
    </details>
  );
}
