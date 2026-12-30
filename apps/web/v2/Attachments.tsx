import { Button, Field, ProgressBar, Select } from "@fluentui/react-components";
import { AttachRegular } from "@fluentui/react-icons";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import type { attachments } from "../../../platform/sdk/src/files";
import { type Attachment, transferQueue } from "../../../platform/sdk/src/index";
import { bytes } from "./byteSize";
import { rpc } from "./connection";

type Files = ReturnType<typeof attachments>;
type Item = {
  file: File;
  request: string;
  state: "waiting" | "busy" | "failed";
  done: number;
  reason?: string;
};
const message = (e: unknown) => {
  const code = e instanceof Error ? e.message : "";
  if (code === "STORAGE_FULL") return "酒店空间不足。释放空间后可手动重试。";
  if (code === "QUOTA_EXCEEDED") return "附件超过可用额度。";
  if (code === "DENIED" || code === "POLICY_DENIED" || code === "CAPABILITY_DISABLED")
    return "缺少附件权限，请检查授权。";
  if (code === "DATA_GENERATION_CHANGED") return "数据已回档，请重新打开梦境。";
  if (code === "FILE_CORRUPT" || code === "CHECKSUM_MISMATCH") return "文件校验失败，已停止操作。";
  if (code === "IMAGE_TOO_LARGE") return "图片大小不能超过 16 MiB。";
  if (code === "VOLUME_UNAVAILABLE") return "酒店文件存储暂时不可用。";
  return "操作未完成，请核对文件和网络。";
};
function Photo({ id, files }: { id: string; files: Files }) {
  const [large, zoom] = useState(false);
  const toggle = useRef<HTMLButtonElement>(null);
  const previewId = useId();
  const [src, set] = useState("");
  const [error, fail] = useState(false);
  useEffect(() => {
    let active = true;
    let objectUrl = "";
    set("");
    fail(false);
    files
      .image(id, large ? "preview" : "thumbnail")
      .then((blob) => {
        if (!active) return;
        objectUrl = URL.createObjectURL(blob);
        set(objectUrl);
      })
      .catch(() => {
        if (active) {
          set("");
          fail(true);
        }
      });
    return () => {
      active = false;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [files, id, large]);
  return (
    <div style={{ flexBasis: "100%", minWidth: 0 }}>
      <Button
        ref={toggle}
        aria-expanded={large}
        aria-controls={previewId}
        onClick={() => {
          // Don't relabel a previously decoded thumbnail while the preview loads.
          set("");
          fail(false);
          zoom(!large);
        }}
      >
        {large ? "收起预览" : "查看大图"}
      </Button>
      <div id={previewId}>
        {src && (
          <img
            className={large ? "filePreview" : "fileThumbnail"}
            key={src}
            src={src}
            onError={() => {
              set("");
              fail(true);
            }}
            onLoad={() => {
              const button = toggle.current;
              if (button && button.ownerDocument.activeElement === button)
                button.scrollIntoView?.({ block: "nearest", inline: "nearest" });
            }}
            alt={large ? "高清预览" : "基础缩略图"}
          />
        )}
        {error && <div role="alert">暂时无法显示图片。</div>}
      </div>
    </div>
  );
}
export function Attachments({ files, dreamId }: { files: Files; dreamId: string }) {
  const [items, list] = useState<Attachment[]>([]);
  const [more, next] = useState(false);
  const [tasks, update] = useState<Item[]>([]);
  const [notice, tell] = useState("");
  const selection = useRef(0);
  const [mode, choose] = useState("once");
  const [allowed, remember] = useState(false);
  const [pending, select] = useState<File[]>([]);
  const [waiting, wait] = useState(false);
  const queue = useRef(transferQueue());
  const abort = useRef<AbortController | null>(null);
  const refresh = useCallback(
    async (after?: string) => {
      const signal = abort.current?.signal;
      const fresh = await files.list(after);
      if (signal?.aborted) return;
      list((old) => (after ? [...old, ...fresh] : fresh));
      next(fresh.length === 100);
    },
    [files],
  );
  useEffect(() => {
    const stop = new AbortController();
    abort.current = stop;
    remember(false);
    wait(false);
    select([]);
    list([]);
    tell("");
    next(false);
    update([]);
    queue.current = transferQueue();
    rpc<string[]>("permissions", { dream: dreamId }, stop.signal)
      .then((v) => {
        if (!stop.signal.aborted) remember(v.includes("fileUpload"));
      })
      .catch(() => {});
    void refresh().catch((e) => tell(message(e)));
    return () => stop.abort();
  }, [refresh, dreamId]);
  function monitor(item: Item, promise: Promise<unknown>) {
    const signal = abort.current?.signal;
    const batch = selection.current;
    promise.then(
      () => {
        if (signal?.aborted) return;
        update((prev) => prev.filter((x) => x.request !== item.request));
        if (batch === selection.current) tell(`已存入此梦境。文件名为 ${item.file.name}`);
        void refresh().catch((e) => {
          if (!signal?.aborted && batch === selection.current) tell(message(e));
        });
      },
      (e) => {
        if (signal?.aborted) return;
        update((prev) =>
          prev.map((x) =>
            x.request === item.request ? { ...x, state: "failed", reason: message(e) } : x,
          ),
        );
      },
    );
  }
  async function submit() {
    const signal = abort.current?.signal;
    if (!signal || signal.aborted || waiting || !pending.length) return;
    const once = !allowed && mode === "once";
    wait(true);
    try {
      if (!allowed && !once) {
        await rpc("grant", { dream: dreamId, cap: "fileUpload" }, signal);
        signal.throwIfAborted();
        remember(true);
      }
      select([]);
      for (const file of pending) send(file, once, signal);
    } catch (e) {
      if (!signal.aborted) tell(message(e));
    } finally {
      if (!signal.aborted) wait(false);
    }
  }
  function send(file: File, once: boolean, signal: AbortSignal) {
    const request = crypto.randomUUID();
    const item: Item = { file, request, state: "waiting", done: 0 };
    let consented = !once;
    update((prev) => [...prev, item]);
    monitor(
      item,
      queue.current.schedule(request, async () => {
        signal?.throwIfAborted();
        const progress = (done: number) =>
          update((prev) =>
            prev.map((x) => (x.request === request ? { ...x, state: "busy", done } : x)),
          );
        progress(0);
        return files.upload(file, {
          name: file.name,
          request,
          signal,
          onProgress: progress,
          beforeBegin: async (meta) => {
            if (consented) return;
            await rpc("consentUpload", { dream: dreamId, ...meta }, signal);
            consented = true;
          },
        });
      }),
    );
  }
  return (
    <section className="panel stack" aria-label="我的附件">
      <h3>我的附件</h3>
      <Button
        icon={<AttachRegular />}
        disabled={waiting}
        onClick={(e) => {
          selection.current++;
          tell("");
          e.currentTarget.parentElement
            ?.querySelector<HTMLInputElement>('input[type="file"]')
            ?.click();
        }}
      >
        选择本地文件
      </Button>
      <input
        hidden
        multiple
        disabled={waiting}
        aria-label="选择本地文件"
        type="file"
        onChange={(e) => {
          selection.current++;
          tell("");
          choose("once");
          select(Array.from(e.target.files ?? []));
          e.target.value = "";
        }}
      />
      {allowed && (
        <Button
          onClick={() =>
            void rpc("revoke", { dream: dreamId, cap: "fileUpload" })
              .then(() => remember(false))
              .catch((e) => tell(message(e)))
          }
        >
          撤销上传授权
        </Button>
      )}
      {pending.length > 0 && (
        <div className="stack" data-private="">
          <ul>
            {pending.map((file, i) => (
              <li key={`${i}-${file.name}`}>
                <bdi>{file.name}</bdi> · {bytes(file.size)}
              </li>
            ))}
          </ul>
          <p>
            本次共 {pending.length}{" "}
            份文件。上传后，酒店将保存文件并允许此梦境读取。图片会生成基础缩略图。
          </p>
          {!allowed && (
            <Field label="上传权限">
              <Select disabled={waiting} value={mode} onChange={(_, d) => choose(d.value)}>
                <option value="once">仅允许本批所选文件</option>
                <option value="always">允许此梦境持续上传</option>
              </Select>
            </Field>
          )}
          <div className="row">
            <Button appearance="primary" disabled={waiting} onClick={() => void submit()}>
              同意并上传
            </Button>
            <Button
              disabled={waiting}
              onClick={() => {
                selection.current++;
                tell("");
                select([]);
              }}
            >
              取消
            </Button>
          </div>
        </div>
      )}
      {tasks.map((x) => (
        <div key={x.request} className="stack">
          <strong>{x.file.name}</strong>
          {x.state === "failed" ? (
            <>
              <output>{x.reason}</output>
              <div className="row">
                <Button
                  onClick={() => {
                    update((prev) => prev.map((t) => (t === x ? { ...t, state: "waiting" } : t)));
                    monitor(x, queue.current.retry(x.request));
                  }}
                >
                  手动重试
                </Button>
                <Button
                  onClick={() => {
                    queue.current.forget(x.request);
                    update((prev) => prev.filter((t) => t !== x));
                  }}
                >
                  移出队列
                </Button>
              </div>
            </>
          ) : (
            <ProgressBar aria-label={x.file.name} value={x.done} max={x.file.size || 1} />
          )}
        </div>
      ))}
      <output>{notice}</output>
      {items.map((x) => (
        <div className="row" key={x.id}>
          <span>
            <bdi>{x.name}</bdi> · {bytes(x.bytes)}
          </span>
          {x.kind.startsWith("image/") && <Photo files={files} id={x.id} />}
        </div>
      ))}
      {more && (
        <Button onClick={() => void refresh(items.at(-1)?.id).catch((e) => tell(message(e)))}>
          更多附件
        </Button>
      )}
    </section>
  );
}
