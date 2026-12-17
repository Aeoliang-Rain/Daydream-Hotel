import { Button, Field, ProgressBar, Select } from "@fluentui/react-components";
import { AttachRegular } from "@fluentui/react-icons";
import { useCallback, useEffect, useRef, useState } from "react";
import { type Attachment, type dream, transferQueue } from "../../../platform/sdk/src/index";
import { bytes } from "./StoragePanel";
import { rpc } from "./connection";

type Files = ReturnType<typeof dream>["files"];
type Item = {
  file: File;
  request: string;
  mode: string;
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
  const [src, set] = useState("");
  const [error, fail] = useState(false);
  useEffect(() => {
    let active = true;
    fail(false);
    files
      .image(id, large ? "preview" : "thumbnail")
      .then((blob) => {
        if (!active) return;
        const reader = new FileReader();
        reader.onload = () => {
          if (active) set(String(reader.result));
        };
        reader.onerror = () => {
          if (active) fail(true);
        };
        reader.readAsDataURL(blob);
      })
      .catch(() => {
        if (active) {
          set("");
          fail(true);
        }
      });
    return () => {
      active = false;
    };
  }, [files, id, large]);
  return (
    <>
      {src && (
        <img
          className={large ? "filePreview" : "fileThumbnail"}
          src={src}
          alt={large ? "高清预览" : "基础缩略图"}
        />
      )}
      {error && <div role="alert">暂时无法显示图片。</div>}
      <Button onClick={() => zoom(!large)}>{large ? "收起预览" : "查看大图"}</Button>
    </>
  );
}
export function Attachments({ files, dreamId }: { files: Files; dreamId: string }) {
  const [items, list] = useState<Attachment[]>([]);
  const [more, next] = useState(false);
  const [tasks, update] = useState<Item[]>([]);
  const [notice, tell] = useState("");
  const [mode, choose] = useState("once");
  const [allowed, remember] = useState(false);
  const [pending, select] = useState<File | null>(null);
  const queue = useRef(transferQueue());
  const abort = useRef<AbortController | null>(null);
  const refresh = useCallback(
    async (after?: string) => {
      const fresh = await files.list(after);
      list((old) => (after ? [...old, ...fresh] : fresh));
      next(fresh.length === 100);
    },
    [files],
  );
  useEffect(() => {
    const stop = new AbortController();
    abort.current = stop;
    rpc<string[]>("permissions", { dream: dreamId }, stop.signal)
      .then((v) => remember(v.includes("fileUpload")))
      .catch(() => {});
    void refresh().catch((e) => tell(message(e)));
    return () => stop.abort();
  }, [refresh, dreamId]);
  function monitor(item: Item, promise: Promise<unknown>) {
    promise.then(
      () => {
        update((prev) => prev.filter((x) => x.request !== item.request));
        tell("已存入此梦境。");
        void refresh().catch((e) => tell(message(e)));
      },
      (e) => {
        update((prev) =>
          prev.map((x) =>
            x.request === item.request ? { ...x, state: "failed", reason: message(e) } : x,
          ),
        );
      },
    );
  }
  function send(file: File) {
    const request = crypto.randomUUID();
    const item: Item = { file, request, state: "waiting", mode, done: 0 };
    const signal = abort.current?.signal;
    let consented = allowed;
    select(null);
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
        if (!consented) {
          if (item.mode === "once") await rpc("consentUpload", { dream: dreamId, request }, signal);
          else {
            await rpc("grant", { dream: dreamId, cap: "fileUpload" }, signal);
            remember(true);
          }
          consented = true;
        }
        return files.upload(file, { name: file.name, request, signal, onProgress: progress });
      }),
    );
  }
  return (
    <section className="panel stack" aria-label="我的附件">
      <h3>我的附件</h3>
      <Button
        icon={<AttachRegular />}
        onClick={(e) => e.currentTarget.parentElement?.querySelector("input")?.click()}
      >
        选择本地文件
      </Button>
      <input
        hidden
        aria-label="选择本地文件"
        type="file"
        onChange={(e) => {
          select(e.target.files?.[0] ?? null);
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
      {pending && (
        <div className="stack">
          <p>
            {pending.name} · {bytes(pending.size)}
            。上传后，酒店将保存文件并允许此梦境读取。图片会生成基础缩略图。
          </p>
          {!allowed && (
            <Field label="上传权限">
              <Select value={mode} onChange={(_, d) => choose(d.value)}>
                <option value="once">仅允许这份文件</option>
                <option value="always">允许此梦境持续上传</option>
              </Select>
            </Field>
          )}
          <div className="row">
            <Button appearance="primary" onClick={() => send(pending)}>
              同意并上传
            </Button>
            <Button onClick={() => select(null)}>取消</Button>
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
            {x.name} · {bytes(x.bytes)}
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
