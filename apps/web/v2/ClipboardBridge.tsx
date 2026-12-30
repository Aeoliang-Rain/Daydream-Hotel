import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Textarea,
} from "@fluentui/react-components";
import { useCallback, useRef, useState } from "react";
import type { ClipboardFormat as Format } from "../../../platform/sdk/src/clipboard";
import { attachments } from "../../../platform/sdk/src/files";
import type { Invocation, Program } from "../../../platform/sdk/src/program";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { References, checked, limit, pasted, textPart } from "./ClipboardData";
import { deviceGrant } from "./DeviceGrant";
import { rpc } from "./connection";
import { useDialogFocusRestore } from "./dialogFocus";

const labels = { text: "纯文本", rich: "富文本", image: "图片", file: "文件" };
type Op = "read" | "write" | "upload";
export type Intent = {
  kind: Op;
  format: Format;
  maximum: number;
  content?: string | Blob;
  folder?: string;
  active: () => boolean;
  recheck?: () => Promise<void>;
};
type Result = string | Blob | true;
type Prompt = (task: Intent) => Promise<Result>;
type Pending = Intent & { done: (v: Result) => void; fail: (reason: Error) => void };
function mime(format: Format) {
  return {
    text: "text/plain",
    rich: "text/html",
    image: "image/png",
    file: "application/octet-stream",
  }[format];
}
function available(direction: string, format: Format) {
  if (direction === "read") return typeof ClipboardEvent !== "undefined";
  if (!navigator.clipboard) return false;
  if (format === "text") return typeof navigator.clipboard.writeText === "function";
  if (typeof ClipboardItem === "undefined" || !navigator.clipboard.write) return false;
  if (typeof ClipboardItem.supports === "function") return ClipboardItem.supports(mime(format));
  return format !== "file";
}
async function write(task: Intent) {
  const { format, content } = task;
  if (format === "text" && typeof content === "string")
    return navigator.clipboard.writeText(content);
  const type = mime(format);
  if (!content || (content instanceof Blob && format === "image" && content.type !== type))
    throw Error("CLIPBOARD_FORMAT_UNAVAILABLE");
  const blob = new Blob([content], { type });
  await navigator.clipboard.write([new ClipboardItem({ [type]: blob })]);
}
export function useClipboard(title: string) {
  const ref = useRef<Pending | undefined>(undefined);
  const copying = useRef<Pending | undefined>(undefined);
  const [pending, show] = useState<Pending>();
  const finish = useCallback((task: Pending, result: Result | Error) => {
    if (task !== ref.current) return;
    ref.current = undefined;
    show(undefined);
    if (result instanceof Error) task.fail(result);
    else task.done(result);
  }, []);
  const cancel = useCallback(() => {
    if (ref.current) finish(ref.current, Error("CLIPBOARD_DECLINED"));
  }, [finish]);
  const ask = useCallback<Prompt>(
    (intent) =>
      new Promise((done, fail) => {
        if (ref.current || !intent.active()) {
          fail(Error("FOREGROUND_REQUIRED"));
          return;
        }
        const task = { ...intent, done, fail };
        ref.current = task;
        show(task);
      }),
    [],
  );
  useDialogFocusRestore(!!pending);
  const dialog = (
    <Dialog
      modalType="alert"
      inertTrapFocus
      open={!!pending}
      onOpenChange={(_, d) => {
        if (!d.open) cancel();
      }}
    >
      <DialogSurface>
        {pending && (
          <DialogBody>
            <DialogTitle>
              {pending.kind === "read"
                ? "粘贴一次"
                : pending.kind === "write"
                  ? "复制一次"
                  : "确认上传"}
            </DialogTitle>
            <DialogContent>
              <p>
                <bdi>{title}</bdi> · {labels[pending.format]}
              </p>
              {pending.kind === "read" ? (
                <>
                  <p>
                    请在下方粘贴。仅向此梦境提供本次粘贴的{labels[pending.format]}
                    ，其他格式不会提供。文件和图片需另行确认上传。
                  </p>
                  <Textarea
                    aria-label="在此粘贴一次"
                    value=""
                    onChange={() => {}}
                    onPaste={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      if (!e.nativeEvent.isTrusted || !pending.active() || ref.current !== pending)
                        return;
                      try {
                        finish(pending, pasted(e.clipboardData, pending.format, pending.maximum));
                      } catch (err) {
                        finish(
                          pending,
                          err instanceof Error ? err : Error("CLIPBOARD_UNAVAILABLE"),
                        );
                      }
                    }}
                  />
                </>
              ) : pending.kind === "write" ? (
                <>
                  <p>仅本次覆盖系统剪贴板。原内容将被替换。</p>
                  {typeof pending.content === "string" && (
                    <pre
                      style={{
                        whiteSpace: "pre-wrap",
                        overflowWrap: "anywhere",
                        maxHeight: "10rem",
                        overflow: "auto",
                      }}
                    >
                      {pending.content}
                    </pre>
                  )}
                </>
              ) : (
                <p>
                  仅将本次粘贴的{labels[pending.format]}上传至此梦境的云端文件夹「
                  <bdi>{pending.folder}</bdi>」。不再读取剪贴板。
                </p>
              )}
              <small>
                {pending.content
                  ? `${checked(pending.content, pending.maximum)} 字节`
                  : `本次最多 ${pending.maximum} 字节`}
              </small>
            </DialogContent>
            <DialogActions>
              <Button onClick={cancel}>取消</Button>
              {pending.kind !== "read" && (
                <Button
                  appearance="primary"
                  onClick={(e) => {
                    if (!e.nativeEvent.isTrusted || !pending.active() || ref.current !== pending)
                      return;
                    if (pending.kind === "upload") {
                      finish(pending, true);
                      return;
                    }
                    if (copying.current === pending) return;
                    copying.current = pending;
                    async function commit(item: Pending) {
                      await item.recheck?.();
                      if (ref.current !== item || !item.active())
                        throw Error("FOREGROUND_REQUIRED");
                      await write(item);
                    }
                    void commit(pending)
                      .then(
                        () => finish(pending, true),
                        (e) =>
                          finish(
                            pending,
                            e instanceof Error && /^[A-Z_]+$/.test(e.message)
                              ? e
                              : Error("CLIPBOARD_WRITE_DENIED"),
                          ),
                      )
                      .finally(() => {
                        if (copying.current === pending) copying.current = undefined;
                      });
                  }}
                >
                  {pending.kind === "upload" ? "仅上传这一份" : "允许这次复制"}
                </Button>
              )}
            </DialogActions>
          </DialogBody>
        )}
      </DialogSurface>
    </Dialog>
  );
  return { ask, cancel, dialog };
}
type Probe = (
  op: string,
  data: Record<string, unknown>,
) => Promise<{
  result?: {
    allowed: boolean;
    clipboardBytes: number;
    revision: string;
    automaticDevice?: boolean;
  };
}>;
export function clipboardBridge(
  context: RecordContext,
  program: Program,
  source: string,
  ask: Prompt,
  cancel: () => void,
  foreground: () => boolean,
  data: { read: (input: Record<string, unknown>) => Promise<unknown> },
  probe: Probe = rpc,
  verifiedLogin = false,
) {
  const references = new References();
  const revisions = new Map<Format, string>();
  const signal = new AbortController();
  const declared = program.clipboard?.find((d) => d.layer === source);
  const active = () => !signal.signal.aborted && foreground();
  const guard = () => {
    if (!active()) throw Error("FOREGROUND_REQUIRED");
  };
  return {
    dispose() {
      signal.abort();
      references.clear();
      cancel();
    },
    async invoke(call: Invocation, gesture: boolean, dreamCall?: string) {
      const op = call.name.slice("clipboard.".length);
      const input = call.input;
      if (op === "release") {
        references.release(input.handle);
        return { released: true };
      }
      if (!["read", "write", "upload", "status"].includes(op)) throw Error("UNDECLARED_OPERATION");
      const direction = op === "status" ? input.direction : op === "upload" ? "read" : op;
      const format = input.format as Format;
      if (
        (direction !== "read" && direction !== "write") ||
        !declared?.[direction].includes(format)
      )
        throw Error("UNDECLARED_OPERATION");
      if (!gesture) throw Error("FOREGROUND_REQUIRED");
      let pinned: string | undefined;
      const grant = deviceGrant(dreamCall);
      // Each step can withdraw a device preset, never opt this request into it.
      let automaticWrite = verifiedLogin && direction === "write";
      async function check(bytes: number) {
        guard();
        const info = await probe("check", {
          ...context,
          ...grant.next(op === "status"),
          validationOnly: true,
          clipboardProbe: { source, direction, format, bytes },
        });
        guard();
        if (!info.result?.allowed || !/^\d+$/.test(info.result.revision))
          throw Error("CLIPBOARD_DENIED");
        automaticWrite &&= info.result.automaticDevice === true;
        // A temporary grant must not survive a revoke followed by a new grant.
        const revision = info.result.revision;
        if (direction === "read" && revisions.get(format) !== revision) {
          references.clear(format);
          revisions.set(format, revision);
        }
        pinned ??= revision;
        if (pinned !== revision) throw Error("CLIPBOARD_POLICY_CHANGED");
        const maximum = limit(format, info.result.clipboardBytes);
        if (bytes > maximum) throw Error("CLIPBOARD_LIMIT");
        return maximum;
      }
      try {
        const maximum = await check(0);
        if (op === "status")
          return {
            available: maximum > 0 && available(direction, format),
            maximum,
            requiresGesture: true,
          };
        if (!maximum) throw Error("CLIPBOARD_LIMIT");
        if (!available(direction, format) && op !== "upload") throw Error("DEVICE_UNSUPPORTED");
        if (op === "read") {
          const value = await ask({ kind: "read", format, maximum, active });
          if (value === true) throw Error("CLIPBOARD_DENIED");
          const bytes = checked(value, maximum);
          await check(bytes);
          if (typeof value === "string") return { format, text: value, bytes };
          if (format === "image" || format === "file") return references.hold(value, format);
          throw Error("CLIPBOARD_DENIED");
        }
        if (op === "write") {
          let content: string | Blob;
          if (format === "text" || format === "rich") {
            if (typeof input.text !== "string") throw Error("CLIPBOARD_EMPTY");
            content = textPart(input.text, format, maximum);
          } else content = references.require(input.handle, format);
          const bytes = checked(content, maximum);
          await check(bytes);
          const recheck = async () => {
            await check(bytes);
            if (typeof content !== "string") references.require(input.handle, format);
          };
          if (automaticWrite) await recheck();
          guard();
          if (automaticWrite) {
            await write({ kind: "write", format, content, maximum, active });
          } else {
            await ask({ kind: "write", format, content, maximum, active, recheck });
          }
          guard();
          return { format, bytes, written: true };
        }
        const folder = program.resources.find(
          (r) =>
            r.id === input.resource &&
            r.location === "cloud" &&
            r.kind === "folder" &&
            r.access === "owner" &&
            !r.encrypted,
        );
        if (!folder || !["image", "file"].includes(format)) throw Error("UNDECLARED_OPERATION");
        const blob = references.require(input.handle, format);
        const bytes = checked(blob, maximum);
        await ask({ kind: "upload", format, maximum, content: blob, folder: folder.id, active });
        await check(bytes);
        references.require(input.handle, format);
        references.release(input.handle);
        const request = crypto.randomUUID();
        const files = attachments({
          request: async <T,>(command: string, value: unknown) => {
            await check(bytes);
            const result = await data.read({
              resource: folder.id,
              operation: { ...(value as object), command },
            });
            guard();
            return result as T;
          },
        });
        const id = await files.upload(blob, {
          beforeBegin: async (file) => {
            await check(bytes);
            await rpc(
              "consentUpload",
              { dream: context.dream, folder: folder.id, ...file },
              signal.signal,
            );
          },
          name: format === "image" ? "clipboard-image" : "clipboard-file",
          request,
          signal: signal.signal,
        });
        return { id, bytes, format };
      } finally {
        const end = grant.finish();
        if (end && dreamCall && !signal.signal.aborted)
          void probe("check", {
            ...context,
            ...end,
            validationOnly: true,
            clipboardProbe: { source, direction, format, bytes: 0 },
          }).catch(() => {});
      }
    },
  };
}
