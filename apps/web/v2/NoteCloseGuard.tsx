import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
} from "@fluentui/react-components";
import { useEffect, useLayoutEffect, useRef, useState } from "react";

export type NoteClosers = Map<string, () => void>;

// Scoped to a mounted window and its account. Revocation and session expiry
// forcibly unmount it, without copying private notes into browser storage.
export function NoteCloseGuard({
  id,
  closers,
  dirty,
  busy,
  readonly,
  save,
  quit,
}: {
  id: string;
  closers: NoteClosers;
  dirty: boolean;
  busy: boolean;
  readonly: boolean;
  save?: () => Promise<boolean>;
  quit: () => void;
}) {
  const [open, ask] = useState(false);
  const anchor = useRef<HTMLSpanElement>(null);
  useLayoutEffect(() => {
    if (!dirty && !busy) return;
    const confirm = () => {
      if (!busy) ask(true);
    };
    closers.set(id, confirm);
    return () => {
      if (closers.get(id) === confirm) closers.delete(id);
    };
  }, [id, closers, dirty, busy]);
  useEffect(() => {
    if (!dirty) return;
    const warn = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = true;
    };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);
  return (
    <>
      <span ref={anchor} hidden />
      {open && (
        <Dialog
          open
          modalType="alert"
          inertTrapFocus
          onOpenChange={(_, state) => {
            if (!state.open && !busy) ask(false);
          }}
        >
          <DialogSurface mountNode={anchor.current?.ownerDocument.body}>
            <DialogBody>
              <DialogTitle>
                {save ? "保存阅读笔记后关闭？" : "关闭并放弃未提交的输入？"}
              </DialogTitle>
              <DialogContent>
                {save
                  ? "笔记中还有未保存的更改。放弃更改后只会保留上一次保存的内容。"
                  : "如需保存，请先取消关闭，返回梦境使用原有的保存操作。关闭后无法找回这些文字。"}
              </DialogContent>
              <DialogActions>
                <Button disabled={busy} onClick={() => ask(false)}>
                  取消
                </Button>
                <Button disabled={busy} onClick={quit}>
                  放弃更改并关闭
                </Button>
                {save && (
                  <Button
                    appearance="primary"
                    disabled={busy || readonly}
                    onClick={async () => {
                      const ok = await save();
                      if (!anchor.current) return;
                      if (ok) quit();
                      else ask(false);
                    }}
                  >
                    保存并关闭
                  </Button>
                )}
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      )}
    </>
  );
}
