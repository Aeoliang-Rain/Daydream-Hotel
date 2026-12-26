import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
} from "@fluentui/react-components";
import { useCallback, useEffect, useRef, useState } from "react";

type PendingQuestion = {
  text: string;
  done: (yes: boolean) => void;
};

export function useDecision() {
  const [question, setQuestion] = useState<PendingQuestion | null>(null);
  const pendingRef = useRef<PendingQuestion | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      const active = pendingRef.current;
      pendingRef.current = null;
      active?.done(false);
    };
  }, []);

  const answer = useCallback((yes: boolean) => {
    const active = pendingRef.current;
    if (!active) return;
    pendingRef.current = null;
    if (mountedRef.current) setQuestion(null);
    active.done(yes);
  }, []);

  const ask = useCallback((text: string) => {
    if (!mountedRef.current) return Promise.resolve(false);
    const previous = pendingRef.current;
    pendingRef.current = null;
    previous?.done(false);
    const trigger = document.activeElement;
    return new Promise<boolean>((resolve) => {
      let settled = false;
      const entry: PendingQuestion = {
        text,
        done: (yes) => {
          if (settled) return;
          settled = true;
          resolve(yes);
          if (mountedRef.current && trigger instanceof HTMLElement)
            requestAnimationFrame(() => {
              if (trigger.isConnected && document.activeElement === document.body)
                trigger.focus({ preventScroll: true });
            });
        },
      };
      pendingRef.current = entry;
      setQuestion(entry);
    });
  }, []);
  const dialog = (
    <Dialog
      modalType="alert"
      inertTrapFocus
      open={!!question}
      onOpenChange={(_, state) => {
        if (!state.open) answer(false);
      }}
    >
      <DialogSurface>
        {question && (
          <DialogBody>
            <DialogTitle>核对本次操作</DialogTitle>
            <DialogContent>{question.text}</DialogContent>
            <DialogActions>
              <Button onClick={() => answer(false)}>取消</Button>
              <Button appearance="primary" onClick={() => answer(true)}>
                确认继续
              </Button>
            </DialogActions>
          </DialogBody>
        )}
      </DialogSurface>
    </Dialog>
  );
  return { ask, dialog };
}
