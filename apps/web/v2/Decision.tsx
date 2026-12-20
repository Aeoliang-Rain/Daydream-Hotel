import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
} from "@fluentui/react-components";
import { useState } from "react";
export function useDecision() {
  const [question, setQuestion] = useState<{ text: string; done: (yes: boolean) => void } | null>(
    null,
  );
  const answer = (yes: boolean) => {
    question?.done(yes);
    setQuestion(null);
  };
  const ask = (text: string) => {
    const trigger = document.activeElement;
    return new Promise<boolean>((resolve) =>
      setQuestion({
        text,
        done: (yes) => {
          resolve(yes);
          if (trigger instanceof HTMLElement)
            requestAnimationFrame(() => {
              if (trigger.isConnected && document.activeElement === document.body)
                trigger.focus({ preventScroll: true });
            });
        },
      }),
    );
  };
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
