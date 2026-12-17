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
  const ask = (text: string) => new Promise<boolean>((done) => setQuestion({ text, done }));
  const dialog = question && (
    <Dialog
      modalType="alert"
      open
      onOpenChange={(_, state) => {
        if (!state.open) answer(false);
      }}
    >
      <DialogSurface>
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
      </DialogSurface>
    </Dialog>
  );
  return { ask, dialog };
}
