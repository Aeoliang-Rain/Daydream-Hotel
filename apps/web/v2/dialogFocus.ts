import { useEffect, useRef } from "react";

// Restore keyboard focus to the trigger element if closing an alert dialog
// drops focus onto document.body (for example when the trigger re-rendered).
export function useDialogFocusRestore(open: boolean) {
  const origin = useRef<HTMLElement | null>(null);
  const prev = useRef(false);
  if (open && !prev.current && typeof document !== "undefined") {
    const active = document.activeElement;
    origin.current = active instanceof HTMLElement && active !== document.body ? active : null;
  }
  prev.current = open;
  useEffect(() => {
    if (open) return;
    const target = origin.current;
    origin.current = null;
    if (!target?.isConnected) return;
    const frame = requestAnimationFrame(() => {
      if (
        target.isConnected &&
        (document.activeElement === document.body || document.activeElement === null) &&
        !document.querySelector('[role="alertdialog"],[role="dialog"]')
      ) {
        target.focus({ preventScroll: true });
      }
    });
    return () => cancelAnimationFrame(frame);
  }, [open]);
}
