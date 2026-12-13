import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  DialogTrigger,
  Toaster as FluentToaster,
  Toast,
  ToastTitle,
  useToastController,
} from "@fluentui/react-components";
import { type ComponentProps, type ReactNode, useLayoutEffect } from "react";
export {
  Checkbox,
  Switch,
  Select,
  Popover,
  PopoverTrigger,
  PopoverSurface as PopoverContent,
  Dialog,
  DialogTitle,
  DialogTrigger,
  DialogSurface as DialogContent,
  DialogActions as DialogFooter,
  DialogContent as DialogDescription,
} from "@fluentui/react-components";

type Children = { children: ReactNode };
export function AlertDialog({ children }: { children: [React.ReactElement, React.ReactElement] }) {
  return <Dialog modalType="alert">{children}</Dialog>;
}
export function AlertDialogTrigger({
  children,
}: { children: React.ReactElement; asChild?: boolean }) {
  return <DialogTrigger disableButtonEnhancement>{children}</DialogTrigger>;
}
export function AlertDialogContent({ children }: Children) {
  return (
    <DialogSurface>
      <DialogBody>{children}</DialogBody>
    </DialogSurface>
  );
}
export const AlertDialogTitle = DialogTitle;
export const AlertDialogDescription = DialogContent;
export const AlertDialogFooter = DialogActions;
export function AlertDialogHeader({ children }: Children) {
  return <>{children}</>;
}
export function AlertDialogCancel(props: ComponentProps<typeof Button>) {
  return (
    <DialogTrigger action="close" disableButtonEnhancement>
      <Button {...props} />
    </DialogTrigger>
  );
}
export function AlertDialogAction(props: ComponentProps<typeof Button>) {
  return (
    <DialogTrigger action="close" disableButtonEnhancement>
      <Button appearance="primary" {...props} />
    </DialogTrigger>
  );
}

type Intent = "success" | "error" | "warning" | "info";
let notify: ((intent: Intent, text: string) => void) | undefined;
export const toast = {
  success: (text: string) => notify?.("success", text),
  warning: (text: string) => notify?.("warning", text),
  error: (text: string) => notify?.("error", text),
  info: (text: string) => notify?.("info", text),
};
export function Toaster() {
  const { dispatchToast } = useToastController("notifications");
  useLayoutEffect(() => {
    const send = (intent: Intent, text: string) =>
      dispatchToast(
        <Toast>
          <ToastTitle>{text}</ToastTitle>
        </Toast>,
        { intent },
      );
    notify = send;
    return () => {
      if (notify === send) notify = undefined;
    };
  }, [dispatchToast]);
  return <FluentToaster toasterId="notifications" position="top-end" limit={3} />;
}
