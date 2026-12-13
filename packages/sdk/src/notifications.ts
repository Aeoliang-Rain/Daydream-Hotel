type Intent = "success" | "error" | "warning";
let sink: ((intent: Intent, text: string) => void) | undefined;
export function setNotificationSink(next: typeof sink) {
  sink = next;
}
export const toast = {
  success: (text: string) => sink?.("success", text),
  error: (text: string) => sink?.("error", text),
  warning: (text: string) => sink?.("warning", text),
};
