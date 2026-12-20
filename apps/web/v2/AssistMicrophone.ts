import type { Task } from "./AssistProtocol";

// This handoff never obtains a stream. All real microphone calls stay under
// the normal signed dream, in-person start gesture and system permission.
export async function microphoneHandoff(
  task: Task,
  guard: () => Promise<void>,
  requestConsent: (purpose: string) => Promise<boolean>,
) {
  await guard();
  if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder !== "function")
    return { state: "UNAVAILABLE" };
  try {
    const actual = await navigator.permissions.query({ name: "microphone" as PermissionName });
    if (actual.state === "denied") return { state: "SYSTEM_DENIED" };
  } catch {
    // Unsupported permission queries must never be treated as a grant.
    return { state: "UNAVAILABLE" };
  }
  await guard();
  if (task.input.automatic !== true && !(await requestConsent(String(task.input.purpose))))
    return { state: "DECLINED" };
  await guard();
  return { state: "USER_GESTURE_REQUIRED" };
}
