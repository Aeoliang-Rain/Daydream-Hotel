/** The host keeps the application identity, transport, keys and device directory.
 * All handles are scoped to this launch. Metadata events never contain plaintext. */
export type Access = "view" | "read" | "send";
export type Session = { ref: string; expires: number; access: Access };
export type DeviceState = "unregistered" | "pending" | "trusted" | "revoked";
export type Summary = {
  id: string;
  sequence: string;
  own: boolean;
  attachment?: boolean;
  state: "SEALED" | "RETRACTED" | "SENDER_REVOKED" | "MISSING_KEY";
};
export type SealedCommand =
  | "devices.status"
  | "devices.requestVerification"
  | "sessions.open"
  | "members.self"
  | "members.invite"
  | "members.remove"
  | "sessions.watch"
  | "sessions.close"
  | "messages.send"
  | "messages.list"
  | "messages.read"
  | "messages.retry"
  | "messages.retract"
  | "attachments.prepare"
  | "attachments.open"
  | "view.mount"
  | "view.compose"
  | "history.status"
  | "history.requestRecovery";
export type Completion = { completed: boolean };
export type Change = { active: boolean; changed: boolean };
export type SecureRequest = <T>(command: SealedCommand, data: unknown) => Promise<T>;

export function encryption(bridge: { secure?: SecureRequest }) {
  async function call<T>(command: SealedCommand, data: unknown): Promise<T> {
    if (!bridge.secure) throw Error("E2EE_UNAVAILABLE");
    return bridge.secure<T>(command, data);
  }
  return Object.freeze({
    devices: {
      status: () => call<{ state: DeviceState }>("devices.status", {}),
      requestVerification: () => call<Completion>("devices.requestVerification", {}),
    },
    members: {
      self: () => call<{ member: string }>("members.self", {}),
      invite: (ref: string, member: string) => call<Completion>("members.invite", { ref, member }),
      remove: (ref: string, member: string) => call<Completion>("members.remove", { ref, member }),
    },
    sessions: {
      open: (purpose: string, access: Access = "view") =>
        call<Session>("sessions.open", { purpose, access }),
      close: (ref: string) => call<void>("sessions.close", { ref }),
      watch(ref: string, listener: (change: Change) => void) {
        let done = false;
        let handle: ReturnType<typeof setTimeout> | undefined;
        const tick = async () => {
          const change = await call<Change>("sessions.watch", { ref }).catch(() => ({
            active: false,
            changed: false,
          }));
          if (done) return;
          if (change.active) handle = setTimeout(tick, 5000);
          if (!change.active || change.changed) listener(change);
        };
        void tick();
        return () => {
          done = true;
          clearTimeout(handle);
        };
      },
    },
    messages: {
      list: (ref: string, after = "0") => call<Summary[]>("messages.list", { ref, after }),
      send: (ref: string, text: string, id: string = crypto.randomUUID()) =>
        call<{ id: string; sequence: string }>("messages.send", { ref, text, id }),
      retry: (ref: string, id: string) =>
        call<{ id: string; sequence: string }>("messages.retry", { ref, id }),
      read: (ref: string, id: string) => call<{ text: string }>("messages.read", { ref, id }),
      retract: (ref: string, id: string) => call<Completion>("messages.retract", { ref, id }),
    },
    attachments: {
      /** A trusted picker asks the traveler for a local file and confirms the recipient roster. */
      prepare: (ref: string) =>
        call<{ id: string; sequence: string } | null>("attachments.prepare", { ref }),
      open: (ref: string, id: string, action: "preview" | "export" = "preview") =>
        call<Completion>("attachments.open", { ref, id, action }),
    },
    view: {
      mount: (ref: string, after = "0") => call<Completion>("view.mount", { ref, after }),
      compose: (ref: string) => call<Completion>("view.compose", { ref }),
    },
    history: {
      status: (ref: string, after = "0") =>
        call<{ accessible: number; unavailable: number; next: string | null }>("history.status", {
          ref,
          after,
        }),
      requestRecovery: () => call<Completion>("history.requestRecovery", {}),
    },
  });
}
