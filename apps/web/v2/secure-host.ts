import type { Account } from "../../../platform/sdk/src/client";
import type {
  Access,
  MlsHistoryMode,
  MlsMemberIdentity,
  SealedCommand,
  Session,
  Summary,
} from "../../../platform/sdk/src/e2ee";
import { attachments } from "../../../platform/sdk/src/files";
import { manifestVersion, sdkVersion } from "../../../platform/sdk/src/index";
import type { Invocation, Program } from "../../../platform/sdk/src/program";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { native, rpc } from "./connection";
import { type Current, type Identity, assertAccount, operation, status } from "./device-host";
import {
  DeliveryUnconfirmed,
  type RoomItem as Item,
  PendingMembershipChanged,
  createRoomMls,
} from "./managed-mls";
import { createMlsHostHints, createMlsHostSession } from "./mls-host";
import { type PrivateFile, previewFile, sealFile } from "./secure-media";

type Room = { session: string; owner: boolean; joined: boolean };
type Handle = {
  auth: { permission: string; session: string; ticket: string; ref: string };
  grant: Session;
  seen?: string;
  managerNotified?: boolean;
  known: Map<string, string>;
  room: ReturnType<typeof createRoomMls>;
};
export type Prompt =
  | import("./AttachmentAccess").AttachmentPrompt
  | import("./StorageFiles").StoragePrompt
  | { kind: "authorize"; purpose: string; rooms: Room[]; access: Access; remoteBusiness?: boolean }
  | { kind: "invite" | "remove"; member: string; session: string }
  | { kind: "retract" | "discard"; id: string; session: string }
  | { kind: "pick"; session: string; recipients: number; select: (f: File) => void }
  | { kind: "preview" | "export"; session: string; file: PrivateFile }
  | { kind: "managerUnavailable"; session: string }
  | { kind: "verify" | "recovery" | "deliveryUnknown" | "membershipChanged" };
export type Dialogs = {
  prompt: (p: Prompt) => Promise<string | null>;
  dismiss: () => void;
};
const permissions = { read: "e2eeRead", send: "e2eeSend" };
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const bad = () => Error("INVALID_SEALED_REQUEST");
const denied = () => Error("ROOM_ACCESS_DENIED");
const cancelled = () => Error("CANCELLED");
const now = () => Math.floor(Date.now() / 1000);
function bytesToBase64(bytes: Uint8Array) {
  const nativeBytes = bytes as Uint8Array & { toBase64?: () => string };
  if (typeof nativeBytes.toBase64 === "function") return nativeBytes.toBase64();
  let out = "";
  for (let i = 0; i < bytes.length; i += 8192)
    out += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(out);
}

function sealedHost(
  account: Account,
  identity: RecordContext & { sdk: 5; source: string; readonly dreamCall?: string },
  generation: number,
  ui: Dialogs,
) {
  const handles = new Map<string, Handle>();
  const fixed = {
    dream: identity.dream,
    digest: identity.digest,
    version: identity.version,
    sdk: identity.sdk,
    source: identity.source,
    epoch: generation,
    hostSdkVersion: sdkVersion,
    protocolVersion: identity.sdk,
    manifestVersion,
  };
  // The local backend issues a fresh operation ticket for each dispatch.
  // A long-lived session must never reuse the ticket captured when it opened.
  const business = (dispatch = identity.dreamCall) => ({ ...fixed, dreamCall: dispatch });
  let ended = false;
  let current: Current | undefined;
  let hints = createMlsHostHints();
  const check = (dispatch?: string) => {
    assertAccount(account);
    if (ended) throw Error("CLOSED");
    if (dispatch !== undefined && (!dispatch || dispatch !== identity.dreamCall)) throw denied();
  };
  function forgetTrust() {
    current = undefined;
    hints = createMlsHostHints();
    if (handles.size) ui.dismiss();
    handles.clear();
  }
  async function deviceState(dispatch?: string) {
    check(dispatch);
    const here = await status(account);
    check(dispatch);
    if (!here) {
      forgetTrust();
      return { state: "unregistered" };
    }
    if (
      here.device.userId !== account.id ||
      here.device.instanceId !== account.instance ||
      (current &&
        (here.generation !== current.generation ||
          here.device.deviceId !== current.device.deviceId))
    ) {
      forgetTrust();
      throw Error("DEVICE_CHANGED");
    }
    const response = await rpc<{ devices: { device: Identity; state: string }[] }>("devices");
    check(dispatch);
    const match = response.devices.find((r) => r.device.deviceId === here.device.deviceId);
    if (
      match &&
      (match.device.instanceId !== here.device.instanceId ||
        match.device.userId !== here.device.userId ||
        match.device.identitySignPubKeyBase64 !== here.device.identitySignPubKeyBase64 ||
        match.device.identityDhPubKeyBase64 !== here.device.identityDhPubKeyBase64)
    ) {
      forgetTrust();
      throw Error("DEVICE_CHANGED");
    }
    const state =
      here.device.revokedAt || match?.device.revokedAt ? "revoked" : (match?.state ?? "revoked");
    if (state === "trusted") current = here;
    else forgetTrust();
    return { state };
  }
  async function local<T>(
    op: string,
    args: unknown,
    scope?: object,
    dispatch = identity.dreamCall ?? "",
  ): Promise<T> {
    check(dispatch);
    if (!current) throw denied();
    const active = current;
    const result = await operation<T>(account, op, active.generation, args, [], {
      ...business(dispatch),
      ...scope,
    });
    check(dispatch);
    if (
      active.generation !== current?.generation ||
      active.device.deviceId !== current.device.deviceId
    )
      throw Error("DEVICE_CHANGED");
    return result;
  }
  async function hotel<T>(action: string, params: object = {}): Promise<T> {
    check();
    if (!current) throw denied();
    const response = await rpc<{ result: T; epoch: number }>("sealed", {
      ...business(),
      sealed: { ...params, action, device: current.device.deviceId },
    });
    check();
    if (response.epoch !== generation) throw Error("DATA_GENERATION_CHANGED");
    return response.result;
  }
  async function hotelMls<T>(command: SealedCommand, params: object, dispatch: string): Promise<T> {
    check(dispatch);
    const { state } = await deviceState(dispatch);
    check(dispatch);
    if (state !== "trusted" || !current) throw Error("DEVICE_NOT_AUTHORIZED");
    const response = await rpc<{ result: T; epoch: number }>(command, {
      ...business(dispatch),
      mls: { ...params, deviceId: current.device.deviceId },
    });
    check(dispatch);
    if (response.epoch !== generation) throw Error("DATA_GENERATION_CHANGED");
    return response.result;
  }
  function invalidate(room: string) {
    for (const [k, h] of handles) if (h.auth.session === room) handles.delete(k);
  }
  function authorize(h: Handle) {
    check();
    if (handles.get(h.grant.ref) !== h || h.grant.expires <= now()) throw Error("CONSENT_EXPIRED");
  }
  async function live<T>(h: Handle, action: string, params: object = {}) {
    authorize(h);
    try {
      const value = await hotel<T>(action, { ...params, ...h.auth });
      authorize(h);
      return value;
    } catch (e) {
      if (
        e instanceof Error &&
        [
          "CONSENT_EXPIRED",
          "ROOM_ACCESS_DENIED",
          "DEVICE_NOT_AUTHORIZED",
          "SIGNED_OUT",
          "UPDATE_REQUIRED",
          "VERSION_REVOKED",
          "CAPABILITY_DISABLED",
          "POLICY_DENIED",
          "READER_NOT_APPROVED",
          "APPROVAL_REQUIRED",
          "DATA_GENERATION_CHANGED",
        ].includes(e.message)
      ) {
        invalidate(h.auth.session);
        ui.dismiss();
      }
      throw e;
    }
  }
  function describe(h: Handle) {
    return h.room.status();
  }
  async function managerUnavailable(h: Handle) {
    authorize(h);
    if (h.managerNotified) return;
    await ui.prompt({ kind: "managerUnavailable", session: h.auth.session });
    authorize(h);
    h.managerNotified = true;
  }
  async function observe(h: Handle, opening: boolean) {
    const state = await h.room.observe(opening);
    if (!state.managerAvailable) await managerUnavailable(h);
    else h.managerNotified = false;
    return state;
  }
  async function open(purpose: string, access: Access) {
    if (
      typeof purpose !== "string" ||
      !purpose.trim() ||
      new TextEncoder().encode(purpose).length > 256 ||
      /[\p{Cc}\p{Cf}]/u.test(purpose) ||
      typeof access !== "string" ||
      !Object.hasOwn(permissions, access)
    )
      throw bad();
    const { state } = await deviceState();
    if (state !== "trusted" || !current) throw Error("DEVICE_NOT_AUTHORIZED");
    const permission = permissions[access];
    const ref = crypto.randomUUID();
    const rooms = await hotel<Room[]>("rooms", { permission, ref });
    let session = await ui.prompt({
      kind: "authorize",
      remoteBusiness: !native && !(await import("./browser/connection")).browserBackend(),
      purpose,
      rooms,
      access,
    });
    if (!session) throw cancelled();
    if (session === "create") {
      if (access !== "send") throw denied();
      session = (await hotel<{ session: string }>("create", { ref })).session;
    } else if (!rooms.some((r) => r.session === session)) throw denied();
    if (!uuid.test(session)) throw denied();
    const proof = await hotel<{ scope: Record<string, string> }>("begin", {
      ref,
      session,
      permission,
      purpose,
    });
    const approved = {
      instance: account.instance,
      user: account.id,
      device: current.device.deviceId,
      app: fixed.dream,
      package: fixed.digest,
      session,
      permission,
      purpose,
      policy: proof.scope.policy,
      generation: String(generation),
    };
    const device = current.device;
    const signature = await local<string>(
      "permit",
      { challenge: proof, approved },
      { ref, device: device.deviceId, session, permission },
    );
    const { ticket, expires } = await hotel<{ ticket: string; expires: number }>("confirm", {
      ref,
      session,
      signature,
      permission,
    });
    if (!ticket || typeof ticket !== "string" || !Number.isSafeInteger(expires)) throw denied();
    const grant = { ref, access, expires };
    const auth = { session, permission, ticket, ref };
    const h: Handle = {
      grant,
      auth,
      known: new Map(),
      room: createRoomMls({
        session,
        access,
        device,
        dream: fixed.dream,
        epoch: generation,
        call: <T>(action: string, params?: object) => live<T>(h, action, params),
        local: async <T>(op: string, args: unknown) => {
          authorize(h);
          if (!args || typeof args !== "object" || current?.device.deviceId !== device.deviceId)
            throw denied();
          const result = await local<T>(
            op,
            { ...args, deviceId: device.deviceId, dream: fixed.dream },
            { ...auth, device: device.deviceId },
          );
          authorize(h);
          return result;
        },
      }),
    };
    for (const [k, other] of handles)
      if (other.auth.session === session && other.auth.permission === permission) handles.delete(k);
    handles.set(grant.ref, h);
    try {
      const observed = await observe(h, true);
      authorize(h);
      return { ...grant, managerAvailable: observed.managerAvailable };
    } catch (error) {
      handles.delete(ref);
      throw error;
    }
  }
  async function list(h: Handle, after = "0", refresh = true) {
    const items = await h.room.list(after, refresh);
    for (const item of items) {
      if (h.known.size >= 1024) h.known.delete(h.known.keys().next().value ?? "");
      h.known.set(item.message, after);
    }
    return items;
  }

  function files(h: Handle, message?: string) {
    return attachments({
      request: <T>(cmd: string, value: unknown) => {
        if (!cmd.startsWith("file")) throw denied();
        return live<T>(h, cmd, { ...(value as object), message });
      },
    });
  }
  // A background tab or a network outage must not leave an expired grant on screen.
  async function display(h: Handle, prompt: Prompt, items: Item[] = [], after = "0") {
    const baseline = await describe(h);
    let stopped = false;
    let checking = false;
    const checkVisible = async () => {
      const latest = await list(h, after, false);
      if (items.some((i) => !latest.some((j) => i.message === j.message && i.state === j.state)))
        throw denied();
    };
    if (items.length) await checkVisible();
    const expire = setTimeout(() => ui.dismiss(), Math.max(0, h.grant.expires * 1000 - Date.now()));
    const monitor = setInterval(async () => {
      if (checking) {
        ui.dismiss();
        return;
      }
      checking = true;
      try {
        const snapshot = await describe(h);
        if (stopped) return;
        if (snapshot.context.roster !== baseline.context.roster) throw denied();
        if (items.length && snapshot.latest !== baseline.latest) await checkVisible();
      } catch {
        if (!stopped) ui.dismiss();
      } finally {
        checking = false;
      }
    }, 3000);
    try {
      const output = await ui.prompt(prompt);
      authorize(h);
      return output;
    } finally {
      stopped = true;
      clearInterval(monitor);
      clearTimeout(expire);
    }
  }
  async function showFile(h: Handle, id: string, action: string) {
    if (
      h.grant.access === "send" ||
      !uuid.test(id) ||
      !h.known.has(id) ||
      (action !== "preview" && action !== "export")
    )
      throw denied();
    const after = h.known.get(id) ?? "0";
    const item = (await list(h, after)).find((x) => x.message === id);
    const fileId = item?.delivery?.fileId;
    if (!item?.attachment || !fileId || !uuid.test(fileId)) throw denied();
    if (action === "export" && native) throw Error("EXPORT_UNAVAILABLE");
    const descriptor = await h.room.read(item);
    const file = await previewFile(files(h, id).stream(fileId), fileId, descriptor);
    try {
      const ok = await display(h, { kind: action, session: h.auth.session, file }, [item], after);
      if (!ok) return { completed: false };
      if (action === "export") {
        const bytes = await file.original();
        try {
          await live(h, "fileExport", { id: fileId, message: id, part: 0 });
          const link = document.createElement("a");
          link.href = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
          link.download = `${file.name}.bin`;
          link.click();
          setTimeout(() => URL.revokeObjectURL(link.href), 20000);
        } finally {
          bytes.fill(0);
        }
      }
      return { completed: true };
    } finally {
      file.dispose();
    }
  }
  async function request(command: SealedCommand, data: unknown): Promise<unknown> {
    check();
    if (!data || typeof data !== "object") throw bad();
    const p = data as Record<string, string>;
    if (
      command === "mlsPostMessage" ||
      command === "mlsFetchMessages" ||
      command === "mlsPrepareHistory" ||
      command === "mlsPublishKeyPackages" ||
      command === "mlsClaimKeyPackage" ||
      command === "mlsCreateGroup" ||
      command === "mlsSubmitCommit" ||
      command === "mlsFetchCommits" ||
      command === "mlsGroupStatus" ||
      command === "mlsFetchWelcomes" ||
      command === "mlsAckWelcome"
    ) {
      return hotelMls(command, data, identity.dreamCall ?? "");
    }
    if (command === "devices.status") return deviceState();
    if (command === "members.self") {
      if ((await deviceState()).state !== "trusted") throw denied();
      return hotel("member");
    }
    if (command === "history.requestRecovery") {
      if (Object.keys(data).length || !identity.dreamCall) throw denied();
      await ui.prompt({ kind: "recovery" });
      check();
      return { completed: false };
    }
    if (command === "devices.requestVerification") {
      const result = await ui.prompt({ kind: "verify" });
      return { completed: result !== null && (await deviceState()).state === "trusted" };
    }
    if (command === "sessions.open") return open(p.purpose ?? "", p.access as Access);
    const h = handles.get(p.ref ?? "");
    if (!h) throw denied();
    const { session } = h.auth;
    if (command === "sessions.close") {
      invalidate(session);
      ui.dismiss();
      await hotel("close", { ...h.auth });
      return;
    }
    authorize(h);
    const mode = h.grant.access;
    if (command === "sessions.watch") {
      const state = await observe(h, false);
      const next = JSON.stringify([
        state.latest,
        state.context.roster,
        state.joined,
        state.managerAvailable,
      ]);
      const changed = next !== h.seen;
      h.seen = next;
      return { changed, active: true };
    }
    if (command === "messages.list") {
      const items = await list(h, p.after);
      return items.map(
        ({ message, own, state, sequence, attachment }): Summary => ({
          id: message,
          own,
          state,
          sequence,
          ...(attachment ? { attachment: true } : {}),
        }),
      );
    }
    if (command === "history.status") {
      const items = await list(h, p.after);
      let accessible = 0;
      for (const item of items)
        if (item.state === "SEALED") {
          try {
            await h.room.read(item);
            accessible++;
          } catch {
            authorize(h);
          }
        }
      await describe(h);
      return {
        accessible,
        unavailable: items.length - accessible,
        next: items.length === 20 ? items.at(-1)?.sequence : null,
      };
    }
    const id = p.id ?? "";
    if (command === "attachments.open") return showFile(h, id, p.action ?? "");
    if (mode === "read" && command === "messages.read") {
      if (!uuid.test(id) || !h.known.has(id)) throw denied();
      const item = (await list(h, h.known.get(id))).find((x) => x.message === id);
      if (!item || item.attachment) throw denied();
      const text = await h.room.read(item);
      // Revocation or retraction while the local device was working wins.
      const recheck = (await list(h, h.known.get(id), false)).find((x) => x.message === id);
      if (
        recheck?.state !== "SEALED" ||
        recheck.attachment ||
        recheck.delivery?.ciphertextB64 !== item.delivery?.ciphertextB64
      )
        throw denied();
      return { text };
    }
    if (mode !== "send") throw denied();
    if (command === "messages.pending") return h.room.outbox();
    if (command === "messages.discard") {
      if (typeof id !== "string" || !uuid.test(id)) throw bad();
      const dispatch = identity.dreamCall;
      if (!dispatch) throw denied();
      if (!(await ui.prompt({ kind: "discard", session, id }))) return { completed: false };
      check(dispatch);
      authorize(h);
      return h.room.discard(id);
    }
    if (command === "members.invite" || command === "members.remove") {
      if (typeof p.member !== "string" || !uuid.test(p.member)) throw bad();
      const kind = command === "members.invite" ? "invite" : "remove";
      if (!(await ui.prompt({ kind, session, member: p.member }))) return { completed: false };
      await h.room.authorizeMembership();
      await live(h, kind, { member: p.member });
      return { completed: true };
    }
    if (command === "attachments.prepare") {
      const reviewed = await describe(h);
      if (!reviewed.managerAvailable) throw Error("ROOM_MANAGER_UNAVAILABLE");
      let selected: File | undefined;
      const ok = await display(h, {
        kind: "pick",
        session,
        recipients: reviewed.devices.length,
        select: (f) => {
          selected = f;
        },
      });
      if (!ok || !selected) return null;
      const encrypted = await sealFile(selected);
      const file = await files(h).upload(encrypted.body, {
        name: "sealed.bin",
        request: crypto.randomUUID(),
      });
      return h.room.send(crypto.randomUUID(), encrypted.describe(file), reviewed, file);
    }
    if (typeof id !== "string" || !uuid.test(id)) throw bad();
    if (command === "messages.send") {
      if (typeof p.text !== "string" || !p.text.trim() || p.text.length > 8000) throw bad();
      return h.room.send(id, p.text);
    }
    if (command === "messages.retry") {
      return h.room.send(id);
    }
    if (command === "messages.retract") {
      if (!(await ui.prompt({ kind: "retract", session, id }))) return { completed: false };
      await live(h, "retract", { message: id });
      return { completed: true };
    }
    throw denied();
  }
  function mls(dispatch: string) {
    check(dispatch);
    // Bind every continuation to the issuing operation, including control
    // replies, Welcome processing and local-only application messages.
    async function currentDevice() {
      check(dispatch);
      if (!current) await deviceState(dispatch);
      check(dispatch);
      if (!current) throw Error("DEVICE_NOT_AUTHORIZED");
      return current.device;
    }
    return createMlsHostSession(
      {
        controlCall: async <T>(command: SealedCommand, data: unknown) => {
          if (!data || typeof data !== "object" || Array.isArray(data)) throw bad();
          return hotelMls<T>(command, data, dispatch);
        },
        localOp: async <T>(op: string, args: unknown) => {
          if (!args || typeof args !== "object" || Array.isArray(args)) throw bad();
          const device = await currentDevice();
          return local<T>(
            op,
            { ...args, deviceId: device.deviceId, dream: fixed.dream },
            undefined,
            dispatch,
          );
        },
        currentDevice,
        trustedDevices: async () => {
          check(dispatch);
          const response = await rpc<{ devices: { device: Identity; state: string }[] }>("devices");
          check(dispatch);
          return response.devices;
        },
      },
      hints,
    );
  }
  return {
    mls,
    forgetTrust,
    request: async <T>(command: SealedCommand, data: Record<string, unknown>) => {
      const dispatch = identity.dreamCall;
      try {
        return (await request(command, data)) as T;
      } catch (error) {
        if (
          error instanceof PendingMembershipChanged &&
          dispatch &&
          dispatch === identity.dreamCall
        ) {
          check(dispatch);
          await ui.prompt({ kind: "membershipChanged" });
        }
        if (error instanceof Error && typeof data.ref === "string") {
          const h = handles.get(data.ref);
          if (h && error.message === "ROOM_MANAGER_UNAVAILABLE") await managerUnavailable(h);
          if (h && error.message === "DELIVERY_STATUS_UNKNOWN") {
            authorize(h);
            await ui.prompt({ kind: "deliveryUnknown" });
          }
        }
        throw error;
      }
    },
    dispose() {
      if (ended) return;
      const rooms = new Set(Array.from(handles.values(), (x) => x.auth.session));
      for (const session of rooms) void hotel("close", { session }).catch(() => {});
      ended = true;
      handles.clear();
      ui.dismiss();
    },
  };
}

// Resolve the authenticated local dispatch to a declared dependency. This
// narrows host operations, while the backend verifies the invocation itself.
export function programSessions(
  account: Account,
  identity: RecordContext & { readonly dreamCall?: string; readonly issuingModule?: string },
  program: Program,
  source: string,
  ui: Dialogs,
  moduleId?: string,
) {
  const layer = program.layers[source];
  let secureSource: string | undefined;
  if (moduleId !== undefined) {
    const target = program.layers[moduleId];
    if (
      layer?.role === "frontend" &&
      target?.role === "local" &&
      layer.requires[moduleId] === target.interface
    ) {
      secureSource = moduleId;
    }
  } else if (layer?.role === "local") {
    secureSource = source;
  }
  // A dependency declared by a frontend is not evidence of a call.
  // Only the backend dispatch can select the executing local module.
  const flags = new Set(secureSource ? (program.layers[secureSource]?.secure ?? []) : []);
  const currentDispatch = () =>
    "issuingModule" in identity && identity.issuingModule !== secureSource
      ? undefined
      : identity.dreamCall;
  const host = sealedHost(
    account,
    {
      sdk: 5,
      source: secureSource ?? source,
      get dreamCall() {
        return currentDispatch();
      },
      dream: identity.dream,
      digest: identity.digest,
      version: identity.version,
      hostSdkVersion: sdkVersion,
      epoch: identity.epoch,
    },
    identity.epoch,
    ui,
  );
  async function execute({ name, version, input }: Invocation, dispatch: string | undefined) {
    try {
      if (
        version !== 1 ||
        !name.startsWith("secure.") ||
        !flags.size ||
        !input ||
        Array.isArray(input) ||
        typeof input !== "object"
      )
        throw denied();
      const rawCommand = name.slice(7);
      if (rawCommand.startsWith("mls.")) {
        const mls = host.mls(dispatch ?? "");
        const op = rawCommand.slice(4);
        switch (op) {
          case "device": {
            if (!flags.has("read") && !flags.has("send")) throw denied();
            return { deviceId: (await mls.device()).deviceId };
          }
          case "post":
            if (
              !flags.has("send") ||
              typeof input.groupId !== "string" ||
              typeof input.route !== "string" ||
              typeof input.text !== "string"
            )
              throw denied();
            return await mls.post(input.groupId, input.route, input.text);
          case "fetch":
            if (
              !flags.has("read") ||
              typeof input.groupId !== "string" ||
              typeof input.route !== "string" ||
              (input.after !== undefined && typeof input.after !== "number")
            )
              throw denied();
            return await mls.fetch(input.groupId, input.route, input.after);
          case "shareHistory":
            if (
              !flags.has("members") ||
              !flags.has("read") ||
              !flags.has("send") ||
              typeof input.groupId !== "string" ||
              typeof input.route !== "string" ||
              typeof input.sourceId !== "string" ||
              typeof input.targetDeviceId !== "string"
            )
              throw denied();
            return await mls.shareHistory({
              groupId: input.groupId,
              route: input.route,
              sourceId: input.sourceId,
              targetDeviceId: input.targetDeviceId,
            });
          case "ensureKeyPackages":
            if (!flags.has("read") && !flags.has("send")) throw denied();
            return await mls.ensureKeyPackages(input.force === true);
          case "createGroup":
            if (
              !flags.has("send") ||
              (input.groupId !== undefined && typeof input.groupId !== "string")
            )
              throw denied();
            return await mls.createGroup(input.groupId ?? crypto.randomUUID());
          case "syncWelcomes": {
            if (!flags.has("read")) throw denied();
            const { joined, pending, quarantined } = await mls.syncWelcomes();
            // The full member list is available via a separate summary call.
            return {
              joined: joined.map(({ groupId, epoch }) => ({ groupId, epoch })),
              pending,
              quarantined,
            };
          }
          case "syncCommits":
            if (!flags.has("read") || typeof input.groupId !== "string") throw denied();
            return {
              groupId: input.groupId,
              ...(await mls.syncCommits(
                input.groupId,
                typeof input.afterEpoch === "number" ? input.afterEpoch : undefined,
              )),
            };
          case "addMember":
            if (
              !flags.has("send") ||
              !flags.has("members") ||
              typeof input.groupId !== "string" ||
              typeof input.targetDevice !== "string" ||
              (input.historyMode !== undefined &&
                !["after_join", "current_snapshot", "approved_history"].includes(
                  String(input.historyMode),
                ))
            )
              throw denied();
            return await mls.addMember(
              input.groupId,
              input.targetDevice,
              (input.historyMode as MlsHistoryMode | undefined) ?? "after_join",
            );
          case "removeMember": {
            if (!flags.has("send") || !flags.has("members") || typeof input.groupId !== "string")
              throw denied();
            const target =
              typeof input.targetDevice === "string"
                ? (await mls.groupSummary(input.groupId)).members.find(
                    (m) => m.deviceId === input.targetDevice,
                  )
                : input.target;
            if (!target || typeof target !== "object") throw denied();
            return await mls.removeMember(input.groupId, target as MlsMemberIdentity);
          }
          case "selfUpdate":
            if (!flags.has("send") || typeof input.groupId !== "string") throw denied();
            return await mls.selfUpdate(input.groupId);
          case "encrypt": {
            if (
              !flags.has("send") ||
              typeof input.groupId !== "string" ||
              typeof input.text !== "string" ||
              input.text.length > 8000
            )
              throw denied();
            const plaintext = new TextEncoder().encode(input.text);
            const aad =
              typeof input.aad === "string"
                ? new TextEncoder().encode(input.aad)
                : new Uint8Array();
            try {
              return await mls.encryptMessage(input.groupId, plaintext, aad);
            } finally {
              plaintext.fill(0);
              aad.fill(0);
            }
          }
          case "decrypt": {
            if (
              !flags.has("read") ||
              typeof input.groupId !== "string" ||
              typeof input.ciphertextB64 !== "string"
            )
              throw denied();
            const decrypted = await mls.decryptMessage(input.groupId, input.ciphertextB64);
            const raw = Uint8Array.from(atob(decrypted.plaintextB64), (c) => c.charCodeAt(0));
            try {
              return {
                sender: decrypted.sender,
                epoch: decrypted.epoch,
                text: new TextDecoder("utf-8", { fatal: true }).decode(raw),
              };
            } finally {
              raw.fill(0);
            }
          }
          case "summary":
            if (!flags.has("read") && !flags.has("send")) throw denied();
            if (typeof input.groupId !== "string") throw denied();
            return await mls.groupSummary(input.groupId);
          case "exportSnapshotKey": {
            if (
              (!flags.has("read") && !flags.has("send")) ||
              typeof input.groupId !== "string" ||
              typeof input.epoch !== "number" ||
              !Number.isSafeInteger(input.epoch) ||
              input.epoch < 0
            )
              throw denied();
            // present() runs the dream's local layer on the site in compatibility
            // mode. Never send a raw derived key there, even for approved readers.
            if (!native && !(await import("./browser/connection")).browserBackend()) throw denied();
            const key = await mls.exportSnapshotKey(input.groupId, input.epoch);
            try {
              return { keyB64: bytesToBase64(key), epoch: input.epoch };
            } finally {
              key.fill(0);
            }
          }
          default:
            throw denied();
        }
      }
      const command = rawCommand as SealedCommand;
      switch (command) {
        case "mlsPublishKeyPackages":
        case "mlsGroupStatus":
          if (!flags.has("read") && !flags.has("send")) throw denied();
          break;
        case "mlsClaimKeyPackage":
          if (!flags.has("send") || !flags.has("members")) throw denied();
          break;
        case "mlsCreateGroup":
          if (!flags.has("send")) throw denied();
          break;
        case "mlsSubmitCommit": {
          if (!flags.has("send")) throw denied();
          const hasMembershipMutation =
            (Array.isArray(input.addedDevices) && input.addedDevices.length > 0) ||
            (Array.isArray(input.removedDevices) && input.removedDevices.length > 0);
          if (hasMembershipMutation && !flags.has("members")) throw denied();
          break;
        }
        case "mlsFetchCommits":
        case "mlsFetchWelcomes":
        case "mlsAckWelcome":
          if (!flags.has("read")) throw denied();
          break;
        case "devices.status":
        case "devices.requestVerification":
        case "sessions.close":
        case "sessions.watch":
          break;
        case "sessions.open":
          if ((input.access !== "read" && input.access !== "send") || !flags.has(input.access))
            throw denied();
          break;
        case "members.self":
        case "members.invite":
        case "members.remove":
          if (!flags.has("members")) throw denied();
          break;
        case "history.status":
        case "history.requestRecovery":
        case "messages.read":
        case "messages.list":
          if (!flags.has("read")) throw denied();
          break;
        case "messages.send":
        case "messages.retry":
        case "messages.pending":
        case "messages.discard":
        case "messages.retract":
          if (!flags.has("send")) throw denied();
          break;
        case "attachments.open":
        case "attachments.prepare":
          if (!flags.has("media")) throw denied();
          break;
        default:
          throw denied();
      }
      const args = { ...input };
      if (command === "messages.send" && args.id === undefined) args.id = crypto.randomUUID();
      if (command === "attachments.open" && args.action === undefined) args.action = "preview";
      const result = await host.request(command, args);
      if (command === "attachments.prepare" && result === null) return { error: "CANCELLED" };
      return result ?? { completed: true };
    } catch (e) {
      if (
        e instanceof DeliveryUnconfirmed &&
        dispatch &&
        dispatch === currentDispatch() &&
        ["secure.messages.send", "secure.messages.retry", "secure.attachments.prepare"].includes(
          name,
        )
      )
        return { error: e.message, retryId: e.retryId };
      const message = e instanceof Error ? e.message : "";
      if (
        ["DEVICE_NOT_AUTHORIZED", "DEVICE_CHANGED", "SIGNED_OUT", "ACCOUNT_CHANGED"].includes(
          message,
        )
      )
        host.forgetTrust();
      const publicErrors = [
        "CANCELLED",
        "ROOM_ACCESS_DENIED",
        "ROOM_MANAGER_UNAVAILABLE",
        "DELIVERY_STATUS_UNKNOWN",
        "CONSENT_EXPIRED",
        "RECIPIENT_NOT_READY",
        "MISSING_KEY",
        "ROSTER_CHANGED",
        "DEVICE_NOT_AUTHORIZED",
        "READER_NOT_APPROVED",
        "POLICY_DENIED",
        "CAPABILITY_DISABLED",
        "QUOTA_EXCEEDED",
        "OUTBOX_FULL",
        "DATA_GENERATION_CHANGED",
        "UPDATE_REQUIRED",
        "VERSION_REVOKED",
        "ACCOUNT_CHANGED",
        "INTEGRITY",
        "DIALOG_IN_USE",
        "INVALID_PRIVATE_MEDIA",
        "MLS_EPOCH_CONFLICT",
        "MLS_KEY_PACKAGE_EXHAUSTED",
        "MLS_KEY_PACKAGE_LIMIT",
        "MLS_MEMBER_REMOVED",
        "MLS_RETRY_EXHAUSTED",
        "MLS_ACCESS_DENIED",
        "MLS_HISTORY_ALREADY_SENT",
        "MLS_DELIVERY_LIMIT",
        "MLS_DELIVERY_CONFLICT",
        "MLS_GROUP_CHANGED",
        "MLS_MEMBER_REVOKED",
        "MLS_DATA_EPOCH_MISMATCH",
        "INVALID_MLS_RESPONSE",
        "INVALID_MLS_REQUEST",
        "LOCAL_PERMISSION_DENIED",
      ];
      return { error: publicErrors.includes(message) ? message : "SECURE_UNAVAILABLE" };
    }
  }
  async function invoke(call: Invocation) {
    const dispatch = currentDispatch();
    const value = await execute(call, dispatch);
    // An interrupted Welcome page can contain earlier successful results.
    // Never release that page to the operation that superseded its reader.
    if (
      typeof call.name === "string" &&
      call.name.startsWith("secure.mls") &&
      (!dispatch || dispatch !== currentDispatch())
    )
      return { error: "ROOM_ACCESS_DENIED" };
    return value;
  }
  return { invoke, dispose: host.dispose };
}
