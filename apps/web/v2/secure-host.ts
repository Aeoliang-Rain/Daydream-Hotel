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
import type { PackageIdentity } from "../../../platform/sdk/src/host";
import { manifestVersion, sdkVersion } from "../../../platform/sdk/src/index";
import type { Invocation, Program } from "../../../platform/sdk/src/program";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { native, rpc } from "./connection";
import { type Current, type Identity, assertAccount, operation, status } from "./device-host";
import { createMlsHostSession } from "./mls-host";
import { type PrivateFile, previewFile, sealFile } from "./secure-media";

type Room = { session: string; owner: boolean; joined: boolean };
type Context = { app: string; session: string; epoch: string; roster: string };
type State = { context: Context; latest: string; spare: number; devices: Identity[] };
type Ticket = { permission: string; session: string; ticket: string };
type Handle = { auth: Ticket; grant: Session; seen?: string; known: Map<string, string> };
type Item = Summary & {
  message: string;
  context: Context;
  packet?: { envelopeKind: string; mediaIds: string[] };
  envelope: unknown;
  sender: Identity;
};
type Delivery = { grants: unknown[]; context: Context; packet: { clientMsgId: string } };
export type Prompt =
  | import("./AttachmentAccess").AttachmentPrompt
  | import("./StorageFiles").StoragePrompt
  | { kind: "authorize"; purpose: string; rooms: Room[]; access: Access; direct: boolean }
  | { kind: "invite" | "remove"; member: string; session: string }
  | { kind: "show"; lines: { id: string; body: string }[]; session: string }
  | { kind: "compose"; session: string; recipients: number }
  | { kind: "send"; body: string; session: string; recipients: number }
  | { kind: "retry" | "retract"; id: string; session: string }
  | { kind: "pick"; session: string; recipients: number; select: (f: File) => void }
  | { kind: "preview" | "export"; session: string; file: PrivateFile }
  | { kind: "verify" | "recovery" };
export type Dialogs = {
  prompt: (p: Prompt) => Promise<string | null>;
  dismiss: () => void;
};
const permissions = { view: "e2eeView", read: "e2eeRead", send: "e2eeSend" };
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

export function sealedHost(
  account: Account,
  identity: PackageIdentity | (RecordContext & { sdk: 5; source: string }),
  generation: number,
  ui: Dialogs,
) {
  const handles = new Map<string, Handle>();
  const fixed = {
    ...identity,
    epoch: generation,
    hostSdkVersion: sdkVersion,
    protocolVersion: identity.sdk,
    manifestVersion,
  };
  let ended = false;
  let current: Current | undefined;
  const check = () => {
    assertAccount(account);
    if (ended) throw Error("CLOSED");
  };
  async function deviceState() {
    check();
    const here = await status(account);
    check();
    if (!here) return { state: "unregistered" };
    if (current && here.generation !== current.generation) throw Error("DEVICE_CHANGED");
    const response = await rpc<{ devices: { device: Identity; state: string }[] }>("devices");
    check();
    current = here;
    const match = response.devices.find((r) => r.device.deviceId === here.device.deviceId);
    if (
      match &&
      (match.device.identitySignPubKeyBase64 !== here.device.identitySignPubKeyBase64 ||
        match.device.identityDhPubKeyBase64 !== here.device.identityDhPubKeyBase64)
    )
      throw Error("DEVICE_CHANGED");
    return { state: match?.state ?? "revoked" };
  }
  async function local<T>(op: string, args: unknown): Promise<T> {
    check();
    if (!current) throw denied();
    const result = await operation<T>(account, op, current.generation, args);
    check();
    return result;
  }
  async function hotel<T>(action: string, params: object = {}): Promise<T> {
    check();
    if (!current) throw denied();
    const response = await rpc<{ result: T; epoch: number }>("sealed", {
      ...fixed,
      sealed: { ...params, action, device: current.device.deviceId },
    });
    check();
    if (response.epoch !== generation) throw Error("DATA_GENERATION_CHANGED");
    return response.result;
  }
  async function hotelMls<T>(command: SealedCommand, params: object = {}): Promise<T> {
    check();
    const { state } = await deviceState();
    if (state !== "trusted" || !current) throw Error("DEVICE_NOT_AUTHORIZED");
    const response = await rpc<{ result: T; epoch: number }>(command, {
      ...fixed,
      mls: { ...params, deviceId: current.device.deviceId },
    });
    check();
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
    return live<State>(h, "status");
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
    const rooms = await hotel<Room[]>("rooms", { permission });
    let session = await ui.prompt({
      kind: "authorize",
      purpose,
      rooms,
      access,
      direct: identity.sdk === 5,
    });
    if (!session) throw cancelled();
    if (session === "create") session = (await hotel<{ session: string }>("create")).session;
    else if (!rooms.some((r) => r.session === session)) throw denied();
    const proof = await hotel<{ scope: Record<string, string> }>("begin", {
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
    const signature = await local<string>("permit", { challenge: proof, approved });
    const { ticket, expires } = await hotel<{ ticket: string; expires: number }>("confirm", {
      session,
      signature,
      permission,
    });
    const grant = { ref: crypto.randomUUID(), access, expires };
    const h: Handle = { grant, auth: { session, permission, ticket }, known: new Map() };
    for (const [k, other] of handles)
      if (other.auth.session === session && other.auth.permission === permission) handles.delete(k);
    handles.set(grant.ref, h);
    if (access !== "send") {
      const { spare } = await describe(h);
      for (let i = spare; i < 3; i++) {
        const request = crypto.randomUUID();
        const key = await local("issue", { request });
        await live(h, "prekey", { key });
        if (!native) await local("ack", { kind: "issue", request });
      }
    }
    return { ...grant };
  }
  async function list(h: Handle, after = "0") {
    if (h.grant.access === "send") throw denied();
    if (typeof after !== "string" || !/^\d{1,19}$/.test(after)) throw bad();
    const page = await live<{ items: Item[] }>(h, "list", { after });
    for (const item of page.items) {
      if (h.known.size >= 1024) h.known.delete(h.known.keys().next().value ?? "");
      h.known.set(item.message, after);
    }
    return page.items;
  }
  async function read(h: Handle, item: Item) {
    if (
      item.state !== "SEALED" ||
      item.context.app !== fixed.dream ||
      item.context.session !== h.auth.session
    )
      throw Error("MISSING_KEY");
    const text = await local<string>("reopen", {
      context: item.context,
      message: item.packet,
      envelope: item.envelope,
      sender: item.sender,
    });
    authorize(h);
    return text;
  }
  async function send(h: Handle, id: string, text?: string, reviewed?: State, file?: string) {
    if (h.grant.access !== "send" || !uuid.test(id)) throw denied();
    const state = await live<State & { recipients: unknown[] }>(
      h,
      text === undefined ? "status" : "prepare",
    );
    const { context } = state;
    if (text !== undefined && reviewed?.context.roster !== context.roster)
      throw Error("ROSTER_CHANGED");
    if (
      context.app !== fixed.dream ||
      context.session !== h.auth.session ||
      context.epoch !== String(generation)
    )
      throw denied();
    const args = { context, messageId: id };
    const delivery =
      text === undefined
        ? await local<Delivery>("delivery", args)
        : await local<Delivery>("prepare", { ...args, text, file, recipients: state.recipients });
    if (delivery.packet.clientMsgId !== id) throw denied();
    const saved = await live<{ sequence: string }>(h, "send", delivery);
    await local("settle", args);
    return { id, sequence: saved.sequence };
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
      const latest = await list(h, after);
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
    const fileId = item?.packet?.mediaIds[0];
    if (!item || item.packet?.envelopeKind !== "media" || !fileId || !uuid.test(fileId))
      throw denied();
    if (action === "export" && native) throw Error("EXPORT_UNAVAILABLE");
    const descriptor = await read(h, item);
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
      command === "mlsPublishKeyPackages" ||
      command === "mlsClaimKeyPackage" ||
      command === "mlsCreateGroup" ||
      command === "mlsSubmitCommit" ||
      command === "mlsFetchCommits" ||
      command === "mlsGroupStatus" ||
      command === "mlsFetchWelcomes" ||
      command === "mlsAckWelcome"
    ) {
      if (identity.sdk !== 5) throw denied();
      return hotelMls(command, data as object);
    }
    if (command === "devices.status") return deviceState();
    if (command === "members.self" && identity.sdk === 5) {
      if ((await deviceState()).state !== "trusted") throw denied();
      return hotel("member");
    }
    if (command === "devices.requestVerification" || command === "history.requestRecovery") {
      const result = await ui.prompt({
        kind: command === "devices.requestVerification" ? "verify" : "recovery",
      });
      return {
        completed:
          command === "devices.requestVerification" &&
          result !== null &&
          (await deviceState()).state === "trusted",
      };
    }
    if (command === "sessions.open") return open(p.purpose ?? "", p.access as Access);
    const h = handles.get(p.ref ?? "");
    if (!h) throw denied();
    const { session } = h.auth;
    if (command === "sessions.close") {
      invalidate(session);
      ui.dismiss();
      await hotel("close", { session });
      return;
    }
    authorize(h);
    const mode = h.grant.access;
    if (command === "sessions.watch") {
      const state = await describe(h);
      const next = state.latest + state.context.roster;
      const changed = next !== h.seen;
      h.seen = next;
      return { changed, active: true };
    }
    if (command === "messages.list") {
      const items = await list(h, p.after);
      return items.map(
        ({ message, own, state, sequence, packet }): Summary => ({
          id: message,
          own,
          state,
          sequence,
          ...(packet?.envelopeKind === "media" ? { attachment: true } : {}),
        }),
      );
    }
    if (command === "history.status") {
      const items = await list(h, p.after);
      let accessible = 0;
      for (const item of items)
        if (item.state === "SEALED") {
          try {
            await read(h, item);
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
    if (mode === "view" && command === "view.mount") {
      if (identity.sdk === 5) throw denied();
      const items = await list(h, p.after);
      const lines: { id: string; body: string }[] = [];
      for (const item of items) {
        if (item.state === "SEALED") {
          try {
            const text = await read(h, item);
            lines.push({
              id: item.message,
              body: item.packet?.envelopeKind === "media" ? "加密附件，需单独打开。" : text,
            });
          } catch {
            authorize(h);
            lines.push({ id: item.message, body: "此设备无法核验或解密这条内容。" });
          }
        } else
          lines.push({
            id: item.message,
            body: item.state === "RETRACTED" ? "已撤回" : "缺少密钥或设备信任已撤销。",
          });
      }
      return {
        completed: (await display(h, { kind: "show", session, lines }, items, p.after)) !== null,
      };
    }
    const id = p.id ?? "";
    if (command === "attachments.open") return showFile(h, id, p.action ?? "");
    if (mode === "read" && command === "messages.read") {
      if (!uuid.test(id) || !h.known.has(id)) throw denied();
      const item = (await list(h, h.known.get(id))).find((x) => x.message === id);
      if (!item || item.packet?.envelopeKind !== "text") throw denied();
      const text = await read(h, item);
      // Revocation or retraction while the local device was working wins.
      const recheck = (await list(h, h.known.get(id))).find((x) => x.message === id);
      if (recheck?.state !== "SEALED") throw denied();
      return { text };
    }
    if (mode !== "send") throw denied();
    if (identity.sdk === 5 && (command === "members.invite" || command === "members.remove")) {
      if (typeof p.member !== "string" || !uuid.test(p.member)) throw bad();
      const kind = command === "members.invite" ? "invite" : "remove";
      if (!(await ui.prompt({ kind, session, member: p.member }))) return { completed: false };
      await live(h, kind, { member: p.member });
      return { completed: true };
    }
    if (command === "attachments.prepare") {
      const reviewed = await describe(h);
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
      return send(h, crypto.randomUUID(), encrypted.describe(file), reviewed, file);
    }
    if (command === "view.compose") {
      if (identity.sdk === 5) throw denied();
      const reviewed = await describe(h);
      const value = await display(h, {
        kind: "compose",
        session,
        recipients: reviewed.devices.length,
      });
      if (!value) return { completed: false };
      await send(h, crypto.randomUUID(), value, reviewed);
      return { completed: true };
    }
    if (typeof id !== "string" || !uuid.test(id)) throw bad();
    if (command === "messages.send") {
      if (typeof p.text !== "string" || !p.text.trim() || p.text.length > 8000) throw bad();
      const reviewed = await describe(h);
      if (
        identity.sdk !== 5 &&
        !(await display(h, {
          kind: "send",
          body: p.text,
          session,
          recipients: reviewed.devices.length,
        }))
      )
        throw cancelled();
      return send(h, id, p.text, reviewed);
    }
    if (command === "messages.retry") {
      if (identity.sdk !== 5 && !(await ui.prompt({ kind: "retry", session, id })))
        throw cancelled();
      return send(h, id);
    }
    if (command === "messages.retract") {
      if (!(await ui.prompt({ kind: "retract", session, id }))) return { completed: false };
      await live(h, "retract", { message: id });
      return { completed: true };
    }
    throw denied();
  }
  const mls = createMlsHostSession({
    controlCall: async <T>(command: SealedCommand, data: unknown) =>
      (await request(command, data)) as T,
    localOp: async <T>(op: string, args: unknown) => {
      if (!current) {
        const { state } = await deviceState();
        if (state !== "trusted" || !current) throw Error("DEVICE_NOT_AUTHORIZED");
      }
      const payload =
        args && typeof args === "object" && !Array.isArray(args)
          ? { ...(args as Record<string, unknown>), deviceId: current.device.deviceId }
          : { deviceId: current.device.deviceId };
      check();
      return local<T>(op, { ...payload, dream: fixed.dream });
    },
    trustedDevices: async () => {
      check();
      const response = await rpc<{ devices: { device: Identity; state: string }[] }>("devices");
      check();
      return response.devices;
    },
  });
  return {
    mls,
    request: async <T>(command: SealedCommand, data: unknown) =>
      (await request(command, data)) as T,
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

// Only the host derives this identity. Worker inputs cannot supply the source,
// ticket, account, device, roster or any encrypted transport field.
export function programSessions(
  account: Account,
  identity: RecordContext,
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
  } else if (layer?.role === "frontend") {
    const candidates = Object.entries(layer.requires).filter(([id, iface]) => {
      const target = program.layers[id];
      return target?.role === "local" && target.interface === iface && target.secure?.length;
    });
    if (candidates.length === 1 && candidates[0]) secureSource = candidates[0][0];
  }
  const flags = new Set(secureSource ? (program.layers[secureSource]?.secure ?? []) : []);
  const host = sealedHost(
    account,
    {
      sdk: 5,
      source: secureSource ?? source,
      dream: identity.dream,
      digest: identity.digest,
      version: identity.version,
      hostSdkVersion: sdkVersion,
      epoch: identity.epoch,
    },
    identity.epoch,
    ui,
  );
  async function invoke({ name, version, input }: Invocation) {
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
        const op = rawCommand.slice(4);
        switch (op) {
          case "ensureKeyPackages":
            if (!flags.has("read") && !flags.has("send")) throw denied();
            return await host.mls.ensureKeyPackages(input.force === true);
          case "createGroup":
            if (!flags.has("send") || typeof input.groupId !== "string") throw denied();
            return await host.mls.createGroup(input.groupId);
          case "syncWelcomes":
            if (!flags.has("read")) throw denied();
            return await host.mls.syncWelcomes();
          case "syncCommits":
            if (!flags.has("read") || typeof input.groupId !== "string") throw denied();
            return await host.mls.syncCommits(
              input.groupId,
              typeof input.afterEpoch === "number" ? input.afterEpoch : undefined,
            );
          case "addMember":
            if (
              !flags.has("send") ||
              !flags.has("members") ||
              typeof input.groupId !== "string" ||
              typeof input.targetDevice !== "string"
            )
              throw denied();
            return await host.mls.addMember(
              input.groupId,
              input.targetDevice,
              (input.historyMode as MlsHistoryMode | undefined) ?? "after_join",
            );
          case "removeMember":
            if (
              !flags.has("send") ||
              !flags.has("members") ||
              typeof input.groupId !== "string" ||
              !input.target ||
              typeof input.target !== "object"
            )
              throw denied();
            return await host.mls.removeMember(input.groupId, input.target as MlsMemberIdentity);
          case "selfUpdate":
            if (!flags.has("send") || typeof input.groupId !== "string") throw denied();
            return await host.mls.selfUpdate(input.groupId);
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
              return await host.mls.encryptMessage(input.groupId, plaintext, aad);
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
            const decrypted = await host.mls.decryptMessage(input.groupId, input.ciphertextB64);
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
            return await host.mls.groupSummary(input.groupId);
          case "exportSnapshotKey": {
            if (
              (!flags.has("read") && !flags.has("send")) ||
              typeof input.groupId !== "string" ||
              typeof input.epoch !== "number" ||
              !Number.isSafeInteger(input.epoch) ||
              input.epoch < 0
            )
              throw denied();
            const key = await host.mls.exportSnapshotKey(input.groupId, input.epoch);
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
        case "messages.read":
        case "messages.list":
          if (!flags.has("read")) throw denied();
          break;
        case "messages.send":
        case "messages.retry":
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
      return (await host.request(command, args)) ?? { completed: true };
    } catch (e) {
      const message = e instanceof Error ? e.message : "";
      const publicErrors = [
        "CANCELLED",
        "ROOM_ACCESS_DENIED",
        "CONSENT_EXPIRED",
        "RECIPIENT_NOT_READY",
        "MISSING_KEY",
        "ROSTER_CHANGED",
        "DEVICE_NOT_AUTHORIZED",
        "READER_NOT_APPROVED",
        "POLICY_DENIED",
        "CAPABILITY_DISABLED",
        "QUOTA_EXCEEDED",
        "DATA_GENERATION_CHANGED",
        "UPDATE_REQUIRED",
        "VERSION_REVOKED",
        "ACCOUNT_CHANGED",
        "INTEGRITY",
        "DIALOG_IN_USE",
        "INVALID_PRIVATE_MEDIA",
        "MLS_EPOCH_CONFLICT",
        "MLS_KEY_PACKAGE_EXHAUSTED",
        "MLS_MEMBER_REMOVED",
        "MLS_RETRY_EXHAUSTED",
        "LOCAL_PERMISSION_DENIED",
      ];
      return { error: publicErrors.includes(message) ? message : "SECURE_UNAVAILABLE" };
    }
  }
  return { invoke, dispose: host.dispose };
}
