import { type UploadOptions, attachments } from "./files.js";
import type { startCloudSession } from "./privacy.js";
import { openMedia, packMedia } from "./private-media.js";
// Trusted host APIs. Entries passed to device operations, including verified
// identities and wrapped keys, must never cross into a dream worker.
import type { Resource } from "./program.js";
import type { RecordContext } from "./records.js";
type Cloud = Pick<Awaited<ReturnType<typeof startCloudSession>>, "request">;
type Device = { instanceId: string; deviceId: string; userId: string };
type Target = { device: Device; admission: string };
type Scope = {
  instance: string;
  owner: string;
  app: string;
  resource: string;
  location: string;
  kind: string;
  item: string;
  revision: string;
  parent: string | null;
  epoch: string;
  file: string | null;
  checksum: string | null;
};
type Grant = { recipient: string; issuer: string; admission: string };
type Packet = { body: { scope: Scope; author: string }; grants: Grant[] };
type Delivery = { body: Packet["body"]; grant: Grant; author: Device; issuer: Device };
type Actor = { instance: string; id: string };
type Handle = { device: Device; generation: string };
type Resize = (source: Uint8Array<ArrayBuffer>, edge: number) => Promise<Blob>;
export type EncryptedUpload = Parameters<NonNullable<UploadOptions["beforeBegin"]>>[0] & {
  dream: string;
  folder: string;
  vault: { item: string; revision: string; parent: string | null; device: string; digest: string };
};
type Host = {
  /** Trusted picker and uploader make independent decisions. The ciphertext
   * descriptor and target version never come from a guest. */
  authorizeUpload?: (descriptor: EncryptedUpload, resource: Resource, file: File) => Promise<void>;
  check: () => void;
  current: (local: boolean) => Promise<Handle | null>;
  operation: <T>(op: string, generation: string, args: unknown) => Promise<T>;
  resized: Resize;
  /** True on native Windows/Android hosts where custody handles isolated password modals directly. */
  nativePasswordPrompt?: boolean;
  /** Trusted host-level password modal for standalone Web (never exposed to guest workers). */
  passwordPrompt?: (mode: "create" | "unlock", resource: Resource) => Promise<Uint8Array | null>;
};
type PasswordSealedEnvelope = {
  format: "daydream.pwstorage/1";
  wrappedKey: Record<string, unknown>;
  nonceB64: string;
  ciphertextB64: string;
};
function bytesToBase64(bytes: Uint8Array) {
  let out = "";
  for (let n = 0; n < bytes.length; n += 8192)
    out += String.fromCharCode(...bytes.subarray(n, n + 8192));
  return btoa(out);
}
const invalid = () => Error("ENCRYPTED_OBJECT_MISMATCH");
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const fingerprint = async (value: Uint8Array<ArrayBuffer>) =>
  Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", value)), (v) =>
    v.toString(16).padStart(2, "0"),
  ).join("");
function fields(data: Resource, object: string, location: "cloud" | "local") {
  if (
    !data.encrypted ||
    data.access !== "owner" ||
    data.location !== location ||
    typeof object !== "string" ||
    !object.length ||
    new TextEncoder().encode(object).length > 256 ||
    (location === "cloud" && !uuid.test(object))
  )
    throw invalid();
}
const stringify = (value: unknown) => {
  const text = JSON.stringify(value);
  if (!text || new TextEncoder().encode(text).length > 24576) throw Error("RECORD_TOO_LARGE");
  return text;
};
export function storageHost(account: Actor, identity: RecordContext, host: Host) {
  let stopped = false;
  const check = () => {
    if (stopped) throw Error("CLOSED");
    host.check();
  };
  async function current(local: boolean) {
    check();
    const here = await host.current(local);
    check();
    if (!here) throw Error("MISSING_KEY");
    if (here.device.instanceId !== account.instance || here.device.userId !== account.id)
      throw invalid();
    return here;
  }
  async function device<T>(here: Handle, command: string, args: unknown): Promise<T> {
    check();
    try {
      const result = await host.operation<T>(command, here.generation, args);
      check();
      return result;
    } catch (e) {
      const reason = e instanceof Error ? e.message : String(e);
      if (
        [
          "INTEGRITY",
          "MISSING_KEY",
          "DEVICE_CHANGED",
          "NO_DEVICE",
          "EPHEMERAL_IDENTITY",
          "CLOSED",
          "PASSWORD_CANCELLED",
          "PASSWORD_LOCKED",
          "PASSWORD_WRAPPED_UNREADABLE",
        ].includes(reason)
      )
        throw Error(reason);
      throw Error(command === "storageOpen" ? "ENCRYPTED_OBJECT_UNREADABLE" : "DEVICE_UNAVAILABLE");
    }
  }
  function scope(
    resource: Resource,
    item: string,
    revision: string,
    parent: string | null,
    owner = account.id,
  ): Scope {
    if (!uuid.test(revision) || (parent && !uuid.test(parent))) throw invalid();
    return {
      instance: account.instance,
      owner,
      app: identity.dream,
      resource: resource.id,
      location: resource.location,
      kind: resource.kind,
      item,
      revision,
      parent,
      epoch: resource.location === "cloud" ? String(identity.epoch) : "local",
      file: null,
      checksum: null,
    };
  }
  function passwordScope(resource: Resource) {
    return {
      instanceId: account.instance,
      userId: account.id,
      dreamId: identity.dream,
      resourceId: resource.id,
      location: resource.location,
      keyVersion: 1,
    };
  }
  async function wrapPasswordPayload(here: Handle, resource: Resource, text: string) {
    if (resource.encryption !== "server_password_wrapped") return text;
    const pwScope = passwordScope(resource);
    const plainBytes = new TextEncoder().encode(text);
    try {
      if (host.nativePasswordPrompt) {
        const sealed = await device<PasswordSealedEnvelope>(here, "passwordSealPayloadPrompt", {
          deviceId: here.device.deviceId,
          location: resource.location,
          scope: pwScope,
          plaintextB64: bytesToBase64(plainBytes),
        });
        return JSON.stringify(sealed);
      }
      if (!host.passwordPrompt) throw Error("PASSWORD_PROMPT_REQUIRED");
      const secret = await host.passwordPrompt("create", resource);
      if (!secret || secret.length === 0) throw Error("PASSWORD_CANCELLED");
      try {
        const sealed = await device<PasswordSealedEnvelope>(here, "passwordSealPayload", {
          deviceId: here.device.deviceId,
          scope: pwScope,
          password: secret,
          plaintext: plainBytes,
        });
        return JSON.stringify(sealed);
      } finally {
        secret.fill(0);
      }
    } finally {
      plainBytes.fill(0);
    }
  }
  async function unwrapPasswordPayload(here: Handle, resource: Resource, text: string) {
    if (resource.encryption !== "server_password_wrapped") return text;
    let parsed: PasswordSealedEnvelope;
    try {
      parsed = JSON.parse(text) as PasswordSealedEnvelope;
    } catch {
      throw Error("ENCRYPTED_OBJECT_UNREADABLE");
    }
    if (!parsed || parsed.format !== "daydream.pwstorage/1")
      throw Error("ENCRYPTED_OBJECT_UNREADABLE");
    const pwScope = passwordScope(resource);
    if (host.nativePasswordPrompt) {
      const reply = await device<{ text: string }>(here, "passwordOpenPayloadPrompt", {
        deviceId: here.device.deviceId,
        location: resource.location,
        scope: pwScope,
        sealed: parsed,
      });
      return reply.text;
    }
    if (!host.passwordPrompt) throw Error("PASSWORD_PROMPT_REQUIRED");
    const secret = await host.passwordPrompt("unlock", resource);
    if (!secret || secret.length === 0) throw Error("PASSWORD_CANCELLED");
    try {
      const raw = await device<Uint8Array>(here, "passwordOpenPayload", {
        deviceId: here.device.deviceId,
        scope: pwScope,
        password: secret,
        sealed: parsed,
      });
      try {
        return new TextDecoder().decode(raw);
      } finally {
        if (
          raw instanceof Uint8Array ||
          (ArrayBuffer.isView(raw) && Object.prototype.toString.call(raw) === "[object Uint8Array]")
        )
          raw.fill(0);
      }
    } finally {
      secret.fill(0);
    }
  }
  async function seal(resource: Resource, object: string, value: unknown) {
    fields(resource, object, "local");
    const here = await current(true);
    const context = scope(resource, object, crypto.randomUUID(), null);
    const targets = [{ device: here.device, admission: here.device.deviceId }];
    const text = await wrapPasswordPayload(here, resource, stringify(value));
    return device<Packet>(here, "storageSeal", { context, targets, text });
  }
  async function open(resource: Resource, object: string, sealed: unknown) {
    fields(resource, object, "local");
    const here = await current(true);
    const packet = sealed as Packet;
    if (!packet?.body?.scope || !Array.isArray(packet.grants) || packet.grants.length !== 1)
      throw invalid();
    if (packet.body.author !== here.device.deviceId) throw Error("MISSING_KEY");
    const context = scope(resource, object, packet.body.scope.revision, null);
    const delivery = {
      body: packet.body,
      grant: packet.grants[0],
      issuer: here.device,
      author: here.device,
    };
    const outer = await device<string>(here, "storageOpen", { context, delivery });
    const text = await unwrapPasswordPayload(here, resource, outer);
    return JSON.parse(text) as unknown;
  }
  function cloud(session: Cloud) {
    const send = async <T>(
      resource: Resource,
      here: Handle,
      command: string,
      params: object,
      request?: string,
    ) => {
      check();
      const value = await session.request<T>(
        resource.id,
        { ...params, command, device: here.device.deviceId },
        request,
      );
      check();
      return value;
    };
    async function put(
      resource: Resource,
      item: string,
      value: unknown,
      parent: string | null = null,
    ) {
      fields(resource, item, "cloud");
      const here = await current(false);
      const context = scope(resource, item, crypto.randomUUID(), parent);
      const { targets } = await send<{ targets: Target[] }>(resource, here, "vaultPrepare", {
        item,
        parent,
      });
      let staged: { request: string; id: string } | undefined;
      try {
        let payload = value;
        if (resource.kind === "folder") {
          if (!(value instanceof File)) throw invalid();
          const packed = await packMedia(value, host.resized);
          const vault = {
            item,
            revision: context.revision,
            parent,
            device: here.device.deviceId,
            digest: identity.digest,
          };
          const channel = attachments({
            request: <T>(command: string, data: unknown) =>
              send<T>(
                resource,
                here,
                command,
                command === "fileBegin" ? { ...(data as object), vault } : (data as object),
              ),
          });
          const request = crypto.randomUUID();
          context.file = await channel.upload(packed.body, {
            name: "sealed.bin",
            request,
            beforeBegin: async (descriptor) => {
              check();
              await host.authorizeUpload?.(
                { ...descriptor, vault, dream: identity.dream, folder: resource.id },
                resource,
                value,
              );
              check();
            },
          });
          staged = { request, id: context.file };
          const hashes = [];
          for (let n = 0; n < packed.body.size; n += 524288)
            hashes.push(
              await fingerprint(
                new Uint8Array(await packed.body.slice(n, n + 524288).arrayBuffer()),
              ),
            );
          context.checksum = await fingerprint(new TextEncoder().encode(hashes.join("\n")));
          payload = JSON.parse(packed.describe(context.file));
        }
        const text = await wrapPasswordPayload(here, resource, stringify(payload));
        const packet = await device<Packet>(here, "storageSeal", {
          context,
          targets,
          text,
        });
        return await send<{ revision: string }>(resource, here, "vaultPut", { item, packet });
      } catch (error) {
        // Abort only an unpublished reservation. If the response was lost
        // after commit the server rejects abort and keeps the new revision.
        if (staged) await send(resource, here, "fileAbort", staged).catch(() => undefined);
        throw error;
      }
    }
    async function fetch(
      resource: Resource,
      item: string,
      here: Handle,
      revision?: string,
      ownerMember?: string,
    ) {
      fields(resource, item, "cloud");
      const params = { item, revision, ownerMember };
      const request = crypto.randomUUID();
      const { delivery, owner, counter } = await send<{
        delivery: Delivery;
        owner: string;
        counter: string;
      }>(resource, here, "vaultGet", params, request);
      if (!ownerMember && owner !== account.id) throw invalid();
      const saved = delivery.body.scope;
      const context = scope(resource, item, revision ?? saved.revision, saved.parent, owner);
      context.epoch = saved.epoch;
      if (resource.kind === "folder") {
        context.file = saved.file;
        context.checksum = saved.checksum;
      }
      return { params, request, delivery, context, counter };
    }
    async function get(resource: Resource, item: string, revision?: string, ownerMember?: string) {
      const here = await current(false);
      const { params, request, delivery, context } = await fetch(
        resource,
        item,
        here,
        revision,
        ownerMember,
      );
      const outer = await device<string>(here, "storageOpen", { context, delivery });
      const text = await unwrapPasswordPayload(here, resource, outer);
      if (resource.kind === "database")
        return { revision: context.revision, value: JSON.parse(text) as unknown };
      if (!context.file) throw invalid();
      const channel = attachments({
        request: async <T>(command: string, data: unknown) => {
          if (command !== "fileRead") throw invalid();
          const reply = await send<{ checksum: string }>(
            resource,
            here,
            "vaultGet",
            { ...params, part: (data as { part: number }).part },
            request,
          );
          if (reply.checksum !== context.checksum) throw invalid();
          return reply as T;
        },
      });
      const value = await openMedia(channel.stream(context.file), context.file, text, host.resized);
      check();
      return { revision: context.revision, value };
    }
    async function manage(
      resource: Resource,
      item: string,
      member: string,
      history: "future" | "current" | "history" | "revoke",
      options: { historyWindow?: readonly [number, number]; expectedRevision?: string } = {},
    ) {
      fields(resource, item, "cloud");
      const window = options.historyWindow;
      if (
        window !== undefined &&
        (history !== "history" ||
          !Array.isArray(window) ||
          window.length !== 2 ||
          !window.every(Number.isSafeInteger) ||
          window[0] < 0 ||
          window[0] >= window[1] ||
          window[1] > 253402300800000)
      )
        throw invalid();
      const restriction = window ? { historyWindow: [window[0], window[1]] } : {};
      const here = await current(false);
      const { context, delivery, counter } = await fetch(resource, item, here);
      if (options.expectedRevision !== undefined && context.revision !== options.expectedRevision)
        throw Error("ENCRYPTED_OBJECT_CHANGED");
      const targets = { counter, epoch: String(identity.epoch), member, history, ...restriction };
      const proof = await device<string>(here, "storageShare", { context, delivery, targets });
      return send<{ changed: boolean }>(resource, here, "vaultManage", {
        item,
        member,
        history,
        ...restriction,
        proof,
      });
    }
    async function share(resource: Resource, item: string, revision: string, member?: string) {
      const here = await current(false);
      const { delivery, context } = await fetch(resource, item, here, revision);
      const { targets } = await send<{ targets: Target[] }>(resource, here, "vaultTargets", {
        item,
        revision,
        member,
      });
      const grants = await device<Grant[]>(here, "storageShare", { context, delivery, targets });
      return send<{ shared: number }>(resource, here, "vaultRelease", {
        item,
        revision,
        member,
        grants,
      });
    }
    async function remove(resource: Resource, item: string, revision: string) {
      fields(resource, item, "cloud");
      return send<{ removed: boolean }>(resource, await current(false), "vaultDelete", {
        item,
        revision,
      });
    }
    return { put, get, manage, share, remove };
  }
  return {
    seal,
    open,
    cloud,
    dispose: () => {
      stopped = true;
    },
  };
}
