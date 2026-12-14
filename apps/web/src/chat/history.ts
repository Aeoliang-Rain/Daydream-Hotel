import type {
  SealedEpochSenderKeyEnvelope as Envelope,
  ChatCleartextPayload as Plain,
} from "@daydream/contracts";
import { clearChatMedia } from "@daydream/sdk/host";
import {
  type Anchor,
  type Bytes,
  type Device,
  type Identity,
  Ratchet,
  aes,
  b64,
  bytes,
  check,
  genesis,
  jcs,
  random,
  unseal,
  utf,
} from "./crypto";

type Wrapped = { iv: Bytes; body: Bytes };
type StoredChain = { chain: Bytes; step: number; skipped: [number, Bytes][] };
type State = {
  identity: Identity;
  maxId: number;
  epoch: string;
  chains: Record<string, StoredChain>;
  cursor: string;
  pending?: { id: string; body: string; view: Wrapped };
};
const db = new Promise<IDBDatabase>((resolve, reject) => {
  const open = indexedDB.open("daydream-chat", 1);
  open.onupgradeneeded = () => open.result.createObjectStore("keys");
  open.onsuccess = () => resolve(open.result);
  open.onerror = () => reject(open.error);
});
async function access<T>(run: (s: IDBObjectStore, accept: (v: T) => void) => void) {
  const database = await db;
  return new Promise<T>((resolve, reject) => {
    let value: T;
    const tx = database.transaction("keys", "readwrite", { durability: "strict" });
    tx.oncomplete = () => resolve(value);
    tx.onabort = () => reject(tx.error ?? new Error("本地存储事务已中断，请重试"));
    try {
      run(tx.objectStore("keys"), (v) => {
        value = v;
      });
    } catch (error) {
      tx.abort();
      reject(error);
    }
  });
}
function get<T>(key: string) {
  return access<T | undefined>((s, accept) => {
    const read = s.get(key);
    read.onsuccess = () => {
      accept(read.result);
    };
  });
}
const put = (key: string, value: unknown) =>
  access((s) => {
    s.put(value, key);
  });
const erase = (prefix: string) =>
  access((s) => {
    s.delete(IDBKeyRange.bound(prefix, `${prefix}\uffff`));
  });
export const placeholder = "受前向保密保护的历史加密消息（未开启加密备份）";
let generation = 0;
export async function resetHistory() {
  generation++;
  clearChatMedia();
  await erase("session:");
}

export class History {
  private prefix: string;
  private binding: string;
  private local = generation;
  private key?: CryptoKey;
  private deviceKey?: CryptoKey;
  private async cryptKey(name: string) {
    const id = this.prefix + name;
    const stored = await get<CryptoKey>(id);
    if (stored) return stored;
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
    this.valid();
    await put(id, key);
    return key;
  }
  private async protect(id: string, plain: Bytes): Promise<Wrapped> {
    const key = this.deviceKey;
    check(key);
    const iv = random(12);
    return { iv, body: await aes("encrypt", key, iv, plain, utf(this.prefix + id)) };
  }
  private async reveal(id: string, wrapped: Wrapped) {
    const key = this.deviceKey;
    check(key);
    const data = await aes("decrypt", key, wrapped.iv, wrapped.body, utf(this.prefix + id));
    this.valid();
    return data;
  }
  state!: State;
  anchor: Anchor = genesis();
  constructor(
    public instance: string,
    public user: string,
    tag: string,
  ) {
    this.binding = jcs([instance, user]);
    this.prefix = `session:${this.binding}:${tag}:`;
  }
  valid() {
    check(this.local === generation, "CONNECTION_CHANGED");
  }
  async load() {
    this.valid();
    if ((await get<string>("current")) !== this.prefix) {
      await erase("session:");
      await put("current", this.prefix);
    }
    this.anchor = (await get<Anchor>(`anchor:${this.binding}`)) ?? genesis();
    this.deviceKey = await this.cryptKey("device-key");
    this.key = await this.cryptKey("view:key");
    const wrapped = await get<Wrapped>(`${this.prefix}state`);
    if (wrapped) {
      const data = await this.reveal("state", wrapped);
      try {
        const state: State = JSON.parse(new TextDecoder().decode(data), (_, v) =>
          v && typeof v === "object" && typeof v.bytes === "string" ? bytes(v.bytes) : v,
        );
        this.state = state;
      } finally {
        data.fill(0);
      }
    }
    this.valid();
    return this.state;
  }
  async saveAnchor(anchor: Anchor) {
    this.valid();
    check(BigInt(anchor.seq) >= BigInt(this.anchor.seq));
    await put(`anchor:${this.binding}`, anchor);
    this.anchor = anchor;
  }
  async save() {
    await this.persist(this.state);
  }
  // Crypto awaits happen before opening the transaction. Web Locks serialize writers
  // across tabs. A failed transaction leaves the previous state and OPK intact.
  private async persist(
    next: State,
    prekey?: { key: string; value: Wrapped },
    view?: [string, Wrapped],
  ) {
    this.valid();
    const data = utf(
      JSON.stringify(next, (_, v) => (v instanceof Uint8Array ? { bytes: b64(v) } : v)),
    );
    try {
      const wrapped = await this.protect("state", data);
      this.valid();
      await access((store) => {
        const write = () => {
          store.put(wrapped, `${this.prefix}state`);
          if (view) store.put(view[1], `${this.prefix}view:${view[0]}`);
          if (prekey) store.delete(prekey.key);
        };
        if (!prekey) return write();
        const read = store.get(prekey.key);
        read.onsuccess = () => {
          const current: Wrapped | undefined = read.result;
          if (
            !current ||
            indexedDB.cmp(current.iv, prekey.value.iv) ||
            indexedDB.cmp(current.body, prekey.value.body)
          ) {
            store.transaction.abort();
            return;
          }
          write();
        };
      });
      this.state = next;
    } finally {
      data.fill(0);
    }
  }
  async storeSecrets(pairs: [number, Bytes][]) {
    this.valid();
    try {
      const values = await Promise.all(
        pairs.map(async ([n, k]) => [n, await this.protect(`opk:${n}`, k)] as const),
      );
      this.valid();
      await access((s) => {
        for (const [n, k] of values) s.put(k, `${this.prefix}opk:${n}`);
      });
    } finally {
      for (const [, key] of pairs) key.fill(0);
    }
  }
  async receive(e: Envelope, sender: Device, roster: string) {
    this.valid();
    const { epoch, identity, chains } = this.state;
    const device = sender.deviceId;
    if (chains[device]) return;
    const name = `opk:${e.recipientPreKeyId}`;
    const key = this.prefix + name;
    const value = await get<Wrapped>(key);
    if (!value) return;
    const chain = await unseal(e, sender, identity.device, epoch, roster, () =>
      this.reveal(name, value),
    );
    check(chain);
    try {
      await this.persist(
        {
          ...this.state,
          chains: { ...chains, [device]: { chain: chain.chain, step: chain.step, skipped: [] } },
        },
        { key, value },
      );
    } catch (error) {
      chain.destroy();
      throw error;
    }
  }
  async switchEpoch(epoch: string) {
    if (this.state.epoch === epoch) return;
    check(BigInt(epoch) > BigInt(this.state.epoch), "EPOCH_STALE");
    const previous = this.state.chains;
    await this.persist({ ...this.state, epoch, chains: {} });
    for (const saved of Object.values(previous)) {
      saved.chain.fill(0);
      for (const [, key] of saved.skipped) key.fill(0);
    }
  }
  chain(device: string) {
    const saved = this.state.chains[device];
    if (!saved) return;
    const r = new Ratchet(saved.chain, saved.step);
    for (const [step, k] of saved.skipped) r.skipped.set(step, k);
    return r;
  }
  async advance(device: string, r: Ratchet, view?: [string, Wrapped]) {
    const next = { chain: r.chain, step: r.step, skipped: [...r.skipped] as [number, Bytes][] };
    await this.persist(
      {
        ...this.state,
        chains: { ...this.state.chains, [device]: next },
      },
      undefined,
      view,
    );
  }
  async wrap(id: string, clear: Plain) {
    const iv = random(12);
    const key = this.key;
    check(key);
    const plain = utf(jcs(clear));
    try {
      return { iv, body: await aes("encrypt", key, iv, plain, utf(id)) };
    } finally {
      plain.fill(0);
    }
  }
  async read(id: string) {
    const saved = await get<Wrapped>(`${this.prefix}view:${id}`);
    const key = this.key;
    if (!saved || !key) return;
    const b = await aes("decrypt", key, saved.iv, saved.body, utf(id));
    try {
      this.valid();
      return JSON.parse(new TextDecoder().decode(b)) as Plain;
    } finally {
      b.fill(0);
    }
  }
  async cache(id: string, original: Wrapped, from?: string) {
    let wrapped = original;
    if (from) {
      const key = this.key;
      check(key);
      const data = await aes("decrypt", key, wrapped.iv, wrapped.body, utf(from));
      try {
        const iv = random(12);
        wrapped = { iv, body: await aes("encrypt", key, iv, data, utf(id)) };
      } finally {
        data.fill(0);
      }
    }
    this.valid();
    await put(`${this.prefix}view:${id}`, wrapped);
  }
  async cacheArchive(views: [string, Plain][], removed: string[], validate: () => void) {
    const wrapped = await Promise.all(
      views.map(async ([id, plain]) => [id, await this.wrap(id, plain)] as const),
    );
    this.valid();
    validate();
    await access((store) => {
      for (const id of removed) store.delete(`${this.prefix}view:${id}`);
      for (const [id, value] of wrapped) store.put(value, `${this.prefix}view:${id}`);
    });
    for (const id of removed) clearChatMedia(id);
  }
  async forget(id: string) {
    clearChatMedia(id);
    await erase(`${this.prefix}view:${id}`);
  }
  async recalibrate() {
    this.key = undefined;
    clearChatMedia();
    this.state.pending = undefined;
    for (const chain of Object.values(this.state.chains)) {
      for (const [, key] of chain.skipped) key.fill(0);
      chain.skipped = [];
    }
    await this.save();
    await erase(`${this.prefix}view:`);
    await this.load();
  }
  dispose() {
    this.deviceKey = undefined;
    this.key = undefined;
    if (!this.state) return;
    this.state.identity.dh.fill(0);
    this.state.identity.sign.fill(0);
    for (const chain of Object.values(this.state.chains)) {
      chain.chain.fill(0);
      for (const [, k] of chain.skipped) k.fill(0);
    }
    clearChatMedia();
  }
}
