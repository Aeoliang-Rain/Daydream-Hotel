import { encode, ensure, hash, product } from "./shared";

type Sealed = { iv: Uint8Array<ArrayBuffer>; ciphertext: ArrayBuffer };
const unavailable = "LOCAL_STORAGE_UNAVAILABLE";
const integrity = "OFFLINE_INTEGRITY";
const store = "sealed";
const keyStore = "device";
let opening: Promise<IDBDatabase> | undefined;

function database() {
  if (!opening) {
    opening = new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open("ddh-browser", 1);
      request.onupgradeneeded = () => {
        request.result.createObjectStore(store);
        request.result.createObjectStore(keyStore);
      };
      request.onblocked = request.onerror = () => reject(Error(unavailable));
      request.onsuccess = () => {
        const db = request.result;
        db.onversionchange = () => {
          db.close();
          opening = undefined;
        };
        resolve(db);
      };
    }).catch((e) => {
      opening = undefined;
      throw e;
    });
  }
  return opening;
}

async function transact<T>(
  table: string,
  mode: IDBTransactionMode,
  run: (store: IDBObjectStore, done: (result: T) => void) => void,
) {
  const db = await database();
  return new Promise<T>((resolve, reject) => {
    const transaction = db.transaction(table, mode);
    let result: T;
    transaction.oncomplete = () => resolve(result);
    transaction.onabort = transaction.onerror = () =>
      reject(Error(transaction.error?.name === "QuotaExceededError" ? "LOCAL_QUOTA" : unavailable));
    try {
      run(transaction.objectStore(table), (value) => {
        result = value;
      });
    } catch (e) {
      transaction.abort();
      reject(e);
    }
  });
}

async function material(scope: string): Promise<CryptoKey> {
  const key = await transact<CryptoKey | undefined>(keyStore, "readonly", (store, done) => {
    const request = store.get(scope);
    request.onsuccess = () => done(request.result);
  });
  if (key) return key;
  const fresh = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  // A read-write transaction is exclusive across tabs. Never replace another
  // tab's key after it has already encrypted the account's first record.
  return transact<CryptoKey>(keyStore, "readwrite", (store, done) => {
    const request = store.get(scope);
    request.onsuccess = () => {
      if (!request.result) store.add(fresh, scope);
      done(request.result ?? fresh);
    };
  });
}

export class Vault {
  private key?: Promise<CryptoKey>;
  private constructor(
    private readonly scope: string,
    private readonly valid: () => boolean,
    private readonly volatile?: Map<string, unknown>,
  ) {}
  static temporary(valid: () => boolean) {
    return new Vault(crypto.randomUUID(), valid, new Map());
  }
  get persistent() {
    return !this.volatile;
  }
  close() {
    this.volatile?.clear();
    this.key = undefined;
  }
  static async open(instance: string, user: string, valid = () => true) {
    const scope = await hash(encode(["ddh.browser", product, instance, user]));
    return new Vault(scope, valid);
  }
  static async site() {
    return Vault.open("site", location.origin);
  }
  private secret() {
    this.key ??= material(this.scope);
    return this.key;
  }
  private async name(key: string) {
    return hash(encode([this.scope, key]));
  }
  private check() {
    ensure(this.valid(), "ACCOUNT_CHANGED");
  }
  async get<T>(key: string): Promise<T | undefined> {
    this.check();
    const name = await this.name(key);
    if (this.volatile) return structuredClone(this.volatile.get(name)) as T | undefined;
    const row = await transact<Sealed | undefined>(store, "readonly", (table, done) => {
      const request = table.get(name);
      request.onsuccess = () => done(request.result);
    });
    if (row === undefined) return;
    const secret = await this.secret();
    try {
      const bytes = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: row.iv, additionalData: encode([this.scope, key]) },
        secret,
        row.ciphertext,
      );
      const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as T;
      this.check();
      return value;
    } catch {
      this.check();
      throw Error(integrity);
    }
  }
  async put(key: string, value: unknown, check: () => void = () => {}) {
    this.check();
    const name = await this.name(key);
    if (this.volatile) {
      this.check();
      check();
      ensure(this.volatile.has(name) || this.volatile.size < 128, "LOCAL_QUOTA");
      let used = encode(value).length;
      for (const [id, record] of this.volatile) if (id !== name) used += encode(record).length;
      ensure(used <= 24 * 1024 * 1024, "LOCAL_QUOTA");
      this.volatile.set(name, structuredClone(value));
      return;
    }
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const secret = await this.secret();
    const bytes = encode(value);
    ensure(bytes.length <= 24 * 1024 * 1024, "LOCAL_QUOTA");
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: encode([this.scope, key]) },
      secret,
      bytes,
    );
    await transact<void>(store, "readwrite", (table, done) => {
      this.check();
      check();
      table.put({ iv, ciphertext }, name);
      done();
    });
  }
  async remove(key: string) {
    const name = await this.name(key);
    if (this.volatile) {
      this.check();
      this.volatile.delete(name);
      return;
    }
    return transact<void>(store, "readwrite", (table, done) => {
      this.check();
      table.delete(name);
      done();
    });
  }
  async exclusive<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const id = await this.name(key);
    ensure(navigator.locks, unavailable);
    return navigator.locks.request(`ddh:browser:${id}`, async () => {
      this.check();
      return fn();
    });
  }
  async update<T>(
    key: string,
    mutate: (prior: T | undefined) => T | undefined,
    check?: () => void,
  ) {
    return this.exclusive(key, async () => {
      const prior = await this.get<T>(key);
      const next = mutate(prior);
      if (next === undefined) {
        check?.();
        await this.remove(key);
      } else await this.put(key, next, check);
      return next;
    });
  }
}
