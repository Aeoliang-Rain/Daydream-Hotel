// @vitest-environment node
import { describe, expect, it } from "vitest";
import keepsake from "../../../../platform/fixtures/programs/keepsake/dream.json";
import keepsakeLock from "../../../../platform/fixtures/programs/keepsake/dream.lock.json";
import notes from "../../../../platform/fixtures/programs/notes/dream.json";
import notesLock from "../../../../platform/fixtures/programs/notes/dream.lock.json";
import { type Bundle, Downloads, capabilities, fresh } from "./offline";
import { type Profile, base64url, now, utf8 } from "./shared";
import type { Vault } from "./vault";

const day = 86400;

async function installed(kind: "notes" | "keepsake" = "keepsake") {
  const [sample, lock] = kind === "notes" ? [notes, notesLock] : [keepsake, keepsakeLock];
  // Only the storage adapter is in memory. Downloads still verifies the actual
  // test package, detached signature and account-specific terms at each open.
  const records = new Map<string, unknown>();
  const storage = {
    async get<T>(key: string) {
      return structuredClone(records.get(key)) as T | undefined;
    },
    async put(key: string, value: unknown, guard?: () => void) {
      guard?.();
      records.set(key, structuredClone(value));
    },
    async remove(key: string) {
      records.delete(key);
    },
    async exclusive<T>(_key: string, write: () => Promise<T>) {
      return write();
    },
  };
  const account = { instance: crypto.randomUUID(), id: crypto.randomUUID() } as Profile;
  const downloads = new Downloads(storage as unknown as Vault, account);
  const dream = crypto.randomUUID();
  const digest = lock.packageManifestDigest;
  const request = { dream, digest, version: sample.version, hostSdkVersion: sample.sdkVersion };
  const revision = "a".repeat(40);
  const source = "https://example.test/keepsake";
  const keys = (await crypto.subtle.generateKey("Ed25519", false, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const message = ["ddh-program-v1", account.instance, dream, revision, source, digest].join("\n");
  const signed = await crypto.subtle.sign("Ed25519", keys.privateKey, utf8.encode(message));
  const issue = "f".repeat(64);
  const at = now();
  const offline = {
    issue,
    revision: 0,
    verifiedAt: at,
    validUntil: at + 7 * day,
    proof: {
      revision,
      source,
      key: base64url(new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey))),
      signature: base64url(new Uint8Array(signed)),
    },
    agreement: {
      account: account.id,
      snapshot: { instance: account.instance, scope: `${dream}@${digest}`, digest: issue },
      state: { accepted: true },
    },
  };
  const reply = { state: "CURRENT", epoch: 1, target: digest, offline };
  const download = () =>
    downloads.download({ ...request, download: true }, { ...reply, result: sample }, () => {});
  expect(await download()).toMatchObject({ installed: true, validUntil: at + 7 * day });
  const check = (lease: unknown) => downloads.checked(request, { ...reply, offline: lease });
  const read = () => storage.get<Bundle>(`package:${dream}`);
  return { at, check, download, read, offline, downloads, records, dream };
}

describe("browser offline validation", () => {
  it("keeps journal permission separate from additional local objects in the catalog", async () => {
    for (const kind of ["notes", "keepsake"] as const) {
      const { dream, downloads } = await installed(kind);
      const [row] = await downloads.catalog({ ids: [dream] });
      expect(row?.manifest.localObjects).toBe(kind === "keepsake");
      expect(capabilities((await downloads.read(dream)).result)).toContain("localState");
    }
  });

  it("keeps a shorter lease when an older check or download arrives in the same second", async () => {
    const { at, check, download, read, offline, downloads, dream } = await installed();
    const limited = { issue: offline.issue, verifiedAt: at, revision: 1, validUntil: at + day };
    await check(limited);
    await check(offline);
    expect((await read())?.offline).toMatchObject(limited);
    await expect(download()).rejects.toThrow("OFFLINE_EXPIRED");
    const current = await downloads.read(dream);
    expect(current.offline).toMatchObject(limited);
    expect(fresh(current, limited.validUntil - 1)).toBeUndefined();
    expect(() => fresh(current, limited.validUntil)).toThrow("OFFLINE_EXPIRED");
  });

  it("rejects a clock regression but allows a fresh check on the current policy", async () => {
    const { at, check, offline, read } = await installed();
    await check({ ...offline, verifiedAt: at - 1, validUntil: at + 90 * day });
    expect((await read())?.offline.validUntil).toBe(at + 7 * day);
    await check({ ...offline, verifiedAt: at + 1, validUntil: at + 7 * day + 1 });
    expect((await read())?.offline.validUntil).toBe(at + 7 * day + 1);
  });

  it("invalidates a malformed policy and its cloud cache without erasing a local draft", async () => {
    const { check, offline, records, dream, read } = await installed();
    records.set(`snapshot:${dream}`, { rows: [] });
    records.set(`draft:${dream}`, "local note");
    expect(await check({ ...offline, revision: -1 })).toBe(false);
    expect(await read()).toBeUndefined();
    expect(records.has(`snapshot:${dream}`)).toBe(false);
    expect(records.get(`draft:${dream}`)).toBe("local note");
  });
});
