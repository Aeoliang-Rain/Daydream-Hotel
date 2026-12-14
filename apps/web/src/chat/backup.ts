import type {
  ChatWireMessageRecord as Message,
  ChatCleartextPayload as Plain,
} from "@daydream/contracts";
import { z } from "zod";
import { type Bytes, aes, b64, bytes, check, hash, jcs, payload, random, utf } from "./crypto";

type Owner = { instanceId: string; userId: string };
export type Manifest = { archiveId: string; ciphertext: string };
export type Part = { part: number; ciphertext: string };
type Entry = [string, Plain];
const size = 4;
const invalid = "备份分片缺失或校验失败，请选择完整的备份";
const index = z
  .object({
    version: z.literal(1),
    total: z.number().int().positive().max(100),
    hashes: z
      .array(z.string().regex(/^[a-f0-9]{64}$/))
      .min(1)
      .max(25),
  })
  .strict();
const entries = z.array(z.tuple([z.string().uuid(), payload]));
const binding = (owner: Owner, id: string, part: number) =>
  utf(jcs(["chat-backup", 1, owner.instanceId, owner.userId, id, part]));

async function derive(passphrase: string, salt: Bytes) {
  check(passphrase.length >= 12, "恢复口令至少 12 位");
  const raw = utf(passphrase);
  try {
    const key = await crypto.subtle.importKey("raw", raw, "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations: 600000, hash: "SHA-256" },
      key,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    raw.fill(0);
  }
}
async function encrypt(key: CryptoKey, aad: Bytes, value: unknown, salt = new Uint8Array()) {
  const iv = random(12);
  const clear = utf(jcs(value));
  try {
    const body = await aes("encrypt", key, iv, clear, aad);
    const data = new Uint8Array(salt.length + 12 + body.length);
    data.set(salt);
    data.set(iv, salt.length);
    data.set(body, salt.length + 12);
    return b64(data);
  } finally {
    clear.fill(0);
  }
}
async function decrypt(key: CryptoKey, aad: Bytes, data: Bytes): Promise<unknown> {
  const clear = await aes("decrypt", key, data.slice(0, 12), data.slice(12), aad);
  try {
    return JSON.parse(new TextDecoder("utf8", { fatal: true }).decode(clear));
  } finally {
    clear.fill(0);
  }
}
export async function archive(owner: Owner, pass: string, views: Entry[]) {
  check(views.length > 0 && views.length <= 100, "没有可备份的消息");
  const archiveId = crypto.randomUUID();
  const salt = random(16);
  const key = await derive(pass, salt);
  const parts: Part[] = [];
  for (let i = 0; i < views.length; i += size) {
    const part = parts.length + 1;
    parts.push({
      part,
      ciphertext: await encrypt(key, binding(owner, archiveId, part), views.slice(i, i + size)),
    });
  }
  const manifest = {
    version: 1,
    total: views.length,
    hashes: parts.map((p) => hash(bytes(p.ciphertext))),
  };
  const ciphertext = await encrypt(key, binding(owner, archiveId, 0), manifest, salt);
  return { header: { archiveId, ciphertext }, parts };
}

// The server returns published manifests in descending publication order. A bad
// tag cannot distinguish a different password from damage to the newest backup.
export async function restore(
  owner: Owner,
  pass: string,
  headers: Manifest[],
  fetchParts: (id: string) => Promise<Part[]>,
): Promise<Entry[]> {
  const header = headers[0];
  check(header, "未找到指定的已完成备份");
  check(pass.length >= 12, "恢复口令至少 12 位");
  const { archiveId, ciphertext } = header;
  let key: CryptoKey;
  let manifest: z.infer<typeof index>;
  try {
    const data = bytes(ciphertext);
    key = await derive(pass, data.slice(0, 16));
    manifest = index.parse(await decrypt(key, binding(owner, archiveId, 0), data.slice(16)));
  } catch {
    throw new Error("恢复口令错误或备份清单损坏。已停止恢复，请核对口令或手动选择其他批次。");
  }
  const parts = await fetchParts(archiveId);
  try {
    const { total, hashes } = manifest;
    check(parts.length === hashes.length && hashes.length === Math.ceil(total / size));
    const recovered = new Map<string, Plain>();
    for (const [offset, expected] of hashes.entries()) {
      const part = parts[offset];
      check(part && part.part === offset + 1);
      const data = bytes(part.ciphertext);
      check(hash(data) === expected);
      const page = entries.parse(await decrypt(key, binding(owner, archiveId, part.part), data));
      check(page.length === Math.min(size, total - offset * size));
      for (const [id, value] of page) recovered.set(id, value);
    }
    check(recovered.size === total);
    return [...recovered];
  } catch {
    throw new Error(invalid);
  }
}

export type HistoryRecord =
  | Message
  | {
      instanceId: string;
      messageId: string;
      lifecycleState: "not_retained";
    };
const incomplete = "无法核实全部备份消息的状态，已停止恢复，请重试";

export function reconcileArchive(instance: string, entries: Entry[], records: HistoryRecord[]) {
  check(records.length === entries.length, incomplete);
  const active: Entry[] = [];
  const removed: string[] = [];
  const counts = { recalled: 0, admin_deleted: 0, not_retained: 0 };
  for (const [n, entry] of entries.entries()) {
    const [id, clear] = entry;
    const m = records[n];
    check(m && m.instanceId === instance && m.messageId === id, incomplete);
    const state = m.lifecycleState;
    if (state === "recalled" || state === "admin_deleted" || state === "not_retained") {
      counts[state]++;
      removed.push(id);
      continue;
    }
    const media = clear.kind === "text" ? (clear.attachments?.map((a) => a.mediaId) ?? []) : [];
    check(
      state === "active" &&
        m.envelopeKind === clear.kind &&
        m.cardLocalAppUuid === (clear.kind === "share_card" ? clear.localAppUuid : null) &&
        jcs(m.mediaItems.map((a) => a.mediaId)) === jcs(media) &&
        m.signatureBase64 &&
        m.ivBase64 &&
        m.paddedCiphertextBase64 &&
        hash(bytes(m.paddedCiphertextBase64)) === m.ciphertextSha256,
      incomplete,
    );
    active.push(entry);
  }
  return { active, removed, counts };
}
