import DOMPurify from "dompurify";
import type {
  ClipboardReference,
  ClipboardFormat as Format,
} from "../../../platform/sdk/src/clipboard";

export const maxBytes = 8388608;
export const lifetime = 120_000;
export const inlineBytes = 8192;
export function limit(format: Format, n: number) {
  if (!Number.isSafeInteger(n) || n < 0) throw Error("CLIPBOARD_UNAVAILABLE");
  return Math.min(n, format === "text" || format === "rich" ? inlineBytes : maxBytes);
}
export function checked(value: string | Blob, maximum: number) {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value).length : value.size;
  if (bytes > maximum) throw Error("CLIPBOARD_LIMIT");
  if (!bytes) throw Error("CLIPBOARD_EMPTY");
  return bytes;
}
export function textPart(raw: string, format: "text" | "rich", maximum: number) {
  checked(raw, maximum);
  const text =
    format === "text"
      ? raw
      : DOMPurify.sanitize(raw, {
          ALLOWED_TAGS: [
            "p",
            "br",
            "b",
            "i",
            "em",
            "strong",
            "u",
            "s",
            "ul",
            "ol",
            "li",
            "code",
            "pre",
            "blockquote",
            "sub",
            "sup",
          ],
          ALLOWED_ATTR: [],
          ALLOW_ARIA_ATTR: false,
          ALLOW_DATA_ATTR: false,
          RETURN_TRUSTED_TYPE: false,
        });
  checked(text, maximum);
  return text;
}
// Executed synchronously in the one explicit paste event. Do not enumerate
// text alternatives, device names, file paths or directory entries.
export function pasted(data: DataTransfer, format: Format, maximum: number): string | Blob {
  if (format === "text" || format === "rich") {
    return textPart(data.getData(format === "text" ? "text/plain" : "text/html"), format, maximum);
  }
  for (const item of Array.from(data.items)) {
    if (item.kind !== "file") continue;
    if (format === "image" && !["image/png", "image/jpeg", "image/webp"].includes(item.type))
      continue;
    if (format === "file" && item.type.startsWith("image/")) continue;
    const file = item.getAsFile();
    if (!file) continue;
    checked(file, maximum);
    return file.slice(0, file.size, file.type);
  }
  throw Error("CLIPBOARD_FORMAT_UNAVAILABLE");
}
type Slot = {
  format: "file" | "image";
  value: Blob;
  expires: number;
  timer: ReturnType<typeof setTimeout>;
};
export class References {
  private held = new Map<string, Slot>();
  hold(value: Blob, format: "file" | "image"): ClipboardReference {
    const bytes = checked(value, maxBytes);
    const used = Array.from(this.held.values()).reduce((total, s) => total + s.value.size, 0);
    if (this.held.size >= 16 || used + bytes > maxBytes) throw Error("CLIPBOARD_LIMIT");
    const handle = crypto.randomUUID();
    const expires = Date.now() + lifetime;
    const timer = setTimeout(() => this.release(handle), lifetime);
    this.held.set(handle, { format, value, expires, timer });
    return { format, handle, bytes, expires };
  }
  require(handle: unknown, format: Format) {
    const row = typeof handle === "string" && this.held.get(handle);
    if (!row || row.expires <= Date.now() || row.format !== format)
      throw Error("CLIPBOARD_HANDLE_EXPIRED");
    return row.value;
  }
  release(handle: unknown) {
    if (typeof handle !== "string") return;
    clearTimeout(this.held.get(handle)?.timer);
    this.held.delete(handle);
  }
  clear(format?: Format) {
    for (const [id, value] of this.held) if (!format || value.format === format) this.release(id);
  }
}
