import type { Invocation } from "./program.js";
export type ClipboardFormat = "text" | "rich" | "image" | "file";
export type ClipboardDeclaration = {
  layer: string;
  read: ClipboardFormat[];
  write: ClipboardFormat[];
};
export type ClipboardReference = {
  handle: string;
  bytes: number;
  expires: number;
  format: "image" | "file";
};
export function validClipboard(program: {
  clipboard?: ClipboardDeclaration[];
  layers: Record<string, { role: string }>;
}) {
  const rows = program.clipboard;
  if (rows === undefined) return true;
  const valid = (items: unknown) =>
    Array.isArray(items) &&
    items.length <= 4 &&
    new Set(items).size === items.length &&
    items.every((s) => ["text", "rich", "image", "file"].includes(s));
  return (
    Array.isArray(rows) &&
    rows.length <= 10 &&
    rows.every(
      (r) =>
        r &&
        Object.keys(r).every((k) => ["layer", "read", "write"].includes(k)) &&
        typeof r.layer === "string" &&
        program.layers[r.layer]?.role === "frontend" &&
        valid(r.read) &&
        valid(r.write) &&
        r.read.length + r.write.length > 0,
    ) &&
    new Set(rows.map((r) => r.layer)).size === rows.length
  );
}
function action(op: string, input: Record<string, unknown>): Invocation {
  return { name: `clipboard.${op}`, version: 1, input };
}
/** Each call uses one signed format and one foreground gesture. A reference is
 * never a file path, an upload permission, or a capability to read more data. */
export const clipboard = {
  status: (direction: "read" | "write", format: ClipboardFormat) =>
    action("status", { direction, format }),
  read: (format: ClipboardFormat) => action("read", { format }),
  write: (format: "text" | "rich", text: string) => action("write", { format, text }),
  copy: (format: "image" | "file", handle: string) => action("write", { format, handle }),
  upload: (format: "image" | "file", handle: string, resource: string) =>
    action("upload", { format, handle, resource }),
  release: (handle: string) => action("release", { handle }),
};
