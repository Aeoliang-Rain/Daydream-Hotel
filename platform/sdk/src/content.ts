import type { Invocation } from "./program.js";

/** Only public creator-managed content. The host, not the guest, supplies
 * the verified dream identity and checks the content.read declaration. */
export interface PublishedRecord {
  id: string;
  data: Record<string, string | number | boolean | null>;
  files: string[];
}
export type PublishedPage = {
  schema: number;
  revision: number;
  records: PublishedRecord[];
  next: number | null;
};
export type PublishedPart = {
  name: string;
  mime: string;
  content: string;
  sha256: string;
  fileSha256: string;
  bytes: number;
  offset: number;
  next: number | null;
};
export type ContentRequest =
  | { type: "list"; offset: number }
  | { type: "part"; asset: string; offset: number; thumbnail?: boolean };

/** Return one of these invocations from Dream.interact and handle the
 * PublishedPage, PublishedPart or { error } in Dream.receive. Continue with
 * the returned next offset. Each part is base64 with its own SHA-256. */
export const publishedContent = {
  list(offset = 0): Invocation {
    return { name: "content.request", version: 1, input: { type: "list", offset } };
  },
  part(asset: string, offset = 0, thumbnail = false): Invocation {
    return {
      name: "content.request",
      version: 1,
      input: { type: "part", asset, offset, thumbnail },
    };
  },
};
