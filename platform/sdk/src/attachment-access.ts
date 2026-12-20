import type { Invocation } from "./program.js";

/** All recipients are dream-scoped member aliases. A ceiling is consulted
 * only when the linked record is live and the reader can still see it. */
export type AttachmentGrant = {
  revision: number;
  independent: string[];
  linked: string | null;
  ceiling: string[];
};
export type AttachmentPolicy = AttachmentGrant & { name: string };
const key = (id: unknown): id is string =>
  typeof id === "string" && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id);
const group = (ids: unknown): ids is string[] =>
  Array.isArray(ids) && ids.length <= 32 && ids.every(key) && new Set(ids).size === ids.length;
export function validateFileGrant(
  id: unknown,
  grant: Partial<Record<keyof AttachmentGrant, unknown>>,
): asserts grant is AttachmentGrant {
  if (
    !key(id) ||
    typeof grant.revision !== "number" ||
    !Number.isSafeInteger(grant.revision) ||
    grant.revision < 0 ||
    !group(grant.independent) ||
    !group(grant.ceiling) ||
    !(key(grant.linked) || (grant.linked === null && !grant.ceiling.length))
  )
    throw Error("INVALID_FILE_POLICY");
}
function invoke(resource: string, operation: Record<string, unknown>): Invocation {
  return { name: "records.request", version: 1, input: { resource, operation } };
}
export const attachmentAccess = {
  policy: (folder: string, id: string) => invoke(folder, { command: "filePolicy", id }),
  /** Replaces the whole policy. Requires an explicit owner gesture and
   * confirmation. Unlink by setting linked to null and ceiling to []. */
  replace(folder: string, id: string, grant: AttachmentGrant) {
    validateFileGrant(id, grant);
    const { revision, independent, linked, ceiling } = grant;
    return invoke(folder, {
      command: "fileShare",
      id,
      revision,
      independent: [...independent],
      linked,
      ceiling: [...ceiling],
    });
  },
  read: (
    folder: string,
    id: string,
    variant: "original" | "thumbnail" | "preview" = "original",
    part = 0,
  ) => invoke(folder, { command: "fileRead", id, variant, part }),
};
