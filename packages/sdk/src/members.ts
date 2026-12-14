import type { MemberSummary } from "@daydream/contracts";
import { DaydreamError } from "./errors.js";
import { tryNormalizeFileUrl } from "./file-url.js";
import { rpc } from "./runtime.js";

function normalizeMember(member: MemberSummary): MemberSummary {
  const avatarUrl = typeof member.avatarUrl === "string" ? member.avatarUrl : null;
  return {
    ...member,
    avatarUrl: tryNormalizeFileUrl(avatarUrl),
  };
}

/** Active member directory helpers. */
export const members = {
  /** Lists active members with safely normalized avatar URLs. */
  async list(): Promise<MemberSummary[]> {
    const response = await rpc<unknown>("members.list", {});
    if (!Array.isArray(response)) {
      throw new DaydreamError("VALIDATION_FAILED", "Invalid members response");
    }
    return response.map((item) => {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        throw new DaydreamError("VALIDATION_FAILED", "Invalid member entry");
      }
      return normalizeMember(item as MemberSummary);
    });
  },
};
