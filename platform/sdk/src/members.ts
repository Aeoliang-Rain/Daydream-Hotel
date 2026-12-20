import type { Invocation } from "./program.js";

export type MemberDeclaration = { layer: string; directory: boolean; select: boolean };
export type DreamMember = {
  member: string;
  nickname?: string;
  avatar?: "whale" | "moon" | "train" | "star";
};
export type MemberPage = { items: DreamMember[]; next: string | null };
export function validMembers(program: {
  members?: MemberDeclaration[];
  layers: Record<string, { role: string }>;
}) {
  const rows = program.members;
  return (
    rows === undefined ||
    (Array.isArray(rows) &&
      rows.length <= 10 &&
      rows.every(
        (r) =>
          r &&
          typeof r.layer === "string" &&
          program.layers[r.layer]?.role === "frontend" &&
          Object.keys(r).every((k) => ["layer", "select", "directory"].includes(k)) &&
          typeof r.directory === "boolean" &&
          typeof r.select === "boolean" &&
          (r.directory || r.select),
      ) &&
      new Set(rows.map((r) => r.layer)).size === rows.length)
  );
}
/** Only app-scoped aliases cross the guest boundary. A pick requires an
 * interactive host and returns one chosen alias or null on cancellation.
 * Picking is not joining, sending an invitation or authorizing access. */
export const dreamMembers = {
  me: (): Invocation => ({ name: "members.me", version: 1, input: {} }),
  list: (after?: string): Invocation => ({
    name: "members.list",
    version: 1,
    input: after ? { after } : {},
  }),
  pick: (): Invocation => ({ name: "members.pick", version: 1, input: {} }),
};
