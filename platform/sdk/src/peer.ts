/** An explicitly public view may accept typed AI page opens. It has no
 * bridge to any local module, even if a separate read-only grant exists. */
export function publicPages(p: import("./program.js").Program) {
  const main = p.defaultFrontend && p.layers[p.defaultFrontend];
  const layers = Object.values(p.layers);
  return (
    !!main &&
    main.role === "frontend" &&
    main.kind === "js" &&
    layers.length <= 2 &&
    layers.every(
      (l) =>
        (l === main || l.role === "local") &&
        !l.allow?.length &&
        !l.secure?.length &&
        !l.imports?.length &&
        !l.services?.length &&
        !Object.keys(l.requires).length,
    ) &&
    !p.requirements.required.length &&
    !p.requirements.optional.length &&
    !p.requirements.localState &&
    !p.dataMigrations?.length &&
    !p.resources.length &&
    !p.connections?.length &&
    !p.capture?.length &&
    !p.location?.length &&
    !p.members?.length &&
    !p.clipboard?.length &&
    !p.notifications?.length &&
    p.actions.some((a) => a.permission === "navigate") &&
    p.actions.every(
      (a) =>
        a.audience?.length === 1 &&
        a.audience[0] === "ai" &&
        !a.cloud &&
        a.risk === "low" &&
        a.sideEffect === "none" &&
        ((a.permission === "navigate" &&
          p.defaultFrontend === a.layer &&
          !Object.keys(a.output).length) ||
          (a.permission === "compute" && p.layers[a.layer]?.role === "local")),
    )
  );
}
/** Keep compiler and host checks aligned with the hotel's protocol-5 rules. */
export function validPeerManifest(p: import("./program.js").Program) {
  for (const layer of Object.values(p.layers)) {
    const names = layer.imports;
    if (names === undefined) continue;
    if (
      !Array.isArray(names) ||
      names.length > 16 ||
      new Set(names).size !== names.length ||
      (names.length > 0 && layer.role !== "frontend")
    )
      return false;
    if (
      names.some(
        (n) =>
          typeof n !== "string" ||
          n.length > 64 ||
          n.startsWith("dream.") ||
          n
            .split(".")
            .some(
              (part) =>
                !/^[a-zA-Z][a-zA-Z0-9_-]*$/.test(part) ||
                part === "constructor" ||
                part === "prototype",
            ),
      )
    )
      return false;
  }
  const pages =
    p.actions.some((a) => a.permission === "navigate" && a.audience[0] === "ai") && publicPages(p);
  return p.actions.every((a) => {
    if (a.name.startsWith("dream.")) return false;
    if (a.permission !== "navigate") return true;
    const layer = p.layers[a.layer];
    return (
      layer?.role === "frontend" &&
      p.defaultFrontend === a.layer &&
      a.audience.length === 1 &&
      (a.audience[0] === "dream" || pages) &&
      a.risk === "low" &&
      a.sideEffect === "none" &&
      !layer.allow?.length &&
      !layer.secure?.length &&
      !layer.imports?.length &&
      !Object.keys(layer.requires).length &&
      (a.audience[0] === "dream" || !p.resources.length) &&
      !p.connections?.length &&
      !p.capture?.length &&
      !p.members?.length &&
      !p.location?.length &&
      !p.clipboard?.length &&
      !p.notifications?.length
    );
  });
}
import type { Action, Invocation } from "./program.js";

export type PeerSpec = Pick<
  Action,
  "name" | "layer" | "version" | "input" | "output" | "permission" | "timeoutMs"
> & { kind: "invoke" | "route" };
export type Peer = { id: string; target: string; preferred: boolean; spec: PeerSpec };
export type Visit = {
  source: string;
  name: string;
  version: number;
  input: Record<string, unknown>;
};
export type VisitReply = { state: unknown; value: Record<string, unknown> };

/** Low-level operation descriptors. Submit business intent from interact().
 * The local module chooses an operation. The hotel backend verifies grants.
 * The guest receives no client credential or direct target channel. */
export const peers = {
  discover(filter: { name?: string; target?: string } = {}): Invocation {
    return { name: "dream.discover", version: 1, input: { ...filter } };
  },
  /** Offers a single small file to this exact action. Handle expires in 30s. */
  file(id: string): Invocation {
    return { name: "dream.file", version: 1, input: { id } };
  },
  /** Action name, version and destination page are pinned by the grant.
   * The target receives the selected file as base64url, not a filesystem path. */
  invoke(id: string, input: Record<string, unknown>, file?: string): Invocation {
    return { name: "dream.invoke", version: 1, input: { id, input, ...(file ? { file } : {}) } };
  },
};
