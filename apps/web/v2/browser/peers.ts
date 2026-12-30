import type { PeerSpec } from "../../../../platform/sdk/src/peer";
import { checkFields } from "../../../../platform/sdk/src/program";
import type { Run, Runs } from "./run";
import {
  type Dict,
  active,
  dict,
  encode,
  ensure,
  integer,
  same,
  str,
  unbase64url,
  uuid,
} from "./shared";

type Grant = {
  source: Run;
  sourceLayer: string;
  target: Dict;
  spec: PeerSpec;
  until: number;
  preferred: boolean;
};
type Handle = { grant: Grant; until: number; encoded?: string };
const expired = "DELEGATION_EXPIRED";

function direct(d: Dict) {
  ensure(
    ["chain", "origin", "depth", "delegationProbe"].every((k) => !(k in d)),
    "DELEGATION_CHAIN",
  );
}
function identity(d: Dict) {
  direct(d);
  ensure((d.sdk ?? 5) === 5 && (d.protocolVersion ?? 5) === 5 && (d.manifestVersion ?? 1) === 1);
  return {
    dream: uuid(d.dream),
    digest: str(d.digest),
    epoch: integer(d.epoch),
    version: str(d.version),
    hostSdkVersion: str(d.hostSdkVersion),
    sdk: 5,
    protocolVersion: 5,
    manifestVersion: 1,
  };
}
export class Peers {
  private readonly grants = new Map<string, Grant>();
  private readonly files = new Map<string, Handle>();
  private readonly routes = new Map<string, Handle>();
  private calls: Array<{ at: number; from: string; to: string }> = [];
  constructor(private readonly runs: Runs) {}
  private prune() {
    const now = performance.now();
    for (const [key, g] of this.grants) if (g.until <= now) this.grants.delete(key);
    for (const map of [this.files, this.routes])
      for (const [key, h] of map) if (h.until <= now || h.grant.until <= now) map.delete(key);
    this.calls = this.calls.filter((c) => now - c.at < 60000);
  }
  private revoke(id: string) {
    const g = this.grants.get(id);
    if (!g) return;
    g.until = 0;
    this.prune();
  }
  remove(dream?: string) {
    for (const [id, g] of this.grants)
      if (!dream || g.source.dream === dream || g.target.dream === dream) this.revoke(id);
  }
  private prefer(id: string, g: Grant, choice: boolean) {
    for (const [key, item] of this.grants)
      if (
        item.source === g.source &&
        item.sourceLayer === g.sourceLayer &&
        item.spec.name === g.spec.name
      )
        item.preferred = key === id && choice;
  }
  async request(
    d: Dict,
    signal: AbortSignal,
    check: (probe: Dict, signal: AbortSignal) => Promise<Dict>,
    guard: () => void,
  ) {
    active(signal);
    direct(d);
    this.prune();
    const op = str(d.op);
    if (op === "list")
      return {
        grants: Array.from(this.grants, ([id, g]) => ({
          id,
          source: g.source.dream,
          layer: g.sourceLayer,
          target: g.target.dream,
          spec: g.spec,
          preferred: g.preferred,
          seconds: Math.floor((g.until - performance.now()) / 1000),
        })),
      };
    if (op === "revoke") {
      const id = uuid(d.id);
      ensure(this.grants.has(id), expired);
      this.revoke(id);
      return { ok: true };
    }
    const src = dict(d.from);
    const source = this.runs.get(src);
    source.valid();
    ensure(same(identity(src), source.identity()) && source.source === src.layer);
    const from = { ...source.identity(), layer: source.source };
    const matches = (g: Grant) => g.source === source && g.sourceLayer === source.source;
    if (op === "choices")
      return {
        ids: Array.from(this.grants)
          .filter(
            ([, g]) =>
              matches(g) &&
              (!d.target || d.target === g.target.dream) &&
              (!d.name || d.name === g.spec.name),
          )
          .map(([id]) => id),
      };
    let target: Dict;
    const setup = op === "inspect" || op === "approve";
    const id = setup ? crypto.randomUUID() : uuid(d.id);
    const grant = this.grants.get(id);
    if (setup) {
      const to = identity(dict(d.to));
      ensure(to.dream !== source.dream && to.epoch === from.epoch, "DELEGATION_CHAIN");
      const name = str(d.name);
      ensure(source.program.layers[source.source]?.imports?.includes(name), "UNDECLARED_IMPORT");
      target = {
        ...to,
        validationOnly: true,
        delegationProbe: {
          from,
          origin: from.dream,
          depth: 1,
          cap: "dreamInvoke",
          name,
          version: integer(d.version, 1),
        },
      };
    } else {
      ensure(grant && matches(grant), expired);
      target = grant.target;
    }
    const start = performance.now();
    const response = await check(target, signal);
    const valid = () => {
      active(signal);
      guard();
      source.valid();
      ensure(
        source.source === from.layer &&
          (!grant || (grant.until > performance.now() && this.grants.get(id) === grant)),
        expired,
      );
    };
    valid();
    const proof = dict(response.result);
    const spec = dict(proof.spec) as unknown as PeerSpec;
    const binding = dict(target.delegationProbe);
    ensure(
      (response.state === "CURRENT" || response.state === "UPDATE_AVAILABLE") &&
        response.epoch === target.epoch &&
        proof.cap === "dreamInvoke" &&
        proof.allowed === true &&
        spec.name === binding.name &&
        spec.version === binding.version,
    );
    if (op === "inspect") return spec;
    if (op === "approve") {
      ensure(same(spec, d.spec), expired);
      const duration = integer(d.seconds, 1, 3600) * 1000;
      for (const [key, item] of this.grants) if (same(item.target, target)) this.revoke(key);
      ensure(this.grants.size < 32, "DELEGATION_LIMIT");
      const item = {
        source,
        sourceLayer: source.source,
        target,
        spec,
        until: start + duration,
        preferred: false,
      };
      this.grants.set(id, item);
      if (d.preferred === true) this.prefer(id, item, true);
      return { id };
    }
    ensure(grant && same(spec, grant.spec), expired);
    if (op === "prefer") {
      this.prefer(id, grant, d.preferred === true);
      return { ok: true };
    }
    const app = uuid(target.dream);
    if (op === "discover")
      return {
        id,
        target: app,
        preferred: grant.preferred,
        spec,
        digest: target.digest,
        epoch: target.epoch,
      };
    const until = Math.min(grant.until, start + 30000);
    this.prune();
    valid();
    if (op === "finish") {
      const ticket = uuid(d.ticket);
      ensure(this.routes.get(ticket)?.grant === grant, expired);
      this.routes.delete(ticket);
      ensure(checkFields(spec.output, d.value) && encode(d.value).length <= 16384);
      return { value: d.value };
    }
    const size = () => Math.min(8192, integer(proof.maxFile, 1));
    if (op === "file") {
      ensure(spec.kind === "invoke" && spec.input.file === "string" && this.files.size < 16);
      const encoded = str(d.encoded);
      ensure(unbase64url(encoded, size()).length > 0, "FILE_LIMIT");
      const handle = crypto.randomUUID();
      this.files.set(handle, {
        grant,
        encoded,
        until: Math.min(until, start + 1000 * integer(d.seconds, 1, 30)),
      });
      return { handle };
    }
    ensure(op === "prepare" || op === "invoke");
    const count = this.calls.filter((c) => c.from === from.dream || c.to === app).length;
    ensure(count < integer(proof.rate, 1), "RATE_LIMIT");
    const input = { ...dict(d.input) };
    if (d.file !== undefined) {
      const handle = uuid(d.file);
      const file = this.files.get(handle);
      ensure(file?.grant === grant && file.encoded && !("file" in input));
      unbase64url(file.encoded, size());
      input.file = file.encoded;
      if (op === "invoke") this.files.delete(handle);
    } else ensure(!spec.input.file, "FILE_HANDLE_REQUIRED");
    ensure(checkFields(spec.input, input) && encode(input).length <= 16384, "INVALID_INPUT");
    if (op === "prepare") return { running: !!this.runs.find(target) };
    this.calls.push({ at: start, from: source.dream, to: app });
    if (spec.kind === "route") {
      ensure(this.routes.size < 16, "DELEGATION_LIMIT");
      const ticket = crypto.randomUUID();
      this.routes.set(ticket, { grant, until });
      return { ticket, dream: app, digest: target.digest, epoch: target.epoch, spec };
    }
    const run = this.runs.get(target);
    const action = run.program.actions.find(
      (a) => a.layer === spec.layer && a.name === spec.name && a.version === spec.version,
    );
    ensure(
      spec.kind === "invoke" &&
        action &&
        action.sideEffect === "none" &&
        action.risk === "low" &&
        same(action.input, spec.input) &&
        same(action.output, spec.output),
    );
    const reply = await run.delegated(
      action,
      { request: crypto.randomUUID(), input },
      signal,
      valid,
    );
    valid();
    return reply.error ? { error: reply.error } : { value: reply.value };
  }
}
