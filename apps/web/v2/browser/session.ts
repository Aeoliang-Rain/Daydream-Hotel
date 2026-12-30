import { requireAccess } from "./access";
import { SyncCache } from "./cache";
import type { Prompt } from "./confirmation";
import { ReadPermissions } from "./objects";
import { Downloads } from "./offline";
import { Peers } from "./peers";
import { Runs, prepareProgram } from "./run";
import {
  type Dict,
  type Profile,
  type Site,
  active,
  autoRestore,
  codeOf,
  dict,
  ensure,
  isDict,
  product,
  remember,
  retain,
  str,
  uuid,
  validateInfo,
} from "./shared";
import { automatic, controlled } from "./tickets";
import { DeliveryTransportLost, type Hotel, MlsConflict, routeId, siteRoot } from "./transport";
import { Vault } from "./vault";

const disabled = "CACHE_DISABLED";
const signedOut = "SIGNED_OUT";
const changed = "ACCOUNT_CHANGED";
const invalidated = new Set([
  "UPDATE_REQUIRED",
  "VERSION_REVOKED",
  "DREAM_REMOVED",
  "DREAM_DISABLED",
  "BUILD_REVOKED",
  "PERMISSION_REVOKED",
  "DREAM_TERMS_REQUIRED",
  "DATA_GENERATION_CHANGED",
  "GRANT_REQUIRED",
  "ACCOUNT_DISABLED",
  "MEMBERSHIP_REVOKED",
  "UNKNOWN_PACKAGE",
  "PROTOCOL_DISABLED",
]);
const refused = new Set([
  "DENIED",
  "NOT_FOUND",
  "CONSENT_REQUIRED",
  "CAPABILITY_DISABLED",
  "POLICY_DENIED",
  "WEB_CAPABILITY_DISABLED",
]);
const saved = "active";
type Registration = { profile: Profile; site: Site };
function publicProfile(account: Profile) {
  const { route: _, ...rest } = account;
  return rest;
}
function authorization(profile: Profile, site: Site) {
  uuid(profile.context);
  uuid(profile.id);
  ensure(profile.instance === site.instance && profile.product === product, changed);
  ensure(
    Array.isArray(profile.webCapabilities) &&
      profile.webCapabilities.every((x) => site.webCapabilities.includes(x)),
    changed,
  );
  const choices = profile.loginChoices;
  const policy = choices?.retention;
  ensure(
    choices &&
      choices.pending !== true &&
      policy &&
      [
        policy.rememberAccount,
        policy.retainLocalData,
        policy.keepLoggedIn,
        policy.autoLogin,
        policy.backgroundOnline,
        policy.retainDeviceKeys,
      ].every((value) => typeof value === "boolean") &&
      (!policy.autoLogin || policy.keepLoggedIn) &&
      (policy.rememberAccount ||
        !(policy.retainLocalData || policy.keepLoggedIn || policy.retainDeviceKeys)) &&
      Array.isArray(choices.localAllowed) &&
      choices.localAllowed.every((key) => typeof key === "string") &&
      Array.isArray(choices.localDenied) &&
      choices.localDenied.every((key) => typeof key === "string"),
    "LOCAL_CONFIRMATION_REQUIRED",
  );
}
function registration(profile: Profile, site: Site): Registration {
  // A cached shell can restore downloaded bundles only. It never inherits
  // a connection, login exceptions, session approval or hidden credentials.
  const { id, context, name, instance, version, revision, product, channel, webCapabilities } =
    profile;
  const offline: Profile = {
    id,
    context,
    name,
    instance,
    version,
    revision,
    product,
    channel,
    webCapabilities,
    disconnected: true,
    favorites: [],
    loginChoices: {
      cloudPrivacy: false,
      localPrivacy: false,
      device: false,
      pending: false,
      localAllowed: [],
      localDenied: [],
      cloudAllowed: [],
      retention: profile.loginChoices?.retention,
    },
  };
  return {
    profile: offline,
    site: {
      instance,
      product,
      channel,
      version,
      site: site.site,
      architecture: "browser",
      connection: { entry: site.connection.entry, headers: [], cookies: [], proxies: [] },
      publicPath: site.publicPath,
      publicOrigin: site.publicOrigin,
      approvalOrigin: site.approvalOrigin,
      webCapabilities,
      webIsolation: site.webIsolation,
      modes: [],
      authenticated: true,
      hasAccounts: false,
      offline: true,
    },
  };
}
export async function forget(expected?: string) {
  const root = await Vault.site();
  await root.update<Registration>(saved, (prior) =>
    expected && prior?.profile.context !== expected ? prior : undefined,
  );
}
export async function restore(signal: AbortSignal) {
  // Even an old offline shell must prefer the live login state if available.
  const contact = await fetch(new URL("../client/info", location.href), {
    redirect: "error",
    credentials: "same-origin",
    cache: "no-store",
    signal,
  }).catch(() => undefined);
  active(signal);
  ensure(!contact, "RECONNECT_REQUIRED");
  const record = await (await Vault.site()).get<Registration>(saved);
  ensure(record?.site.offline && autoRestore(record.profile), "OFFLINE_UNAVAILABLE");
  validateInfo(record.site, location.origin, siteRoot);
  authorization(record.profile, record.site);
  return record;
}

export class Session {
  private readonly end = new AbortController();
  private readonly runs: Runs;
  private readonly peers: Peers;
  private readonly reads: ReadPermissions;
  private readonly sync?: SyncCache;
  private readonly downloads?: Downloads;
  private readonly events: BroadcastChannel;
  private readonly pending = new Set<string>();
  private readonly privacyRuns = new Map<
    string,
    {
      dream: string;
      source: string;
      module: string;
      session: string;
      channel: string;
    }
  >();
  private constructor(
    private readonly hotel: Hotel,
    readonly profile: Profile,
    private readonly vault: Vault,
    prompt: Prompt,
    private readonly expired: () => void,
  ) {
    this.reads = new ReadPermissions(vault, profile, prompt);
    this.runs = new Runs(profile, vault, this.reads);
    this.peers = new Peers(this.runs);
    if (vault.persistent && product === "traveler") {
      this.sync = new SyncCache(vault, profile.instance, profile.id);
      if (remember(profile)) this.downloads = new Downloads(vault, profile);
    }
    this.events = new BroadcastChannel(`ddh:session:${product}:${profile.context}`);
    this.events.onmessage = ({ data }) => {
      if (data?.logout === true) {
        this.close();
        this.expired();
      }
      if (data?.withdraw === true) this.clear(data.dream);
      if (Array.isArray(data?.revoked)) this.revoked(data.revoked);
    };
  }
  static async open(
    hotel: Hotel,
    profile: Profile,
    site: Site,
    prompt: Prompt,
    expired: () => void,
    signal: AbortSignal,
  ) {
    authorization(profile, site);
    if (!site.offline) routeId(profile.route);
    let session: Session | undefined;
    const valid = () => !!session && !session.end.signal.aborted;
    const vault = retain(profile)
      ? await Vault.open(profile.instance, profile.id, valid)
      : Vault.temporary(valid);
    active(signal);
    session = new Session(hotel, profile, vault, prompt, expired);
    try {
      if (!site.offline) {
        if (autoRestore(profile)) {
          await (await Vault.site()).update<Registration>(
            saved,
            () => registration(profile, site),
            () => active(signal),
          );
        } else await forget();
        await session.refresh(signal);
      }
      active(signal);
      return session;
    } catch (e) {
      session.close();
      throw e;
    }
  }
  async current(signal: AbortSignal) {
    if (!this.profile.disconnected) return publicProfile(this.profile);
    active(signal);
    return this.download().local("me", {});
  }
  async degraded(signal: AbortSignal) {
    active(signal);
    const exposed = publicProfile(this.profile);
    const favorites = ((await this.downloads?.catalog({ limit: 48 })) ?? []).map((item) => item.id);
    return { ...exposed, disconnected: true, favorites };
  }
  async refresh(signal: AbortSignal) {
    if (!this.downloads) return;
    for (const data of await this.downloads.probes()) {
      try {
        await this.verify(data, signal, false);
      } catch (e) {
        active(signal);
        const code = codeOf(e);
        if (code === signedOut || code === changed || code === "BROWSER_BACKEND_REQUIRED") throw e;
        if (code === "OFFLINE" || code === "REQUEST_TIMEOUT") break;
        if (invalidated.has(code) || refused.has(code)) await this.revokedDream(uuid(data.dream));
      }
    }
  }
  async renewed(next: Profile, site: Site, signal: AbortSignal, requested: boolean) {
    authorization(next, site);
    routeId(next.route);
    const prior = this.profile;
    ensure(
      prior.id === next.id &&
        prior.context === next.context &&
        (prior.disconnected || prior.route === next.route) &&
        remember(prior) === remember(next) &&
        retain(prior) === retain(next) &&
        autoRestore(prior) === autoRestore(next),
      changed,
    );
    if (prior.webCapabilities.some((x) => !next.webCapabilities.includes(x))) this.clear();
    const withdrawn =
      prior.loginChoices?.localAllowed?.filter(
        (key) => !next.loginChoices?.localAllowed?.includes(key),
      ) ?? [];
    if (withdrawn.length) this.revoked(withdrawn);
    Object.assign(prior, next, { disconnected: false });
    if (autoRestore(prior)) {
      // Only update this generation. An older tab finishing a late refresh
      // must not replace the account selected in a different window.
      await (await Vault.site()).update<Registration>(
        saved,
        (current) =>
          current?.profile.context === prior.context ? registration(prior, site) : current,
        () => active(signal),
      );
    }
    if (requested || this.pending.size) await this.refresh(signal);
    return publicProfile(prior);
  }
  private clear(dream?: string) {
    if (dream) this.runs.end(dream);
    else this.runs.clear();
    this.peers.remove(dream);
    this.dropPrivacy(dream);
    this.reads.clear();
    this.sync?.clear();
  }
  close(announce = false) {
    if (this.end.signal.aborted) return;
    this.end.abort();
    this.clear();
    this.reads.close();
    this.vault.close();
    if (announce) this.events.postMessage({ logout: true });
    this.events.close();
  }
  private dropPrivacy(dream?: string) {
    for (const [key, record] of this.privacyRuns)
      if (!dream || record.dream === dream) this.privacyRuns.delete(key);
  }
  private revoked(items: string[]) {
    this.runs.withdraw(items);
    const choices = this.profile.loginChoices;
    if (!choices) return;
    // This only withdraws the login shortcut. Read guards recheck it before
    // delivery, preserving any independent object or run consent.
    choices.localAllowed = choices.localAllowed?.filter((x) => !items.includes(x));
    choices.localDenied = Array.from(new Set([...(choices.localDenied ?? []), ...items]));
  }
  private download() {
    ensure(this.downloads, disabled);
    return this.downloads;
  }
  private async online(cmd: string, d: Dict, signal: AbortSignal) {
    ensure(!this.profile.disconnected, "OFFLINE");
    return this.hotel.rpc(cmd, d, signal, this.profile.context, this.profile.route);
  }
  private async verify(d: Dict, signal: AbortSignal, allowOffline = true) {
    try {
      requireAccess(this.profile, "check", d);
      const reply = dict(await this.online("check", d, signal));
      active(signal);
      this.runs.checked(d, reply);
      await this.sync?.after("check", d, reply);
      if (
        this.downloads &&
        d.validationOnly === true &&
        !Object.keys(d).some((k) => k.endsWith("Probe"))
      )
        await this.downloads.checked(d, reply);
      this.pending.delete(uuid(d.dream));
      return reply;
    } catch (e) {
      if (allowOffline && !signal.aborted && refused.has(codeOf(e)))
        await this.revokedDream(uuid(d.dream));
      if (!allowOffline || codeOf(e) !== "OFFLINE") throw e;
      this.pending.add(uuid(d.dream));
      ensure(this.downloads, "OFFLINE");
      return dict(await this.downloads.local("check", d));
    }
  }
  private async revokedDream(dream?: string) {
    this.clear(dream);
    this.events.postMessage({ withdraw: true, dream });
    if (dream) {
      await this.downloads?.discard(dream);
      await this.reads.withdraw(dream);
    } else if (this.downloads) {
      for (const id of await this.downloads.keys()) await this.downloads.discard(id);
    }
  }
  async roomDeviceAuthorization(data: Dict, received: AbortSignal) {
    const signal = AbortSignal.any([received, this.end.signal]);
    active(signal);
    ensure(!this.profile.disconnected && this.profile.product === "traveler", "OFFLINE");
    requireAccess(this.profile, data.ref === undefined ? "mlsFetchWelcomes" : "sealed", data);
    const permit = this.runs.authorize("roomDevice", data, signal);
    const signed = await this.hotel.roomAuthorization(this.profile, data);
    permit.guard();
    return signed;
  }
  async handle(command: string, data: Dict, received: AbortSignal) {
    ensure(command !== "roomDevice", "INVALID_COMMAND");
    const signal = AbortSignal.any([received, this.end.signal]);
    const dream = typeof data.dream === "string" ? data.dream : undefined;
    active(signal);
    requireAccess(this.profile, command, data);
    try {
      if (command === "open" && data.download !== true) {
        let contacted = false;
        try {
          const opened = await this.runs.open(data, signal, async () => {
            const reply = dict(await this.execute(command, data, signal));
            contacted = true;
            return reply;
          });
          if (data.restart !== undefined) {
            this.peers.remove(uuid(data.dream));
            this.dropPrivacy(uuid(data.dream));
          }
          return opened;
        } catch (e) {
          if (
            contacted &&
            data.restart === undefined &&
            !signal.aborted &&
            !this.profile.disconnected
          )
            await this.online("close", { dream }, signal).catch(() => {});
          throw e;
        }
      }
      const result = await this.execute(command, data, signal);
      active(signal);
      return result;
    } catch (e) {
      const code = codeOf(e);
      if (!signal.aborted && dream && invalidated.has(code)) await this.revokedDream(dream);
      throw e;
    }
  }
  private async execute(cmd: string, request: Dict, signal: AbortSignal): Promise<unknown> {
    let d = request;
    ensure(!["me", "clearDevice", "watchEditions", "netIO"].includes(cmd), "INVALID_COMMAND");
    const profile = this.profile;
    const member = (capability: string) =>
      ensure(
        profile.product === "traveler" && profile.webCapabilities.includes(capability),
        "WEB_CAPABILITY_DISABLED",
      );
    if (cmd === "close") {
      if (!this.runs.release(d)) return { closed: false };
      this.peers.remove(uuid(d.dream));
      this.dropPrivacy(uuid(d.dream));
      await this.sync?.after("close", d, {});
      d = { dream: d.dream };
    }
    if (cmd === "local") {
      member("dreams");
      const result = await this.runs.local(d, signal, (probe, s) => this.verify(probe, s));
      if (d.method === "release") this.peers.remove(uuid(d.dream));
      return result;
    }
    if (cmd === "offlineStatus") {
      const canStore = this.vault.persistent && profile.webCapabilities.includes("localState");
      if (!this.downloads) return { installed: false, reason: disabled, canStore };
      return { ...(await this.downloads.status(uuid(d.dream))), canStore };
    }
    if (cmd === "removeDownload") return this.download().discard(uuid(d.dream));
    if (cmd === "clearCloudSnapshot") {
      const dream = uuid(d.dream);
      await this.download().clearSnapshot(dream);
      return this.download().status(dream);
    }
    if (
      cmd === "localPrivacyPreferences" ||
      (cmd === "manageLocalPermissions" && (d.kind === "privacy" || "object" in d))
    )
      return this.reads.manage(cmd, d, signal);
    if (
      cmd === "notifications" &&
      d.decision === "login" &&
      (d.op === "consent" || d.op === "send")
    )
      ensure(automatic(profile, "notifications"), "LOCAL_PERMISSION_DENIED");
    if (
      cmd === "syncPull" ||
      cmd === "syncCachedRead" ||
      (cmd === "privacyRead" && isDict(d.operation) && d.operation.kind === "authorizeCacheRead")
    ) {
      member("privacy");
      ensure(this.sync, disabled);
    }
    if (cmd === "open" && d.download === true) this.download();
    if (cmd === "syncPull" || cmd === "privacyRead" || cmd === "syncCachedRead")
      ensure(Reflect.deleteProperty(d, "issuingModule"));
    ensure(Reflect.deleteProperty(d, "networkRun"));
    if (cmd === "network") {
      ensure(Reflect.deleteProperty(d, "requestTag"));
      const run = this.runs.get(d);
      ensure(
        run.session === d.localSession &&
          run.channel === d.localChannel &&
          run.source === d.source &&
          !!run.channel,
      );
      run.valid();
      if (d.op === "pulse") ensure((d.bytes ?? 0) === 0);
      d.networkRun = uuid(run.networkRun);
      ensure(["status", "acquire", "claim", "deliver", "pulse"].includes(str(d.op)));
    }
    const permit = controlled(cmd, d) ? this.runs.authorize(cmd, d, signal) : undefined;
    const guard = permit?.guard ?? (() => active(signal));
    if (cmd === "startPrivacyRun") {
      member("privacy");
      const run = this.runs.get(d);
      run.valid();
      const source = str(d.source);
      const module = str(d.issuingModule);
      const layer = run.program.layers[module];
      ensure(
        source === run.source &&
          run.channel &&
          layer?.role === "local" &&
          run.program.layers[source]?.requires[module] === layer.interface,
        "PRIVACY_CONTEXT_CHANGED",
      );
      ensure(this.privacyRuns.size < 128, "BUSY");
      const channel = run.channel;
      const reply = dict(
        await this.online(cmd, { ...run.identity(), source, issuingModule: module }, signal),
      );
      active(signal);
      run.valid();
      ensure(run.channel === channel, "PRIVACY_CONTEXT_CHANGED");
      this.privacyRuns.set(str(reply.run), {
        dream: run.dream,
        session: run.session,
        channel,
        source,
        module,
      });
      await this.sync?.after(cmd, d, reply);
      return reply;
    }
    if (
      cmd === "endPrivacyRun" ||
      cmd === "privacyRead" ||
      (cmd === "syncCachedRead" && d.run !== undefined)
    ) {
      const id = str(d.run);
      const prior = this.privacyRuns.get(id);
      if (cmd === "endPrivacyRun" && !prior) return { closed: false };
      ensure(prior && (!d.dream || d.dream === prior.dream), "PRIVACY_CONTEXT_CHANGED");
      if (cmd === "endPrivacyRun") {
        this.privacyRuns.delete(id);
        d = { ...d, source: prior.source, issuingModule: prior.module };
      } else {
        const run = this.runs.get(d);
        ensure(
          permit?.module === prior.module &&
            run.session === prior.session &&
            run.channel === prior.channel,
          "PRIVACY_CONTEXT_CHANGED",
        );
        d.issuingModule = prior.module;
      }
    }
    if (cmd === "peer") {
      member("delegation");
      return this.peers.request(d, signal, (probe, s) => this.verify(probe, s, false), guard);
    }
    if (cmd === "records" && dict(d.operation).kind === "cacheClear") {
      const result = await this.download().cache(d);
      guard();
      return result;
    }
    // Keep every local handle, ticket and session-specific permission here.
    const wire = { ...d };
    for (const key of [
      "dreamCall",
      "restart",
      "startDevice",
      "deviceSession",
      "nextDevice",
      "endDevice",
      "localSession",
      "localChannel",
    ])
      delete wire[key];
    if (cmd !== "network") ensure(Reflect.deleteProperty(wire, "requestTag"));
    const local = await this.sync?.before(cmd, wire);
    guard();
    if (local !== undefined) return local;
    ensure(cmd !== "syncCachedRead", "SYNC_CACHE_EMPTY");
    let result: unknown;
    let remote = true;
    try {
      result = await this.online(cmd, wire, signal);
    } catch (e) {
      if (e instanceof MlsConflict) {
        ensure(permit && cmd === "mlsSubmitCommit");
        permit.conflict(e.result);
        throw e;
      }
      if (e instanceof DeliveryTransportLost) {
        ensure(permit && cmd === "sealed" && dict(d.sealed).action === "send");
        permit.lostReceipt();
        throw e;
      }
      const code = codeOf(e);
      if (cmd === "privacyRead" || cmd === "syncPull") this.sync?.rejected(wire, code);
      if (code !== "OFFLINE" || !this.downloads) throw e;
      remote = false;
      if (typeof wire.dream === "string") this.pending.add(uuid(wire.dream));
      if (cmd === "records" && dict(wire.operation).kind === "cacheGet")
        result = await this.downloads.cache(wire);
      else result = await this.downloads.local(cmd, wire);
    }
    guard();
    if (isDict(result)) {
      if (cmd === "privacyRead") {
        try {
          await this.sync?.after(cmd, wire, result);
        } finally {
          ensure(Reflect.deleteProperty(result, "syncKey"));
        }
      } else await this.sync?.after(cmd, wire, result);
      if (cmd === "manageLocalPermissions" && Array.isArray(result.revoked)) {
        this.revoked(result.revoked);
        this.events.postMessage({ revoked: result.revoked });
      }
      if (cmd === "open") {
        if (d.download === true) {
          await prepareProgram(profile, d, result, signal);
          return this.download().download(d, result, guard);
        }
        return result;
      }
      if (cmd === "check") {
        this.runs.checked(wire, result);
        if (remote && this.downloads && !Object.keys(wire).some((k) => k.endsWith("Probe")))
          await this.downloads.checked(wire, result);
      }
      if (cmd === "records" && dict(d.operation).kind === "cacheGet" && remote)
        await this.download().cache(wire, result);
      if (
        cmd === "legalWithdraw" ||
        (cmd === "revoke" &&
          ["open", "read", "localCompute", "localState", "mediaPlayback"].includes(String(d.cap)))
      )
        await this.revokedDream(d.dream === undefined ? undefined : uuid(d.dream));
    }
    permit?.finish(result, remote);
    return result;
  }
}
