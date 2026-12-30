import { requireAccess } from "./access";
import { type Prompt, privatePrompt } from "./confirmation";
import { deliver } from "./reconnect";
import { Session, forget, restore } from "./session";
import {
  type Dict,
  type Profile,
  type Site,
  active,
  codeOf,
  dict,
  ensure,
  integer,
  isDict,
  now,
  product,
  str,
  uuid,
} from "./shared";
import { Hotel, routeId } from "./transport";

type Message = { id: number; path: string; params: Dict; expected?: string };
const root = self as unknown as {
  onmessage: (event: MessageEvent) => void;
  postMessage: (v: unknown, transfer?: Transferable[]) => void;
};
const changed = "ACCOUNT_CHANGED";
const unavailable = "BROWSER_BACKEND_UNAVAILABLE";

function offerStream(id: number, stream: ReadableStream<Uint8Array>, cancel: () => void) {
  // MessagePort works in browsers without transferable ReadableStreams.
  // One in-flight read per pull prevents the page from building a backlog.
  const pipe = new MessageChannel();
  const reader = stream.getReader();
  let pending = false;
  const done = () => {
    pipe.port1.close();
    void reader.cancel().catch(() => {});
    cancel();
  };
  pipe.port1.onmessage = async ({ data }) => {
    if (data !== "pull") return done();
    if (pending) return;
    pending = true;
    try {
      const next = await reader.read();
      if (next.done) {
        pipe.port1.postMessage({ done: true });
        done();
      } else pipe.port1.postMessage({ chunk: next.value });
    } catch {
      pipe.port1.postMessage({ error: true });
      done();
    } finally {
      pending = false;
    }
  };
  root.postMessage({ id, stream: pipe.port2 }, [pipe.port2]);
  return done;
}

class Backend {
  private readonly requests = new Map<number, AbortController>();
  private readonly hotel: Hotel;
  private readonly prompt: Prompt;
  private promptController?: { id: string; controller: AbortController };
  private booted?: Promise<Site>;
  private account?: Session;
  private authenticating = false;
  private preparing = false;
  private candidate?: { route: string; expires: number; modes: Site["modes"] };
  private login?: { attempt: string; route?: string };
  private streaming?: () => void;
  private stale = false;
  constructor(
    private offline: boolean,
    token: string | null,
  ) {
    this.hotel = new Hotel(token, (reachable) => root.postMessage({ reachable }));
    this.prompt = async (reading, signal) => {
      ensure(!this.promptController, "BUSY");
      const controller = new AbortController();
      this.promptController = { id: "", controller };
      return privatePrompt((prompt) => {
        this.promptController = prompt ? { id: prompt, controller } : undefined;
        root.postMessage({ prompt });
      })(reading, AbortSignal.any([controller.signal, signal]));
    };
  }
  private expire() {
    this.stale = true;
    this.streaming?.();
    this.account?.close();
    for (const request of this.requests.values()) request.abort();
    root.postMessage({ expired: true });
  }
  private async begin(signal: AbortSignal) {
    if (this.offline) {
      const { site, profile } = await restore(signal);
      this.account = await Session.open(
        this.hotel,
        profile,
        site,
        this.prompt,
        () => this.expire(),
        signal,
      );
      return site;
    }
    const site = await this.hotel.inspect(signal);
    if (!site.authenticated) await forget();
    return site;
  }
  private async me(data: Dict, initialSite: Site, signal: AbortSignal, expected?: string) {
    let site = initialSite;
    ensure(!this.authenticating && !this.preparing, "BUSY");
    this.authenticating = true;
    try {
      const existing = this.account;
      if (existing) ensure(!expected || existing.profile.context === expected, changed);
      if (data.reconnect === true && existing && (this.offline || this.hotel.needsRenewal)) {
        const fresh = await this.hotel.reconnect(signal);
        ensure(fresh.instance === site.instance && fresh.site === site.site, changed);
        site = fresh;
      } else if (this.offline) {
        ensure(existing, "OFFLINE_UNAVAILABLE");
        return existing.current(signal);
      }
      let answer: unknown;
      const pending = this.login;
      if (pending || data.loginAttempt !== undefined)
        ensure(pending && pending.attempt === data.loginAttempt, "LOGIN_SUPERSEDED");
      try {
        const wire: Dict = data.reconnect === true ? { reconnect: true } : {};
        if (data.loginAttempt !== undefined) {
          const attempt = str(data.loginAttempt);
          ensure(/^[a-f0-9]{64}$/.test(attempt), "LOGIN_CANCELLED");
          wire.loginAttempt = attempt;
        }
        answer = await this.hotel.rpc("me", wire, signal, expected);
      } catch (e) {
        if (
          pending === this.login &&
          [
            "LOGIN_CANCELLED",
            "LOGIN_EXPIRED",
            "LOGIN_SUPERSEDED",
            changed,
            "ACCOUNT_OPEN",
            "PROFILES_UNAVAILABLE",
            "PROFILE_LIMIT",
          ].includes(codeOf(e))
        )
          this.login = undefined;
        if (codeOf(e) === "OFFLINE" && existing && data.reconnect !== true)
          return existing.degraded(signal);
        throw e;
      }
      const profile = dict(answer, "INVALID_RESPONSE") as unknown as Profile;
      ensure(pending === this.login, "LOGIN_SUPERSEDED");
      if (pending?.route && pending.route !== profile.route) {
        this.login = undefined;
        throw Error(changed);
      }
      if (expected) ensure(expected === profile.context, changed);
      active(signal);
      if (existing) {
        const value = await existing.renewed(profile, site, signal, data.reconnect === true);
        this.offline = false;
        this.booted = Promise.resolve(site);
        return value;
      }
      this.account = await Session.open(
        this.hotel,
        profile,
        site,
        this.prompt,
        () => this.expire(),
        signal,
      );
      this.login = undefined;
      this.candidate = undefined;
      return this.account.current(signal);
    } finally {
      this.authenticating = false;
    }
  }
  private async prepare(site: Site, path: string, data: Dict, signal: AbortSignal) {
    ensure(!this.preparing && !this.account, "BUSY");
    this.preparing = true;
    try {
      if (path === "cancel") {
        const pending = this.login;
        ensure(pending && pending.attempt === data.loginAttempt, "LOGIN_SUPERSEDED");
        try {
          const reply = await this.hotel.account(site, path, data, undefined, signal);
          if (this.login === pending) this.login = undefined;
          return reply;
        } catch (error) {
          if (
            this.login === pending &&
            ["LOGIN_CANCELLED", "LOGIN_EXPIRED", "LOGIN_SUPERSEDED"].includes(codeOf(error))
          )
            this.login = undefined;
          throw error;
        }
      }
      if (path === "connection") {
        ensure(!this.login && !this.authenticating, "BUSY");
        this.candidate = undefined;
        const reply = dict(
          await this.hotel.account(site, path, data, undefined, signal),
          "CONNECTION",
        );
        ensure(reply.product === product && reply.instance === site.instance, "INSTANCE_CHANGED");
        const modes = reply.modes;
        ensure(
          Array.isArray(modes) &&
            modes.length &&
            modes.every((x) => x === "external" || x === "internal"),
          "CONNECTION",
        );
        this.candidate = {
          route: routeId(reply.route),
          expires: integer(reply.expires, now() + 1),
          modes,
        };
        return reply;
      }
      const mode = data.mode;
      ensure(!this.login && !this.authenticating, "BUSY");
      ensure(
        (mode === "internal" || mode === "external") && path === `login?mode=${mode}`,
        "AUTH_METHOD_DISABLED",
      );
      const route = this.candidate;
      // A route obtained by another tab is never the default for this tab.
      // A login without a draft still lets the gateway use a selected profile.
      ensure(
        route?.route === data.route && (!route || route.expires > now()),
        "CONNECTION_EXPIRED",
      );
      ensure((route?.modes ?? site.modes).includes(mode), "AUTH_METHOD_DISABLED");
      const reply = dict(
        await this.hotel.account(site, path, data, undefined, signal),
        "CONNECTION",
      );
      const attempt = str(reply.loginAttempt);
      ensure(reply.mode === mode && /^[a-f0-9]{64}$/.test(attempt), "INVALID_RESPONSE");
      this.login = { attempt, route: route?.route };
      // The pending attempt owns the route now. Ending it cannot restore the
      // probe, even if a caller still has its id in this tab.
      this.candidate = undefined;
      return reply;
    } finally {
      this.preparing = false;
    }
  }
  private async handle({ path, params, expected }: Message, signal: AbortSignal) {
    active(signal);
    ensure(!this.stale, changed);
    if (path === "boot") {
      ensure(!this.booted, unavailable);
      this.booted = this.begin(signal);
      return this.booted;
    }
    const site = await this.booted;
    ensure(site?.architecture === "browser", unavailable);
    const session = this.account;
    if (path === "rpc" && params.command === "me")
      return this.me(dict(params.data ?? {}), site, signal, expected);
    if (
      path === "rpc" ||
      path === "clearDeviceAuthorization" ||
      path === "roomDeviceAuthorization" ||
      path === "listen"
    ) {
      ensure(session && expected === session.profile.context, changed);
      if (path === "roomDeviceAuthorization")
        return session.roomDeviceAuthorization(params, signal);
      if (path === "clearDeviceAuthorization") {
        requireAccess(session.profile, "clearDevice", params);
        return this.hotel.clearAuthorization(session.profile, params);
      }
      if (path === "listen") {
        ensure(!this.streaming, "BUSY");
        return session.handle("pushListen", {}, signal);
      }
      const cmd = str(params.command);
      ensure(cmd !== "pushListen" && /^[a-zA-Z][a-zA-Z0-9]{0,63}$/.test(cmd), "INVALID_COMMAND");
      return session.handle(cmd, dict(params.data ?? {}), signal);
    }
    ensure(!this.offline, "OFFLINE");
    if (path === "connection" || path === "cancel" || path.startsWith("login?mode="))
      return this.prepare(site, path, params, signal);
    const result = await this.hotel.account(site, path, params, expected, signal);
    if (
      path === "logout" ||
      (path === "accounts" &&
        ["add", "switch", "clear", "reenter", "deselect", "reconfigure"].includes(
          String(params.action),
        ))
    ) {
      this.streaming?.();
      session?.close(true);
      this.account = undefined;
      await forget(session?.profile.context);
      this.stale = true;
    }
    return result;
  }
  async receive(message: unknown) {
    if (!isDict(message)) return;
    if ("cancel" in message) {
      if (typeof message.cancel === "number") this.requests.get(message.cancel)?.abort();
      return;
    }
    if ("cancelPrompt" in message) {
      if (this.promptController?.id === message.cancelPrompt)
        this.promptController?.controller.abort();
      return;
    }
    const id = message.id;
    if (!Number.isSafeInteger(id) || typeof id !== "number" || id < 1 || this.requests.has(id))
      return;
    const ctrl = new AbortController();
    try {
      ensure(this.requests.size < 48, "BUSY");
      this.requests.set(id, ctrl);
      const expected = message.expected === undefined ? undefined : uuid(message.expected);
      // Every subsequent layer sees JSON, including optional fields omitted by
      // transport. Never accept page objects, handles or typed buffers as RPC.
      const raw = JSON.stringify(message.params);
      ensure(raw && raw.length <= 24 * 1024 * 1024, "INPUT_LIMIT");
      const params = dict(JSON.parse(raw));
      const value = await this.handle(
        { id, path: str(message.path), params, expected },
        ctrl.signal,
      );
      active(ctrl.signal);
      if (value instanceof ReadableStream) {
        this.streaming = offerStream(id, value, () => {
          ctrl.abort();
          this.streaming = undefined;
        });
      } else root.postMessage({ id, value });
    } catch (e) {
      const failure = codeOf(e, "INVALID_RESPONSE");
      if (failure === "SIGNED_OUT" || failure === changed) {
        const session = this.account;
        this.streaming?.();
        session?.close(true);
        this.account = undefined;
        // A polling login tab has no authority over another account's
        // offline registration. Forget only the generation that ended.
        if (session) await forget(session.profile.context).catch(() => {});
      }
      const details =
        failure === "MLS_EPOCH_CONFLICT" && isDict(e)
          ? { error: failure, currentEpoch: e.currentEpoch, missingCommits: e.missingCommits }
          : undefined;
      root.postMessage({ id, failure, details });
    } finally {
      this.requests.delete(id);
    }
  }
}

let started = false;
Object.defineProperty(globalThis, "startHotelBackend", {
  value: (token: string | null) => {
    ensure(
      !started &&
        typeof document === "undefined" &&
        isSecureContext &&
        crypto.subtle &&
        (token !== null || product === "traveler") &&
        location.pathname.endsWith(
          `/index.html-runtime/${token === null ? "offline.js" : "browser-worker.js"}`,
        ),
      unavailable,
    );
    started = true;
    const recovery = /^hotel-reconnect\.([a-f0-9-]{36})$/.exec(self.name);
    if (recovery) {
      ensure(token, unavailable);
      void deliver(token, recovery[1]!).catch(() => root.postMessage({ failed: true }));
      return;
    }
    const worker = new Backend(token === null, token);
    root.onmessage = (event) => {
      void worker.receive(event.data);
    };
  },
});
