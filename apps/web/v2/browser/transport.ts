import { checkWebConnection } from "../connectionInvite";
import { recover } from "./reconnect";
import {
  type Dict,
  type Profile,
  type Site,
  active,
  base64url,
  dict,
  ensure,
  hash,
  isDict,
  product,
  str,
  utf8,
  uuid,
  validateInfo,
} from "./shared";

const origin = new URL("../", location.href);
export const siteRoot = origin.pathname;
// Only a failed device-to-gateway transport may produce this instance.
// A response containing an error code can never stand in for it.
export class DeliveryTransportLost extends Error {
  constructor() {
    super("DELIVERY_TRANSPORT_LOST");
  }
}
export class MlsConflict extends Error {
  constructor(readonly result: Dict) {
    super("MLS_EPOCH_CONFLICT");
    Object.assign(this, {
      error: this.message,
      currentEpoch: result.currentEpoch,
      missingCommits: result.missingCommits,
    });
  }
}
export function routeId(input: unknown) {
  const route = str(input);
  ensure(/^[a-zA-Z0-9_-]{43}$/.test(route), "CONNECTION_EXPIRED");
  return route;
}
class Credential {
  private sequence = 0;
  private constructor(
    private readonly token: string,
    private readonly key: string,
    private readonly signingKey: CryptoKey,
  ) {}
  static async issue(token: string) {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
      "sign",
      "verify",
    ]);
    const key = base64url(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
    return new Credential(routeId(token), key, pair.privateKey);
  }
  async sign(body: string, context = "", route = "") {
    const seq = ++this.sequence;
    const digest = await hash(utf8.encode(body));
    const text = [
      "ddh.browser.v1",
      product,
      this.token,
      this.key,
      seq,
      context,
      route,
      digest,
    ].join("\n");
    const signature = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      this.signingKey,
      utf8.encode(text),
    );
    return [this.token, this.key, seq, base64url(new Uint8Array(signature))].join(".");
  }
}

export class Hotel {
  private online?: Promise<Credential>;
  needsRenewal = false;
  async reconnect(signal: AbortSignal) {
    const token = await recover(signal);
    this.online = Credential.issue(token);
    await this.online;
    this.needsRenewal = false;
    return this.inspect(signal);
  }
  constructor(
    token: string | null,
    private readonly connected: (available: boolean) => void,
  ) {
    if (token !== null) this.online = Credential.issue(token);
  }
  async inspect(signal: AbortSignal) {
    ensure(this.online, "OFFLINE");
    await this.online;
    const response = await fetch(new URL("client/info", origin), {
      redirect: "error",
      credentials: "same-origin",
      cache: "no-store",
      signal,
    });
    ensure(response.ok, "CONNECTION");
    const site = validateInfo(await response.json(), origin.origin, siteRoot);
    ensure(site.architecture === "browser", "ARCHITECTURE_CHANGED");
    return site;
  }
  async account(
    site: Site,
    path: string,
    data: Dict,
    context: string | undefined,
    signal: AbortSignal,
  ) {
    let route: string | undefined;
    let params = data;
    if (path === "connection") params = checkWebConnection(data, site.connection, product);
    else if (/^login\?mode=(internal|external)$/.test(path)) {
      if (data.route !== undefined) route = routeId(data.route);
    } else if (path === "cancel") {
      params = { loginAttempt: str(data.loginAttempt) };
    } else
      ensure(
        path === "accounts" ||
          path === "logout" ||
          (product === "studio" && (path === "community" || path === "git")),
        "INVALID_COMMAND",
      );
    return this.request(path, params, signal, context, route);
  }
  async clearAuthorization(profile: Profile, data: Dict) {
    const target = dict(data.target);
    ensure(
      target.instanceId === profile.instance &&
        target.userId === profile.id &&
        target.revokedAt === null &&
        uuid(target.deviceId) &&
        str(target.identityDhPubKeyBase64) &&
        str(target.identitySignPubKeyBase64),
    );
    const credential = await this.online;
    ensure(credential, "OFFLINE");
    const context = uuid(profile.context);
    const route = routeId(profile.route);
    const body = JSON.stringify({
      command: "clearDevice",
      data: { target, nonce: uuid(data.nonce) },
    });
    ensure(body.length <= 4096);
    return {
      body,
      headers: {
        "X-Daydream-Context": context,
        "X-Daydream-Route": route,
        "X-Daydream-Worker": await credential.sign(body, context, route),
      },
    };
  }
  async roomAuthorization(profile: Profile, data: Dict) {
    const credential = await this.online;
    ensure(credential, "OFFLINE");
    const context = uuid(profile.context);
    const route = routeId(profile.route);
    // The device worker compares the complete body, submits it directly,
    // then checks the gateway's response against its own fresh nonce.
    // The gateway receives only a reference to the checked request. The
    // local business ticket, room grant and plaintext hash stay in workers.
    const request = utf8.encode(JSON.stringify(data));
    ensure(request.length <= 1024 * 1024, "INPUT_LIMIT");
    const body = JSON.stringify({
      command: "roomDevice",
      data: {
        op: data.op,
        nonce: data.nonce,
        device: data.device,
        args: { groupIdB64: dict(data.args).groupIdB64 },
        ...(data.ref !== undefined ? { ref: true } : {}),
        requestDigest: await hash(request),
      },
    });
    return {
      body,
      headers: {
        "X-Daydream-Context": context,
        "X-Daydream-Route": route,
        "X-Daydream-Worker": await credential.sign(body, context, route),
      },
    };
  }
  async rpc(command: string, data: Dict, signal: AbortSignal, context?: string, route?: string) {
    if (command !== "me") {
      str(context);
      routeId(route);
    }
    return this.request("rpc", { command, data }, signal, context, route);
  }
  private async request(
    path: string,
    params: Dict,
    signal: AbortSignal,
    context?: string,
    route?: string,
  ): Promise<unknown> {
    active(signal);
    ensure(this.online, "OFFLINE");
    const credential = await this.online;
    const body = JSON.stringify(params);
    const headers = new Headers({ "Content-Type": "application/json", "X-Daydream": "4" });
    if (context) headers.set("X-Daydream-Context", context);
    if (route) headers.set("X-Daydream-Route", route);
    if (path === "rpc")
      headers.set("X-Daydream-Worker", await credential.sign(body, context, route));
    const streaming = path === "rpc" && params.command === "pushListen";
    const delivery =
      path === "rpc" &&
      params.command === "sealed" &&
      isDict(params.data) &&
      isDict(params.data.sealed) &&
      params.data.sealed.action === "send";
    // Reserve time for consent checks. Once headers arrive, some browsers
    // report the same timeout as AbortError while reading the response.
    const sendTimeout = delivery ? AbortSignal.timeout(60000) : undefined;
    const timedOut = (error: unknown) =>
      error instanceof DOMException &&
      (error.name === "TimeoutError" || (error.name === "AbortError" && sendTimeout?.aborted));
    let response: Response;
    try {
      response = await fetch(new URL(`client/${path}`, origin), {
        method: "POST",
        body,
        headers,
        credentials: "same-origin",
        redirect: "error",
        cache: "no-store",
        referrerPolicy: "strict-origin",
        signal: streaming
          ? signal
          : AbortSignal.any([signal, sendTimeout ?? AbortSignal.timeout(90000)]),
      });
    } catch (e) {
      active(signal);
      if (e instanceof TypeError) {
        this.connected(false);
        if (delivery) throw new DeliveryTransportLost();
        throw Error("OFFLINE");
      }
      if (timedOut(e)) {
        if (delivery) throw new DeliveryTransportLost();
        throw Error("REQUEST_TIMEOUT");
      }
      throw e;
    }
    active(signal);
    if (response.ok && streaming) {
      ensure(
        response.body && response.headers.get("content-type")?.startsWith("text/event-stream"),
        "PUSH_DISABLED",
      );
      this.connected(true);
      return response.body;
    }
    const result: unknown = await response.json().catch((error: unknown) => {
      active(signal);
      if (delivery && response.ok && (error instanceof TypeError || timedOut(error)))
        throw new DeliveryTransportLost();
      return undefined;
    });
    active(signal);
    if (response.ok) {
      ensure(result !== undefined, "INVALID_RESPONSE");
      this.connected(true);
      return result;
    }
    const payload = isDict(result) ? result : {};
    if (delivery && payload.error === "DELIVERY_TRANSPORT_LOST") throw Error("REQUEST_FAILED");
    const code =
      typeof payload.error === "string"
        ? payload.error
        : response.status === 408
          ? "REQUEST_TIMEOUT"
          : [502, 503].includes(response.status)
            ? "UPSTREAM_UNAVAILABLE"
            : "REQUEST_FAILED";
    if (code === "BROWSER_BACKEND_REQUIRED") {
      this.needsRenewal = true;
      this.connected(false);
    }
    if (
      path === "rpc" &&
      params.command === "mlsSubmitCommit" &&
      response.status === 409 &&
      code === "MLS_EPOCH_CONFLICT"
    )
      throw new MlsConflict(payload);
    const error = Error(code);
    throw error;
  }
}
