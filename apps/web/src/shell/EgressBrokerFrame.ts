import {
  EGRESS_METHODS,
  MAX_NET_REQUEST_BYTES,
  MAX_NET_RESPONSE_BYTES,
  isAllowedEgressRequestHeader,
  isAllowedEgressResponseHeader,
  validateEgressOrigin,
} from "@daydream/contracts";
import {
  cloneToArrayBuffer,
  decodeBase64Strict,
  encodeBase64,
  isArrayBufferLike,
  toOwnedArrayBuffer,
} from "./binary.js";

export const MAX_EGRESS_REQUEST_BYTES = MAX_NET_REQUEST_BYTES;
export const MAX_EGRESS_RESPONSE_BYTES = MAX_NET_RESPONSE_BYTES;

export type EgressBrokerErrorCode =
  | "NET_BLOCKED"
  | "NET_REDIRECT_BLOCKED"
  | "NET_TIMEOUT"
  | "NET_CORS_BLOCKED"
  | "NET_RESPONSE_TOO_LARGE"
  | "NET_UPSTREAM_ERROR"
  | "PAYLOAD_TOO_LARGE"
  | "PERMISSION_DENIED_BY_USER";

export interface EgressBrokerErrorOptions {
  retryable?: boolean;
  details?: Record<string, unknown>;
}

export class EgressBrokerError extends Error {
  readonly code: EgressBrokerErrorCode;
  readonly retryable?: boolean;
  readonly details?: Record<string, unknown>;

  constructor(
    code: EgressBrokerErrorCode,
    message: string = code,
    options: EgressBrokerErrorOptions = {},
  ) {
    super(message);
    this.name = "EgressBrokerError";
    this.code = code;
    if (options.retryable !== undefined) this.retryable = options.retryable;
    if (options.details !== undefined) this.details = options.details;
  }
}

export type EgressBrokerBody = string | Uint8Array | ArrayBuffer | null;

export interface EgressBrokerRequest {
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: EgressBrokerBody;
  bodyBase64?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface EgressBrokerResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  contentType?: string;
  body: Uint8Array;
  bodyBase64: string;
  bytes: number;
}

export interface EgressBrokerOptions {
  localAppUuid?: string;
  origins?: readonly string[];
  forbiddenOrigins?: readonly string[];
  parent?: HTMLElement;
}

interface PendingRequest {
  resolve: (value: EgressBrokerResponse) => void;
  reject: (error: EgressBrokerError) => void;
  timer: number;
  signal?: AbortSignal;
  onAbort?: () => void;
}

function randomId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (value) =>
    value.toString(16).padStart(2, "0"),
  ).join("");
}

export function buildEgressBrokerCsp(origins: readonly string[]): string {
  const validated = Array.from(new Set(origins.map((origin) => validateEgressOrigin(origin))));
  const connect = validated.length > 0 ? validated.join(" ") : "'none'";
  return `default-src 'none'; script-src 'unsafe-inline'; connect-src ${connect}; form-action 'none'; frame-src 'none'; worker-src 'none'; object-src 'none'; base-uri 'none'`;
}

const brokerScript = String.raw`
const MAX_REQUEST_BYTES=${MAX_NET_REQUEST_BYTES};
const MAX_BYTES=${MAX_NET_RESPONSE_BYTES};
const ALLOWED_HEADERS=["content-type","content-length","etag","last-modified","cache-control","retry-after"];
function allowedHeader(name){
 const lower=String(name).toLowerCase();
 return ALLOWED_HEADERS.indexOf(lower)>=0 || (lower.indexOf("x-")===0 && /^x-[a-z0-9]+(?:-[a-z0-9]+)*$/.test(lower));
}
function decodeBase64(text){
 const bin=atob(text);
 const bytes=new Uint8Array(bin.length);
 for(let i=0;i<bin.length;i++) bytes[i]=bin.charCodeAt(i);
 return bytes;
}
const bootNonce=document.currentScript.dataset.boot;
addEventListener("message", function receive(e){
 if(e.source!==parent||e.data!==bootNonce||e.ports.length!==1)return;
 removeEventListener("message",receive);
 const port=e.ports[0];
 const controllers=new Map();
 port.onmessage=function(ev){
  const m=ev.data||{};
  if(m.type==="EGRESS_ABORT" && typeof m.id==="string"){
   const controller=controllers.get(m.id);
   if(controller){ controllers.delete(m.id); try{ controller.abort(); }catch(err){} }
   return;
  }
  if(m.type!=="EGRESS_REQUEST" || typeof m.id!=="string") return;
  const id=m.id;
  const controller=new AbortController();
  controllers.set(id,controller);
  let timer=setTimeout(function(){ try{ controller.abort(); }catch(err){} }, typeof m.timeoutMs==="number"?m.timeoutMs:10000);
  function cleanup(){ if(timer){ clearTimeout(timer); timer=0; } controllers.delete(id); }
  const headers=new Headers();
  if(m.headers && typeof m.headers==="object"){
   for(const name of Object.keys(m.headers)){
    const value=m.headers[name];
    if(typeof value==="string") headers.set(name,value);
   }
  }
  const init={
   method:typeof m.method==="string"?m.method:"GET",
   headers:headers,
   mode:"cors",
   credentials:"omit",
   cache:"no-store",
   referrerPolicy:"no-referrer",
   redirect:"manual",
   signal:controller.signal
  };
  if(m.bodyBuffer instanceof ArrayBuffer){
   if(m.bodyBuffer.byteLength>MAX_REQUEST_BYTES){
    cleanup();
    port.postMessage({type:"EGRESS_RESPONSE",id:id,ok:false,error:{code:"PAYLOAD_TOO_LARGE",message:"请求体超出大小上限",retryable:false,details:{maxBytes:MAX_REQUEST_BYTES}}});
    return;
   }
   if(m.bodyBuffer.byteLength>0) init.body=new Uint8Array(m.bodyBuffer);
  } else if(typeof m.bodyBase64==="string" && m.bodyBase64.length>0){
   if(m.bodyBase64.length>Math.ceil(MAX_REQUEST_BYTES/3)*4){
    cleanup();
    port.postMessage({type:"EGRESS_RESPONSE",id:id,ok:false,error:{code:"PAYLOAD_TOO_LARGE",message:"请求体超出大小上限",retryable:false,details:{maxBytes:MAX_REQUEST_BYTES}}});
    return;
   }
   try{
    const decoded=decodeBase64(m.bodyBase64);
    if(decoded.byteLength>MAX_REQUEST_BYTES){
     cleanup();
     port.postMessage({type:"EGRESS_RESPONSE",id:id,ok:false,error:{code:"PAYLOAD_TOO_LARGE",message:"请求体超出大小上限",retryable:false,details:{maxBytes:MAX_REQUEST_BYTES}}});
     return;
    }
    init.body=decoded;
   }catch(err){
    cleanup();
    port.postMessage({type:"EGRESS_RESPONSE",id:id,ok:false,error:{code:"NET_BLOCKED",message:"请求体编码无效",retryable:false}});
    return;
   }
  }
  fetch(m.url,init).then(async function(res){
   if(res.type==="opaqueredirect"){
    cleanup();
    port.postMessage({type:"EGRESS_RESPONSE",id:id,ok:false,error:{code:"NET_REDIRECT_BLOCKED",message:"目标地址发生重定向，Web 端已按策略拦截",retryable:false}});
    return;
   }
   const rawHeaders={};
   res.headers.forEach(function(value,name){
    const lower=String(name).toLowerCase();
    if(lower!=="set-cookie" && allowedHeader(lower)) rawHeaders[lower]=value;
   });
   const chunks=[];
   let total=0;
   if(res.body){
    const reader=res.body.getReader();
    for(;;){
     const part=await reader.read();
     if(part.done) break;
     const value=part.value;
     total+=value.byteLength;
     if(total>MAX_BYTES){
      try{ await reader.cancel(); }catch(err){}
      cleanup();
      port.postMessage({type:"EGRESS_RESPONSE",id:id,ok:false,error:{code:"NET_RESPONSE_TOO_LARGE",message:"响应体超出大小上限",retryable:false,details:{maxBytes:MAX_BYTES}}});
      return;
     }
     chunks.push(value);
    }
   }
   const out=new Uint8Array(total);
   let offset=0;
   for(const chunk of chunks){ out.set(chunk,offset); offset+=chunk.byteLength; }
   const bodyBuffer=out.buffer;
   cleanup();
   port.postMessage({type:"EGRESS_RESPONSE",id:id,ok:true,status:res.status,statusText:res.statusText,headers:rawHeaders,bodyBuffer:bodyBuffer,bytes:total},[bodyBuffer]);
  }).catch(function(err){
   cleanup();
   let code="NET_CORS_BLOCKED";
   let message="目标接口未允许无凭据跨域访问（CORS）或网络不可达";
   let retryable=false;
   if(err && err.name==="AbortError"){
    code="NET_TIMEOUT";
    message="目标接口请求超时";
    retryable=true;
   } else if(err instanceof TypeError){
    code="NET_CORS_BLOCKED";
   } else {
    code="NET_UPSTREAM_ERROR";
    message="目标接口请求失败";
   }
   port.postMessage({type:"EGRESS_RESPONSE",id:id,ok:false,error:{code:code,message:message,retryable:retryable}});
  });
 };
});
parent.postMessage({type:"EGRESS_BOOT",bootNonce:bootNonce},"*");
`;

function mapBrokerErrorCode(raw: unknown): EgressBrokerErrorCode {
  switch (raw) {
    case "NET_BLOCKED":
    case "NET_REDIRECT_BLOCKED":
    case "NET_TIMEOUT":
    case "NET_CORS_BLOCKED":
    case "NET_RESPONSE_TOO_LARGE":
    case "NET_UPSTREAM_ERROR":
    case "PAYLOAD_TOO_LARGE":
    case "PERMISSION_DENIED_BY_USER":
      return raw;
    default:
      return "NET_UPSTREAM_ERROR";
  }
}

export class EgressBrokerFrame {
  readonly frame = document.createElement("iframe");
  readonly nonce = randomId();
  readonly channel = new MessageChannel();
  readonly ready: Promise<void>;
  readonly localAppUuid: string;
  readonly origins: readonly string[];
  readonly forbiddenOrigins: readonly string[];
  private closed = false;
  private rejectReady?: (error: EgressBrokerError) => void;
  private readyTimer = 0;
  private handshake?: (event: MessageEvent) => void;
  private readonly pending = new Map<string, PendingRequest>();

  constructor(
    localAppUuid: string,
    origins: readonly string[],
    forbiddenOriginsOrOptions?: readonly string[] | EgressBrokerOptions,
  );
  constructor(localAppUuid: string, options: EgressBrokerOptions);
  constructor(origins: readonly string[], options?: EgressBrokerOptions | readonly string[]);
  constructor(options: EgressBrokerOptions);
  constructor(
    first: string | readonly string[] | EgressBrokerOptions,
    second?: readonly string[] | EgressBrokerOptions,
    third?: readonly string[] | EgressBrokerOptions,
  ) {
    let localAppUuid = "";
    let rawOrigins: readonly string[] = [];
    let forbiddenOrigins: readonly string[] = [];
    let options: EgressBrokerOptions = {};
    if (typeof first === "string") {
      localAppUuid = first;
      if (Array.isArray(second)) {
        rawOrigins = second as readonly string[];
      } else if (second && typeof second === "object") {
        options = second as EgressBrokerOptions;
        rawOrigins = options.origins ?? rawOrigins;
        forbiddenOrigins = options.forbiddenOrigins ?? forbiddenOrigins;
      }
      if (Array.isArray(third)) {
        forbiddenOrigins = third as readonly string[];
      } else if (third && typeof third === "object" && !Array.isArray(third)) {
        options = third as EgressBrokerOptions;
        forbiddenOrigins = options.forbiddenOrigins ?? forbiddenOrigins;
        if (rawOrigins.length === 0) rawOrigins = options.origins ?? rawOrigins;
      }
    } else if (Array.isArray(first)) {
      rawOrigins = first as readonly string[];
      if (Array.isArray(second)) {
        forbiddenOrigins = second as readonly string[];
      } else if (second && typeof second === "object") {
        options = second as EgressBrokerOptions;
        forbiddenOrigins = options.forbiddenOrigins ?? forbiddenOrigins;
      }
    } else {
      options = first as EgressBrokerOptions;
      localAppUuid = options.localAppUuid ?? "";
      rawOrigins = options.origins ?? [];
      forbiddenOrigins = options.forbiddenOrigins ?? [];
    }
    this.localAppUuid = localAppUuid;
    this.forbiddenOrigins = Object.freeze([...forbiddenOrigins]);
    const allowed: string[] = [];
    const seen = new Set<string>();
    try {
      for (const raw of rawOrigins) {
        if (typeof raw !== "string") throw new EgressBrokerError("NET_BLOCKED", "端点来源无效");
        const origin = validateEgressOrigin(
          raw,
          this.forbiddenOrigins.length > 0 ? this.forbiddenOrigins : undefined,
        );
        if (!seen.has(origin)) {
          seen.add(origin);
          allowed.push(origin);
        }
      }
    } catch (error) {
      if (error instanceof EgressBrokerError) throw error;
      throw new EgressBrokerError(
        "NET_BLOCKED",
        error instanceof Error ? error.message : "端点来源无效",
      );
    }
    this.origins = Object.freeze(allowed);
    const csp = buildEgressBrokerCsp(this.origins);
    const frame = this.frame;
    frame.hidden = true;
    frame.setAttribute("sandbox", "allow-scripts");
    frame.setAttribute("aria-hidden", "true");
    frame.tabIndex = -1;
    frame.title = "egress-broker";
    const { port1, port2 } = this.channel;
    this.ready = new Promise<void>((resolve, reject) => {
      this.rejectReady = reject;
      const handshake = (event: MessageEvent) => {
        const sourceWindow = frame.contentWindow;
        if (
          !sourceWindow ||
          event.source !== sourceWindow ||
          event.origin !== "null" ||
          this.closed
        )
          return;
        const data =
          event.data && typeof event.data === "object"
            ? (event.data as { type?: unknown; bootNonce?: unknown })
            : null;
        if (
          !data ||
          data.type !== "EGRESS_BOOT" ||
          data.bootNonce !== this.nonce ||
          event.ports.length > 0
        )
          return;
        window.removeEventListener("message", handshake);
        clearTimeout(this.readyTimer);
        sourceWindow.postMessage(this.nonce, "*", [port2]);
        resolve();
      };
      this.handshake = handshake;
      this.readyTimer = window.setTimeout(() => {
        if (this.closed) return;
        this.closed = true;
        window.removeEventListener("message", handshake);
        this.channel.port1.close();
        this.channel.port2.close();
        frame.remove();
        reject(new EgressBrokerError("NET_TIMEOUT", "出口代理启动超时"));
      }, 5000);
      window.addEventListener("message", handshake);
      port1.onmessage = (event: MessageEvent) => this.handleMessage(event.data);
      port1.onmessageerror = () =>
        this.failAll(new EgressBrokerError("NET_UPSTREAM_ERROR", "出口代理消息通道异常"));
    });
    void this.ready.catch(() => {});
    frame.srcdoc = `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"></head><body><script data-boot="${this.nonce}">${brokerScript}<\/script></body></html>`;
    const parent = options.parent ?? document.body ?? document.documentElement;
    parent.appendChild(frame);
  }

  get destroyed(): boolean {
    return this.closed;
  }

  get iframe(): HTMLIFrameElement {
    return this.frame;
  }

  async request(
    input: EgressBrokerRequest | string,
    init?: Omit<EgressBrokerRequest, "url">,
  ): Promise<EgressBrokerResponse> {
    const requestInput: EgressBrokerRequest =
      typeof input === "string" ? { url: input, ...(init ?? {}) } : input;
    if (this.closed) throw new EgressBrokerError("PERMISSION_DENIED_BY_USER", "用户已撤销网络授权");
    if (typeof requestInput.url !== "string") {
      throw new EgressBrokerError("NET_BLOCKED", "目标地址无效");
    }
    if (requestInput.signal?.aborted) {
      throw new EgressBrokerError("NET_TIMEOUT", "目标接口请求超时", { retryable: true });
    }
    const method = (requestInput.method ?? "GET").toUpperCase();
    if (!(EGRESS_METHODS as readonly string[]).includes(method)) {
      throw new EgressBrokerError("NET_BLOCKED", "不支持的请求方法");
    }
    let parsed: URL | undefined;
    let origin = "";
    try {
      if (requestInput.url.length > 4096 || /\p{Cc}/u.test(requestInput.url)) throw Error();
      const candidate = new URL(requestInput.url);
      if (
        candidate.protocol !== "https:" ||
        candidate.username !== "" ||
        candidate.password !== "" ||
        candidate.hash !== ""
      )
        throw Error();
      origin = validateEgressOrigin(
        candidate.origin,
        this.forbiddenOrigins.length > 0 ? this.forbiddenOrigins : undefined,
      );
      parsed = candidate;
    } catch {
      throw new EgressBrokerError("NET_BLOCKED", "目标地址不在已授权端点范围内");
    }
    if (!parsed || !origin) {
      throw new EgressBrokerError("NET_BLOCKED", "目标地址不在已授权端点范围内");
    }
    if (!this.origins.includes(origin)) {
      throw new EgressBrokerError("NET_BLOCKED", "目标地址不在已授权端点范围内");
    }
    const targetUrl = parsed.toString();
    const headers: Record<string, string> = {};
    for (const [name, value] of Object.entries(requestInput.headers ?? {})) {
      if (
        !isAllowedEgressRequestHeader(name) ||
        typeof value !== "string" ||
        value.length > 512 ||
        /\p{Cc}/u.test(value)
      ) {
        throw new EgressBrokerError("NET_BLOCKED", "请求头不在允许范围内");
      }
      headers[name] = value;
    }
    let bodyBuffer: ArrayBuffer | undefined;
    if (typeof requestInput.bodyBase64 === "string") {
      try {
        const decoded = decodeBase64Strict(requestInput.bodyBase64, MAX_EGRESS_REQUEST_BYTES);
        if (decoded.byteLength > 0) bodyBuffer = toOwnedArrayBuffer(decoded);
      } catch (error) {
        if (error instanceof Error && error.message === "BASE64_TOO_LARGE") {
          throw new EgressBrokerError("PAYLOAD_TOO_LARGE", "请求体超出大小上限", {
            retryable: false,
            details: { maxBytes: MAX_EGRESS_REQUEST_BYTES },
          });
        }
        throw new EgressBrokerError("NET_BLOCKED", "请求体编码无效");
      }
    } else if (requestInput.body !== undefined && requestInput.body !== null) {
      if (typeof requestInput.body === "string") {
        if (requestInput.body.length > MAX_EGRESS_REQUEST_BYTES) {
          throw new EgressBrokerError("PAYLOAD_TOO_LARGE", "请求体超出大小上限", {
            retryable: false,
            details: { maxBytes: MAX_EGRESS_REQUEST_BYTES },
          });
        }
        const encoded = new TextEncoder().encode(requestInput.body);
        if (encoded.byteLength > MAX_EGRESS_REQUEST_BYTES) {
          throw new EgressBrokerError("PAYLOAD_TOO_LARGE", "请求体超出大小上限", {
            retryable: false,
            details: { maxBytes: MAX_EGRESS_REQUEST_BYTES },
          });
        }
        if (encoded.byteLength > 0) bodyBuffer = toOwnedArrayBuffer(encoded);
      } else if (requestInput.body instanceof Uint8Array) {
        if (requestInput.body.byteLength > MAX_EGRESS_REQUEST_BYTES) {
          throw new EgressBrokerError("PAYLOAD_TOO_LARGE", "请求体超出大小上限", {
            retryable: false,
            details: { maxBytes: MAX_EGRESS_REQUEST_BYTES },
          });
        }
        if (requestInput.body.byteLength > 0) bodyBuffer = cloneToArrayBuffer(requestInput.body);
      } else {
        if (requestInput.body.byteLength > MAX_EGRESS_REQUEST_BYTES) {
          throw new EgressBrokerError("PAYLOAD_TOO_LARGE", "请求体超出大小上限", {
            retryable: false,
            details: { maxBytes: MAX_EGRESS_REQUEST_BYTES },
          });
        }
        if (requestInput.body.byteLength > 0) bodyBuffer = cloneToArrayBuffer(requestInput.body);
      }
    }
    const timeoutMs = Math.min(Math.max(Math.floor(requestInput.timeoutMs ?? 10000), 100), 15000);
    await this.ready;
    if (this.closed) throw new EgressBrokerError("PERMISSION_DENIED_BY_USER", "用户已撤销网络授权");
    const id = randomId();
    return new Promise<EgressBrokerResponse>((resolve, reject) => {
      const pending: PendingRequest = {
        resolve,
        reject,
        timer: 0,
      };
      pending.timer = window.setTimeout(() => {
        const error = new EgressBrokerError("NET_TIMEOUT", "目标接口请求超时", {
          retryable: true,
        });
        this.rejectPending(id, error);
        try {
          this.channel.port1.postMessage({ type: "EGRESS_ABORT", id });
        } catch {
          /* Channel may already be closed. */
        }
      }, timeoutMs + 3000);
      if (requestInput.signal) {
        pending.signal = requestInput.signal;
        pending.onAbort = () => {
          this.rejectPending(
            id,
            new EgressBrokerError("NET_TIMEOUT", "目标接口请求超时", { retryable: true }),
          );
          try {
            this.channel.port1.postMessage({ type: "EGRESS_ABORT", id });
          } catch {
            /* Channel may already be closed. */
          }
        };
        requestInput.signal.addEventListener("abort", pending.onAbort, { once: true });
      }
      this.pending.set(id, pending);
      const wireMessage: Record<string, unknown> = {
        type: "EGRESS_REQUEST",
        id,
        url: targetUrl,
        method,
        headers,
        timeoutMs,
      };
      if (bodyBuffer) {
        wireMessage.bodyBuffer = bodyBuffer;
        this.channel.port1.postMessage(wireMessage, [bodyBuffer]);
      } else {
        this.channel.port1.postMessage(wireMessage);
      }
    });
  }

  fetch(
    input: EgressBrokerRequest | string,
    init?: Omit<EgressBrokerRequest, "url">,
  ): Promise<EgressBrokerResponse> {
    return this.request(input, init);
  }

  private rejectPending(id: string, error: EgressBrokerError): void {
    const pending = this.pending.get(id);
    if (!pending) return;
    this.pending.delete(id);
    clearTimeout(pending.timer);
    if (pending.signal && pending.onAbort) {
      pending.signal.removeEventListener("abort", pending.onAbort);
    }
    pending.reject(error);
  }

  private handleMessage(raw: unknown): void {
    if (this.closed) return;
    if (!raw || typeof raw !== "object") return;
    const message = raw as Record<string, unknown>;
    if (message.type !== "EGRESS_RESPONSE" || typeof message.id !== "string") return;
    const pending = this.pending.get(message.id);
    if (!pending) return;
    this.pending.delete(message.id);
    clearTimeout(pending.timer);
    if (pending.signal && pending.onAbort) {
      pending.signal.removeEventListener("abort", pending.onAbort);
    }
    if (message.ok !== true) {
      const rawError =
        message.error && typeof message.error === "object"
          ? (message.error as Record<string, unknown>)
          : {};
      const code = mapBrokerErrorCode(rawError.code);
      const text =
        typeof rawError.message === "string" && rawError.message.length > 0
          ? rawError.message
          : code;
      const details =
        rawError.details && typeof rawError.details === "object" && !Array.isArray(rawError.details)
          ? (rawError.details as Record<string, unknown>)
          : undefined;
      pending.reject(
        new EgressBrokerError(code, text, {
          retryable: typeof rawError.retryable === "boolean" ? rawError.retryable : undefined,
          details,
        }),
      );
      return;
    }
    let body: Uint8Array;
    let cachedBase64: string | undefined;
    if (isArrayBufferLike(message.bodyBuffer)) {
      if (message.bodyBuffer.byteLength > MAX_EGRESS_RESPONSE_BYTES) {
        pending.reject(
          new EgressBrokerError("NET_RESPONSE_TOO_LARGE", "响应体超出大小上限", {
            retryable: false,
            details: { maxBytes: MAX_EGRESS_RESPONSE_BYTES },
          }),
        );
        return;
      }
      body = new Uint8Array(message.bodyBuffer);
    } else if (ArrayBuffer.isView(message.bodyBuffer)) {
      if (message.bodyBuffer.byteLength > MAX_EGRESS_RESPONSE_BYTES) {
        pending.reject(
          new EgressBrokerError("NET_RESPONSE_TOO_LARGE", "响应体超出大小上限", {
            retryable: false,
            details: { maxBytes: MAX_EGRESS_RESPONSE_BYTES },
          }),
        );
        return;
      }
      body = new Uint8Array(
        message.bodyBuffer.buffer,
        message.bodyBuffer.byteOffset,
        message.bodyBuffer.byteLength,
      );
    } else if (typeof message.bodyBase64 === "string") {
      try {
        body = decodeBase64Strict(message.bodyBase64, MAX_EGRESS_RESPONSE_BYTES);
        cachedBase64 = message.bodyBase64;
      } catch (error) {
        if (error instanceof Error && error.message === "BASE64_TOO_LARGE") {
          pending.reject(
            new EgressBrokerError("NET_RESPONSE_TOO_LARGE", "响应体超出大小上限", {
              retryable: false,
              details: { maxBytes: MAX_EGRESS_RESPONSE_BYTES },
            }),
          );
          return;
        }
        pending.reject(new EgressBrokerError("NET_UPSTREAM_ERROR", "出口代理响应编码无效"));
        return;
      }
    } else {
      body = new Uint8Array();
      cachedBase64 = "";
    }
    if (body.byteLength > MAX_EGRESS_RESPONSE_BYTES) {
      pending.reject(
        new EgressBrokerError("NET_RESPONSE_TOO_LARGE", "响应体超出大小上限", {
          retryable: false,
          details: { maxBytes: MAX_EGRESS_RESPONSE_BYTES },
        }),
      );
      return;
    }
    const status = typeof message.status === "number" ? message.status : 0;
    if (!Number.isInteger(status) || status < 100 || status > 599) {
      pending.reject(new EgressBrokerError("NET_UPSTREAM_ERROR", "出口代理响应状态无效"));
      return;
    }
    const headers: Record<string, string> = {};
    if (message.headers && typeof message.headers === "object" && !Array.isArray(message.headers)) {
      for (const [name, value] of Object.entries(message.headers as Record<string, unknown>)) {
        if (typeof value === "string" && isAllowedEgressResponseHeader(name)) {
          headers[name.toLowerCase()] = value;
        }
      }
    }
    const statusText =
      typeof message.statusText === "string" ? message.statusText.slice(0, 128) : "";
    const contentType = headers["content-type"];
    const response: EgressBrokerResponse = {
      status,
      statusText,
      headers,
      body,
      get bodyBase64(): string {
        cachedBase64 ??= encodeBase64(body);
        return cachedBase64;
      },
      bytes: body.byteLength,
    };
    if (contentType !== undefined) response.contentType = contentType;
    pending.resolve(response);
  }

  private failAll(error: EgressBrokerError): void {
    for (const [id, pending] of Array.from(this.pending)) {
      this.pending.delete(id);
      clearTimeout(pending.timer);
      if (pending.signal && pending.onAbort) {
        pending.signal.removeEventListener("abort", pending.onAbort);
      }
      pending.reject(error);
    }
  }

  destroy(): void {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.readyTimer);
    if (this.handshake) window.removeEventListener("message", this.handshake);
    const error = new EgressBrokerError("PERMISSION_DENIED_BY_USER", "用户已撤销网络授权");
    this.failAll(error);
    this.rejectReady?.(error);
    this.channel.port1.onmessage = null;
    this.channel.port1.onmessageerror = null;
    this.channel.port1.close();
    this.channel.port2.close();
    this.frame.remove();
  }
}
