// Node-only adapter. The user chooses the native port in the trusted settings UI.
// Never accept an arbitrary URL, environment proxy, redirect or caller-supplied auth.
import { request } from "node:http";
import type { StudioReview, StudioToolCapabilities } from "./developer.js";
import type { Fields } from "./program.js";

export type ViewOperation = "requestMicrophone" | "open" | "read" | "control" | "visual" | "point";
/** One approved object for this launch. Cloud uses the exact KV key
 * and a lowercase 64-digit revision. Local objects use UUIDs. */
export type ObjectSelection = { resource: string; object: string; cloud?: true } & (
  | { mode: "get" | "preview" }
  | { mode: "search"; query: string }
  | { mode: "changed"; revision: string }
);
export type Invoke = {
  dream: string;
  request: string;
  input: Record<string, unknown>;
} & (
  | { kind: "invoke"; name: string; version: number }
  | { kind: ViewOperation }
  | { kind: "object"; input: ObjectSelection }
);
export type GrantedCatalog = {
  dream: string;
  actions: {
    name: string;
    version: number;
    input: Record<string, unknown>;
    schema: Fields;
    output: Fields;
    permission: string;
    sideEffect: string;
  }[];
  views: ViewOperation[];
  object?: ObjectSelection | null;
  viewsPaused: boolean;
  foreground: boolean;
  perMinute: number;
  once: boolean;
  expiresIn: number;
};
export type AgentError = Error & { status: number };
const failure = (code: string, status = 0): AgentError =>
  Object.assign(new Error(code), { status });
function adapter(port: number, caller: string, studio: boolean) {
  if (
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535 ||
    typeof caller !== "string" ||
    !/^[\p{L}\p{N} ._-]+$/u.test(caller) ||
    !caller.trim() ||
    Buffer.byteLength(caller) > 56
  )
    throw failure("INVALID_LOCAL_AGENT");
  let credential: string | undefined;
  let pairing: Promise<{ pairing: string; expiresIn: number }> | undefined;
  function send<T>(payload: Record<string, unknown>): Promise<T> {
    if (payload.op !== "pair" && !credential) return Promise.reject(failure("PAIR_REQUIRED"));
    return new Promise((resolve, reject) => {
      const data = Buffer.from(JSON.stringify(payload));
      if (data.length > (studio ? 2 * 1024 * 1024 : 20000)) throw failure("REQUEST_TOO_LARGE");
      const req = request(
        {
          hostname: "127.0.0.1",
          port,
          agent: false,
          method: "POST",
          path: studio ? "/agent/v1/studio-build" : "/agent/v1",
          headers: {
            "content-type": "application/json",
            "content-length": data.length,
            ...(credential ? { authorization: `Bearer ${credential}` } : {}),
          },
        },
        (res) => {
          const parts: Buffer[] = [];
          let total = 0;
          res.on("data", (chunk: Buffer) => {
            total += chunk.length;
            if (total > (studio ? 2 * 1024 * 1024 : 600000)) {
              reject(failure("INVALID_AGENT_REPLY"));
              res.destroy();
              return;
            }
            parts.push(chunk);
          });
          res.once("error", () => reject(failure("RESULT_UNKNOWN")));
          res.once("end", () => {
            const status = res.statusCode ?? 0;
            if (status >= 300 && status < 400) {
              reject(failure("REDIRECT_FORBIDDEN", status));
              return;
            }
            try {
              const obj = JSON.parse(Buffer.concat(parts).toString());
              if (!obj || typeof obj !== "object" || Array.isArray(obj)) throw Error();
              if (status !== 200) {
                reject(
                  failure(
                    typeof obj.error === "string" && /^(?:[A-Z_]{1,64}|E[0-9]{4})$/.test(obj.error)
                      ? obj.error
                      : "AGENT_REFUSED",
                    status,
                  ),
                );
                return;
              }
              if (studio && credential && JSON.stringify(obj).includes(credential)) throw Error();
              resolve(obj);
            } catch {
              reject(failure("INVALID_AGENT_REPLY", status));
            }
          });
        },
      );
      const timer = setTimeout(
        () => {
          reject(failure("RESULT_UNKNOWN"));
          req.destroy();
        },
        studio
          ? payload.op === "publish"
            ? 150000
            : 75000
          : payload.op === "invoke" && payload.kind === "object"
            ? 125000
            : 35000,
      );
      req.once("close", () => clearTimeout(timer));
      req.once("error", (error: NodeJS.ErrnoException) =>
        reject(failure(error.code === "ECONNREFUSED" ? "CLIENT_UNAVAILABLE" : "RESULT_UNKNOWN")),
      );
      req.end(data);
    });
  }
  return {
    pair() {
      pairing ??= send<{ credential: string; pairing: string; expiresIn: number }>({
        op: "pair",
        caller,
      })
        .then((r) => {
          if (
            !/^dhr1_[\w-]{43}$/.test(r.credential) ||
            !/^[0-9a-f-]{36}$/.test(r.pairing) ||
            !Number.isSafeInteger(r.expiresIn)
          )
            throw failure("INVALID_AGENT_REPLY");
          credential = r.credential;
          return { pairing: r.pairing, expiresIn: r.expiresIn };
        })
        .catch((e) => {
          pairing = undefined;
          throw e;
        });
      return pairing;
    },
    async compile(
      source: string,
      trial?: { name: string; input: Record<string, unknown>; state?: unknown },
    ) {
      if (typeof source !== "string" || Buffer.byteLength(source) > 768 * 1024)
        throw failure("INVALID_SOURCE_SIZE");
      try {
        return await send<{ package: string; source: string; trial: unknown }>({
          op: "compile",
          source,
          trial,
        });
      } finally {
        credential = undefined;
        pairing = undefined;
      }
    },
    capabilities: (dream: string, digest: string) =>
      send<StudioToolCapabilities>({ op: "capabilities", dream, digest }),
    async publish(dream: string, digest: string, base: string | null) {
      try {
        return await send<StudioReview>({
          op: "publish",
          dream,
          digest,
          base,
          policy: "compatible",
        });
      } finally {
        credential = undefined;
        pairing = undefined;
      }
    },
    discover: () => send<GrantedCatalog>({ op: "discover" }),
    invoke: ({ request, dream, kind, input, ...a }: Invoke) =>
      send<{ value: unknown }>({
        op: "invoke",
        request,
        dream,
        kind,
        input,
        ...("name" in a ? { name: a.name, version: a.version } : {}),
      }),
    status: (request: string) => send<{ state: string }>({ op: "status", request }),
    cancel: () => send<{ ok: true }>({ op: "cancel" }),
    async revoke() {
      const response = await send<{ ok: true }>({ op: "revoke" });
      credential = undefined;
      pairing = undefined;
      return response;
    },
  };
}

export function localAgent(port: number, caller: string) {
  const { pair, discover, invoke, status, cancel, revoke } = adapter(port, caller, false);
  return { pair, discover, invoke, status, cancel, revoke };
}
/** Windows Studio only. Pair for one source or one candidate under the active login. */
export function studioAgent(port: number, caller: string) {
  const { pair, compile, capabilities, publish, revoke } = adapter(port, caller, true);
  return { pair, compile, capabilities, publish, revoke };
}
