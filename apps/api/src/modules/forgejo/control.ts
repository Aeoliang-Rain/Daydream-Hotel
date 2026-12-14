import { createHash, timingSafeEqual } from "node:crypto";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import type { CatalogRootKeyPin } from "@daydream/contracts";
import { z } from "zod";
import type { AppDatabase } from "../../db/index.js";
import { SigningService } from "../catalog/coordinator.js";
import { ForgeClient } from "./client.js";
import { bounded, ensure, packageOrg, safePart } from "./common.js";
import { decStr } from "./common.js";
import { type ForgeBindings, startForge } from "./index.js";

// Node fetch adds browser metadata which the private bridge must reject.
function bridgeRequest(
  url: string,
  init: {
    method: string;
    headers: Headers | Record<string, string>;
    body?: Uint8Array | string;
    signal: AbortSignal;
  },
) {
  return new Promise<Response>((resolve, reject) => {
    const request = url.startsWith("https:") ? httpsRequest : httpRequest;
    const req = request(
      url,
      {
        method: init.method,
        headers: Object.fromEntries(new Headers(init.headers)),
        signal: init.signal,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let length = 0;
        res.on("error", reject);
        res.on("data", (chunk: Buffer) => {
          length += chunk.length;
          if (length > 33554432) res.destroy(Error("BRIDGE_RESPONSE_TOO_LARGE"));
          else chunks.push(chunk);
        });
        res.on("end", () =>
          resolve(
            new Response(new Uint8Array(Buffer.concat(chunks)), { status: res.statusCode ?? 502 }),
          ),
        );
      },
    );
    req.on("error", reject);
    req.end(init.body);
  });
}

export interface ForgeControl
  extends Pick<
    ForgeBindings,
    "config" | "allocate" | "register" | "quota" | "directory" | "sources"
  > {
  signerOrigin: string;
  signerToken: string;
  pin: CatalogRootKeyPin;
  bridgeOrigin: string;
  bridgeToken: string;
  inboundToken: string;
}
export async function connectForge(db: AppDatabase, options: ForgeControl) {
  const { config, bridgeToken, bridgeOrigin, inboundToken, signerOrigin, signerToken, pin } =
    options;
  for (const secret of [bridgeToken, inboundToken, signerToken])
    ensure(Buffer.byteLength(secret) >= 32);
  ensure(
    new Set([
      bridgeToken,
      inboundToken,
      signerToken,
      config.publisherToken,
      config.adminToken,
      config.readToken,
    ]).size === 6,
  );
  for (const origin of [bridgeOrigin, signerOrigin])
    ensure(new URL(origin).origin === origin && /^https?:\/\//.test(origin));
  ensure(
    config.workflowDigest === "f64f0e4926383c9777a4b65251ac03401ba03ba74a7c4fdb20531360bc3be52d",
  );
  ensure(
    config.builderDigest ===
      "sha256:65b4e651c713ffbc5b2d28fad41a99e6c23ef4c94a2a085f712b1bae7a5f8bb9",
  );
  const pub = Buffer.from(pin.publicKeyBase64, "base64");
  ensure(
    pub.length === 32 &&
      pub.toString("base64") === pin.publicKeyBase64 &&
      pin.kid.length > 0 &&
      createHash("sha256").update(pub).digest("hex") === pin.sha256Fingerprint,
  );
  const api = new ForgeClient(config);
  const bridgeHeaders = {
    Authorization: `Bearer ${bridgeToken}`,
    "Content-Type": "application/json",
  };
  return startForge(db, {
    ...options,
    signer: new SigningService(signerOrigin, signerToken, pin),
    internal(req) {
      const a = Buffer.from(req.headers.get("x-catalog-service") ?? "");
      const b = Buffer.from(inboundToken);
      return a.length === b.length && timingSafeEqual(a, b);
    },
    async inventory(action, input, actorId) {
      ensure(input.instanceId === config.instanceId);
      const response = await bridgeRequest(`${bridgeOrigin}/internal/v1/${action}`, {
        method: "POST",
        headers: bridgeHeaders,
        body: JSON.stringify({
          opId: input.opId,
          userId: input.userId,
          instanceId: input.instanceId,
          targetUserEpoch: input.targetUserEpoch,
          actorId,
        }),
        signal: AbortSignal.timeout(3000),
      });
      return JSON.parse((await bounded(response, 4096)).toString("utf8"));
    },
    async transfer(t) {
      const headers = new Headers({
        Authorization: bridgeHeaders.Authorization,
        "X-Git-User": t.principal.actorId,
        "X-Git-Repository": t.repository.id,
        "X-Git-Owner": safePart(t.repository.owner),
        "X-Git-Name": safePart(t.repository.name),
      });
      if (t.preReceiveTicket) headers.set("X-Git-Ticket", t.preReceiveTicket);
      if (!t.advertise) headers.set("Content-Type", `application/x-${t.service}-request`);
      return bridgeRequest(`${bridgeOrigin}/internal/v1/git/${t.service}`, {
        method: t.advertise ? "GET" : "POST",
        body: t.body && new Uint8Array(t.body),
        headers,
        signal: AbortSignal.any([t.signal, AbortSignal.timeout(30000)]),
      });
    },
    publishObject: forgePackagePublisher(api),
  });
}
export function forgePackagePublisher(
  api: ForgeClient,
): import("../catalog/coordinator.js").PublishObject {
  const { config } = api;
  return async (orgId, slug, version, digest, bytes) => {
    const owner = z
      .object({ id: z.string().transform(decStr) })
      .parse(await api.json(`/orgs/${packageOrg}`, config.publisherToken));
    ensure(owner.id === orgId);
    const url = api.endpoint(
      `/api/packages/${packageOrg}/generic/${safePart(slug)}/${encodeURIComponent(version)}/${digest}.json`,
    );
    const request = (method: string) =>
      fetch(url, {
        method,
        redirect: "error",
        headers: {
          Authorization: `token ${config.publisherToken}`,
          "Content-Type": "application/octet-stream",
        },
        body: method === "PUT" ? bytes : undefined,
        signal: AbortSignal.timeout(5000),
      });
    const initial = await request("GET");
    if (initial.status === 404) {
      const response = await request("PUT");
      ensure(response.status === 201 || response.status === 409);
    } else {
      ensure(initial.ok);
      await initial.body?.cancel();
    }
    const saved = await bounded(await request("GET"), 65536);
    ensure(createHash("sha256").update(saved).digest("hex") === digest);
  };
}
