import { readFileSync } from "node:fs";
import { z } from "zod";
import type { AppConfig } from "../../config.js";
import type { AppDatabase } from "../../db/index.js";
import { Revocations } from "../oidc/revocation.js";
import { StorageQuota } from "../quota/index.js";
import { ensure } from "./common.js";
import type { ForgeControl } from "./control.js";

const secret = z.string().min(32);
const pin = z
  .object({
    kid: z.string().min(1),
    publicKeyBase64: z.string().length(44),
    sha256Fingerprint: z.string().regex(/^[a-f0-9]{64}$/),
  })
  .strict();
const settings = z
  .object({
    config: z
      .object({
        instanceId: z.string().uuid(),
        gitOrigin: z.string().url(),
        internalOrigin: z.string().url().optional(),
        readToken: secret,
        adminToken: secret,
        publisherToken: secret,
        publisherId: z.string().regex(/^[1-9]\d*$/),
        builderDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
        workflowDigest: z.string().regex(/^[a-f0-9]{64}$/),
        oidcSourceId: z.number().int().positive().optional(),
      })
      .strict(),
    signerOrigin: z.string().url(),
    bridgeOrigin: z.string().url(),
    signerToken: secret,
    bridgeToken: secret,
    inboundToken: secret,
    pin,
    sources: z
      .array(
        z
          .object({
            id: z.string().min(1),
            origin: z.string().url(),
            repository: z.string().optional(),
            redirects: z.array(z.string().url()).optional(),
            privateAddresses: z.record(z.array(z.string().ip())).optional(),
            token: z.string().optional(),
            trust: z.object({
              instanceId: z.string().min(1),
              roots: z.array(pin).min(1),
              endorsements: z.array(
                z.object({ payload: z.record(z.string()), signatureBase64: z.string() }),
              ),
            }),
          })
          .strict(),
      )
      .optional(),
  })
  .strict();

export function loadForgeSettings() {
  const path = z.string().min(1).parse(process.env.FORGE_CONTROL_FILE);
  const input = settings.parse(JSON.parse(readFileSync(path, "utf8")));
  ensure(new Set(input.sources?.map((s) => s.id)).size === (input.sources?.length ?? 0));
  return input;
}
export async function environmentBindings(db: AppDatabase, config: AppConfig) {
  const input = loadForgeSettings();
  ensure(
    input.config.instanceId === process.env.INSTANCE_ID &&
      input.config.gitOrigin === process.env.GIT_ORIGIN,
  );
  const revocations = new Revocations(db, config);
  const quota = new StorageQuota(db, config.uploadDir, config.instanceTimezone);
  const bindings: {
    maintainers?: Parameters<ForgeControl["register"]>[1];
    revocations: typeof revocations;
    quota: typeof quota;
  } = { revocations, quota };
  const internalOrigin = config.gitInternalOrigin ?? input.config.internalOrigin;
  const control: ForgeControl = {
    ...input,
    config: {
      ...input.config,
      ...(internalOrigin ? { internalOrigin } : {}),
    },
    directory: config.uploadDir,
    quota,
    sources: input.sources as ForgeControl["sources"],
    register(adapter, maintainers) {
      revocations.registerForgeRevocationAdapter(adapter);
      bindings.maintainers = maintainers;
    },
  };
  return { bindings, control };
}
