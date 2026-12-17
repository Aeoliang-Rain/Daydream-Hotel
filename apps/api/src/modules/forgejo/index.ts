import { mkdir } from "node:fs/promises";
import type {
  AppMaintainerResolver,
  ForgeRevocationAdapter,
  StorageQuotaService,
} from "@daydream/contracts";
import type { AppDatabase } from "../../db/index.js";
import { Coordinator, type PublishObject, type SigningService } from "../catalog/coordinator.js";
import { PackageStorage } from "../catalog/pack.js";
import {
  type AllocateIdentity,
  type ForgeInventory,
  ForgeMaintainerResolver,
  ForgeRevocations,
  allocateForgeIdentity,
} from "./access.js";
import { ForgeClient, type ForgeSettings } from "./client.js";
import type { Tx } from "./common.js";
import { SmartHttp } from "./smart-http.js";

export interface ForgeBindings {
  validateData?: (app: string, job: import("../miniapps/generations.js").Job) => void;
  config: ForgeSettings;
  sources?: import("../catalog/sources.js").Source[];
  allocate?: AllocateIdentity;
  quota: StorageQuotaService<Tx>;
  directory: string;
  inventory: ForgeInventory;
  transfer: ConstructorParameters<typeof SmartHttp>[2];
  publishObject: PublishObject;
  signer: SigningService;
  register: (revoker: ForgeRevocationAdapter, resolver: AppMaintainerResolver) => void;
  internal: (req: Request) => boolean;
}
export async function startForge(db: AppDatabase, b: ForgeBindings) {
  const client = new ForgeClient(b.config);
  await client.bootstrap(db);
  await mkdir(b.directory, { recursive: true, mode: 0o700 });
  const coordinator = new Coordinator(
    db,
    client,
    new PackageStorage(db, b.quota, b.directory),
    b.signer,
    b.publishObject,
    b.validateData,
  );
  b.register(new ForgeRevocations(db, b.inventory), new ForgeMaintainerResolver(db, client));
  const gateway = new SmartHttp(db, client, b.transfer);
  let busy = false;
  const poll = setInterval(async () => {
    if (busy) return;
    busy = true;
    try {
      await coordinator.tick();
    } catch {
      console.error("Publication queue unavailable");
    } finally {
      busy = false;
    }
  }, 2500);
  poll.unref();
  return {
    client,
    coordinator,
    sources: b.sources,
    gateway,
    allocate: b.allocate ?? allocateForgeIdentity,
    internal: b.internal,
    stop: () => clearInterval(poll),
  };
}
