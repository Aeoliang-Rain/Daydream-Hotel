import { type Account, context } from "../../../platform/sdk/src/client";
import { native, post, rpc } from "./connection";

export interface Identity {
  instanceId: string;
  userId: string;
  deviceId: string;
  identitySignPubKeyBase64: string;
  identityDhPubKeyBase64: string;
  revokedAt: string | null;
}
export interface Current {
  generation: string;
  device: Identity;
}
export interface Entry {
  device: Identity;
  fingerprint: string;
  state: "trusted" | "pending";
}
export type Action = "enroll" | "approve" | "revoke" | "requestRecovery";
export interface Recovery {
  request: string;
  user: string;
  name: string;
  device: string;
  fingerprint: string;
  expires: string;
}
export function assertAccount(account: Account) {
  if (!native && account.context !== context()) throw Error("DEVICE_CHANGED");
}
export async function fingerprint(device: Identity) {
  const data = new TextEncoder().encode(JSON.stringify(device, Object.keys(device).sort()));
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, "0")).join("");
}

// Keep worker handles inside the trusted host. Never add this transport to the dream bridge.
export function operation<T>(account: Account, op: string, generation?: string, args?: unknown) {
  assertAccount(account);
  if (native)
    return post("device", {
      instance: account.instance,
      user: account.id,
      op,
      generation,
      args,
    }) as Promise<T>;
  if (!window.isSecureContext || typeof Worker === "undefined") throw Error("DEVICE_UNAVAILABLE");
  return new Promise<T>((resolve, reject) => {
    const worker = new Worker("./device/worker.js", { type: "module" });
    const timer = window.setTimeout(() => finish("DEVICE_UNAVAILABLE"), 15000);
    function finish(code?: string, value?: T) {
      clearTimeout(timer);
      worker.terminate();
      if (account.context !== context()) reject(Error("DEVICE_CHANGED"));
      else if (code) reject(Error(code));
      else resolve(value as T);
    }
    worker.onerror = () => finish("DEVICE_UNAVAILABLE");
    worker.onmessageerror = () => finish("DEVICE_UNAVAILABLE");
    worker.onmessage = ({ data }) => {
      if (data?.id === 1 && data.ok === true) finish(undefined, data.value);
      else finish(data?.code || "DEVICE_UNAVAILABLE");
    };
    worker.postMessage({
      id: 1,
      instance: account.instance,
      user: account.id,
      op,
      generation,
      args,
    });
  });
}
export function status(account: Account) {
  return operation<Current | null>(account, "status");
}
export function createIdentity(account: Account) {
  return operation<Current>(account, "create");
}
export function clearIdentity(account: Account, current: Current) {
  return operation<void>(account, "clear", current.generation);
}
export async function changeTrust(
  account: Account,
  current: Current,
  action: Action,
  target: Identity,
) {
  assertAccount(account);
  const challenge = await rpc<{ nonce: string }>("beginDevice", {
    signer: current.device.deviceId,
    action,
    target,
  });
  const signature = await operation<string>(account, "attest", current.generation, {
    action,
    target,
    challenge,
  });
  assertAccount(account);
  return rpc<{ request?: string; state: "pending" | "trusted" | "revoked" }>("confirmDevice", {
    nonce: challenge.nonce,
    signature,
  });
}
