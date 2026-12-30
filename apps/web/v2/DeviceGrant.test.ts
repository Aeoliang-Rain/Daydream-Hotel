import { expect, it } from "vitest";
import { deviceGrant, revokedDevice } from "./DeviceGrant";

it("rotates continuations, spends the local-module ticket only once, and cannot restart", () => {
  const grant = deviceGrant("ticket");
  const start = grant.next();
  expect(start).toEqual({ dreamCall: "ticket", startDevice: expect.any(String) });
  const next = grant.next();
  expect(next).toEqual({ deviceSession: start.startDevice, nextDevice: expect.any(String) });
  expect(next.nextDevice).not.toBe(start.startDevice);
  expect(grant.finish()).toEqual({ deviceSession: next.nextDevice, endDevice: true });
  expect(grant.finish()).toBeUndefined();
  expect(() => grant.next()).toThrow("SESSION_CLOSED");
  const status = deviceGrant("status");
  expect(status.next(true)).toEqual({ dreamCall: "status" });
  expect(status.finish()).toBeUndefined();
});
it("matches the exact permission while preserving aggregate revocation", () => {
  const event = (...revoked: string[]) =>
    new CustomEvent("hotel-device-revoked", { detail: { revoked } });
  expect(revokedDevice(event("notifications"), "singleLocation")).toBe(false);
  expect(revokedDevice(event("continuousLocation"), "singleLocation")).toBe(false);
  expect(revokedDevice(event("singleLocation"), "singleLocation")).toBe(true);
  expect(revokedDevice(event("device"), "notifications")).toBe(true);
  expect(revokedDevice(undefined, "notifications")).toBe(true);
});
