// The first probe spends one authenticated local-module invocation.
// Continuations are private to this broker, rotate on every recheck, and
// cannot select another source, device, operation or precision.
export type DeviceAuth = {
  dreamCall?: string;
  startDevice?: string;
  deviceSession?: string;
  nextDevice?: string;
  endDevice?: true;
};

export function deviceGrant(dreamCall?: string) {
  let token: string | undefined;
  let ended = false;
  return {
    next(final = false): DeviceAuth {
      if (ended) throw Error("SESSION_CLOSED");
      const previous = token;
      if (final) {
        ended = true;
        token = undefined;
        return previous ? { deviceSession: previous, endDevice: true } : { dreamCall };
      }
      token = crypto.randomUUID();
      return previous
        ? { deviceSession: previous, nextDevice: token }
        : { dreamCall, startDevice: token };
    },
    finish(): DeviceAuth | undefined {
      return token && !ended ? this.next(true) : undefined;
    },
  };
}

export function revokedDevice(event: Event | undefined, permission: string) {
  const revoked: unknown = (event as CustomEvent | undefined)?.detail?.revoked;
  // A general session shutdown covers all automatic device grants.
  return (
    !Array.isArray(revoked) ||
    revoked.includes("all") ||
    revoked.includes("device") ||
    revoked.includes(permission)
  );
}
