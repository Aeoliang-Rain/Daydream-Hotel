export const wasiUnavailable = () =>
  ({
    ok: false,
    degraded: true,
    code: "CAPABILITY_UNAVAILABLE",
    capability: "wasi.compute",
  }) as const;
export type WasiCallResult =
  | ReturnType<typeof wasiUnavailable>
  | { ok: true; result: unknown }
  | { ok: false; code: string };
export async function invokeWasi(exportName: string, args: number[] = []): Promise<WasiCallResult> {
  if (
    !/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.test(exportName) ||
    args.length > 32 ||
    !args.every(Number.isFinite)
  )
    throw Error("Invalid compute call");
  const event = new CustomEvent("daydream:wasi", {
    cancelable: true,
    detail: { exportName, args, reply: undefined as Promise<WasiCallResult> | undefined },
  });
  if (typeof document === "undefined" || document.dispatchEvent(event) || !event.detail.reply)
    return wasiUnavailable();
  return event.detail.reply;
}
