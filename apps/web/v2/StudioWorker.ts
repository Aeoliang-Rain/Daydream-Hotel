import { boundWasm } from "./StudioWasmCheck";
import { type BodyTrace, counterName, fuel, meter } from "./browser/meter";

// Every invocation gets a fresh worker, no imports and a fresh linear memory.
// Bound guest-declared limits before instantiation. The verified package remains
// immutable. Only the ephemeral worker's memory and table declarations are narrowed.
const endpoint = globalThis as unknown as {
  onmessage: (
    event: MessageEvent<{
      code: Uint8Array<ArrayBuffer>;
      mib: number;
      input: unknown;
      metered?: boolean;
    }>,
  ) => void;
  postMessage: (v: unknown) => void;
};
endpoint.onmessage = async ({ data: { code, mib, input, metered } }) => {
  try {
    if (!Number.isInteger(mib) || mib < 1 || mib > 16 || code.length > 384 * 1024) throw Error();
    let bounded = boundWasm(code, mib * 16);
    if (metered === true) {
      const trace: BodyTrace[] = [];
      // Trace the final, bounded bytes. Narrowing a memory declaration can
      // change the offsets of every instruction that follows it.
      boundWasm(bounded, mib * 16, trace);
      bounded = meter(bounded, trace);
    }
    if (!WebAssembly.validate(bounded)) throw Error();
    const module = await WebAssembly.compile(bounded);
    if (WebAssembly.Module.imports(module).length) throw Error();
    const result = await WebAssembly.instantiate(module, {});
    const { memory, ddh_input: reserve, ddh_invoke: invoke } = result.exports;
    if (
      !(memory instanceof WebAssembly.Memory) ||
      typeof reserve !== "function" ||
      typeof invoke !== "function"
    )
      throw Error();
    if (input === undefined) {
      endpoint.postMessage({ value: { value: true } });
      return;
    }
    const body = new TextEncoder().encode(JSON.stringify(input));
    if (body.length > 131072) throw Error();
    const address = reserve(body.length);
    if (!Number.isInteger(address) || address <= 0) throw Error();
    new Uint8Array(memory.buffer, address, body.length).set(body);
    const pair = invoke();
    if (typeof pair !== "bigint" || pair <= 0n) throw Error();
    const ptr = Number(pair >> 32n);
    const len = Number(pair & 4294967295n);
    if (!ptr || !len || len > 65536) throw Error();
    const json = new TextDecoder("utf-8", { fatal: true }).decode(
      new Uint8Array(memory.buffer, ptr, len),
    );
    if (metered === true) {
      const counter = result.exports[counterName];
      if (!(counter instanceof WebAssembly.Global) || counter.value < 0 || counter.value > fuel)
        throw Error();
      endpoint.postMessage({ value: JSON.parse(json), fuel: fuel - counter.value });
    } else endpoint.postMessage({ value: JSON.parse(json) });
  } catch (e) {
    endpoint.postMessage({
      error: metered && e instanceof WebAssembly.RuntimeError ? "COMPUTE_LIMIT" : true,
    });
  }
};
