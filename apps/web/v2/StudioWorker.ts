import { boundWasm } from "./StudioWasmCheck";

// Every invocation gets a fresh worker, no imports and a fresh linear memory.
// Bound guest-declared limits before instantiation. The verified package remains
// immutable. Only the ephemeral worker's memory and table declarations are narrowed.
const endpoint = globalThis as unknown as {
  onmessage: (
    event: MessageEvent<{ code: Uint8Array<ArrayBuffer>; mib: number; input: unknown }>,
  ) => void;
  postMessage: (v: unknown) => void;
};
endpoint.onmessage = async ({ data: { code, mib, input } }) => {
  try {
    if (!Number.isInteger(mib) || mib < 1 || mib > 16 || code.length > 384 * 1024) throw Error();
    const bounded = boundWasm(code, mib * 16);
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
    endpoint.postMessage({ value: JSON.parse(json) });
  } catch {
    endpoint.postMessage({ error: true });
  }
};
