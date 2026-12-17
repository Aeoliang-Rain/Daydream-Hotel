// Every invocation gets a fresh worker, no imports and a fresh linear memory.
// Bound guest-declared limits before instantiation. The verified package remains
// immutable. Only the ephemeral worker's memory and table declarations are narrowed.
function limits(wasm: Uint8Array<ArrayBuffer>, pages: number) {
  let i = 8;
  const bad = () => {
    throw Error("INVALID_WASM");
  };
  const read = () => {
    let n = 0;
    for (let shift = 0; shift <= 28; shift += 7) {
      const v = wasm[i++];
      if (v === undefined) return bad();
      n += (v & 127) * 2 ** shift;
      if (v < 128) return n;
    }
    return bad();
  };
  const leb = (v: number) => (v < 128 ? [v] : [(v & 127) | 128, v >>> 7]);
  const parts: Uint8Array[] = [wasm.subarray(0, 8)];
  while (i < wasm.length) {
    const start = i;
    const id = wasm[i++];
    const size = read();
    const end = i + size;
    if (id === 2 || id === 8 || end > wasm.length) bad();
    if (id === 4 || id === 5) {
      if (read() !== 1) bad();
      const table = id === 4;
      if (table && wasm[i++] !== 112) bad();
      const flags = read();
      if (flags !== 0 && flags !== 1) bad();
      const minimum = read();
      const maximum = Math.min(table ? 4096 : pages, flags ? read() : Number.POSITIVE_INFINITY);
      if (minimum > maximum || i !== end) bad();
      const fields = [1, ...(table ? [112] : []), 1, ...leb(minimum), ...leb(maximum)];
      parts.push(Uint8Array.of(id, fields.length, ...fields));
    } else parts.push(wasm.subarray(start, end));
    i = end;
  }
  const raw = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let cursor = 0;
  for (const part of parts) {
    raw.set(part, cursor);
    cursor += part.length;
  }
  return raw;
}

const endpoint = globalThis as unknown as {
  onmessage: (
    event: MessageEvent<{ code: Uint8Array<ArrayBuffer>; mib: number; input: unknown }>,
  ) => void;
  postMessage: (v: unknown) => void;
};
endpoint.onmessage = async ({ data: { code, mib, input } }) => {
  try {
    if (
      !Number.isInteger(mib) ||
      mib < 1 ||
      mib > 16 ||
      code.length > 384 * 1024 ||
      !WebAssembly.validate(code)
    )
      throw Error();
    const module = await WebAssembly.compile(limits(code, mib * 16));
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
export {};
