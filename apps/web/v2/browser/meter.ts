// The validator accepts only numeric MVP instructions and a small subset of
// bulk memory opcodes. It supplies exact instruction offsets after decoding
// every immediate. Charge each basic block on entry, including loop re-entry.
// A fresh guest instance has a private counter and no host callbacks.
export const fuel = 2_000_000;
export const counterName = "__ddh_remaining";
export type BodyTrace = { start: number; end: number; blocks: { offset: number; cost: number }[] };
function leb(input: number, signed = false) {
  let value = input;
  let more: boolean;
  const out = [];
  do {
    const byte = value & 127;
    value >>>= 7;
    more = !!value || (signed && (byte & 64) !== 0);
    out.push(more ? byte | 128 : byte);
  } while (more);
  return Uint8Array.from(out);
}
function join(parts: Uint8Array[]) {
  const size = parts.reduce((s, p) => s + p.length, 0);
  if (size > 8 * 1024 * 1024) throw Error("COMPUTE_LIMIT");
  const output = new Uint8Array(size);
  let pos = 0;
  for (const p of parts) {
    output.set(p, pos);
    pos += p.length;
  }
  return output;
}
function section(id: number, content: Uint8Array) {
  return [Uint8Array.of(id), leb(content.length), content];
}
function charge(global: Uint8Array, amount: number) {
  return join([
    Uint8Array.of(0x23),
    global,
    Uint8Array.of(0x41),
    leb(amount, true),
    Uint8Array.of(0x6b, 0x24),
    global,
    Uint8Array.of(0x23),
    global,
    // remaining < 0 signed, then trap
    Uint8Array.of(0x41, 0, 0x48, 0x04, 0x40, 0x00, 0x0b),
  ]);
}
export function meter(wasm: Uint8Array<ArrayBuffer>, traces: BodyTrace[]) {
  // Validate the complete original before adding an index that no guest may
  // reference. A malformed source must never become valid by instrumentation.
  if (!WebAssembly.validate(wasm)) throw Error("INVALID_WASM");
  const out: Uint8Array[] = [wasm.subarray(0, 8)];
  let cursor = 8;
  function read() {
    let n = 0;
    for (let k = 0; k <= 28; k += 7) {
      const value = wasm[cursor++];
      if (value === undefined) break;
      n += (value & 127) * 2 ** k;
      if (value < 128) return n;
    }
    throw Error("INVALID_WASM");
  }
  let index = leb(0);
  let global = false;
  let exported = false;
  const initializer = join([Uint8Array.of(0x7f, 1, 0x41), leb(fuel, true), Uint8Array.of(0x0b)]);
  while (cursor < wasm.length) {
    const start = cursor;
    const id = wasm[cursor++]!;
    const length = read();
    const end = cursor + length;
    if (end > wasm.length) throw Error("INVALID_WASM");
    if (!global && id > 6) {
      out.push(...section(6, join([leb(1), initializer])));
      global = true;
    }
    if (id === 6 || id === 7) {
      const count = read();
      const old = wasm.subarray(cursor, end);
      if (id === 6) {
        global = true;
        index = leb(count);
        out.push(...section(6, join([leb(count + 1), old, initializer])));
      } else {
        const name = new TextEncoder().encode(counterName);
        exported = true;
        out.push(
          ...section(
            7,
            join([leb(count + 1), old, leb(name.length), name, Uint8Array.of(3), index]),
          ),
        );
      }
    } else if (id === 10) {
      const count = read();
      if (!global || !exported || count !== traces.length) throw Error("INVALID_WASM");
      const bodies = [leb(count)];
      for (const trace of traces) {
        const n = read();
        const bound = cursor + n;
        if (cursor !== trace.start || bound !== trace.end || bound > end)
          throw Error("INVALID_WASM");
        const parts: Uint8Array[] = [];
        for (const { offset, cost } of trace.blocks) {
          if (offset < cursor || offset >= bound || !cost) throw Error("INVALID_WASM");
          parts.push(wasm.subarray(cursor, offset), charge(index, cost));
          cursor = offset;
        }
        parts.push(wasm.subarray(cursor, bound));
        const body = join(parts);
        bodies.push(leb(body.length), body);
        cursor = bound;
      }
      out.push(...section(10, join(bodies)));
    } else out.push(wasm.subarray(start, end));
    cursor = end;
  }
  if (!exported) throw Error("INVALID_WASM");
  return join(out);
}
