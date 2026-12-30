import type { BodyTrace } from "./browser/meter";

// Validate WebAssembly binary structure for Studio sandboxing and narrow
// linear memory / table limits before WebAssembly.compile. Rejects imports,
// start functions, exception tags, WasmGC types/opcodes, reference types,
// shared/64-bit memories, and unknown sections so untrusted guest binaries
// cannot bypass the 16 MiB linear-memory cap via V8's GC heap.
const ALLOWED_SECTIONS = new Set([0, 1, 3, 4, 5, 6, 7, 9, 10, 11, 12]);
const isNumericValType = (b: number | undefined) =>
  b === 0x7f || b === 0x7e || b === 0x7d || b === 0x7c;

export function boundWasm(
  wasm: Uint8Array<ArrayBuffer>,
  pages: number,
  trace?: BodyTrace[],
): Uint8Array<ArrayBuffer> {
  const bad = (): never => {
    throw Error("INVALID_WASM");
  };
  if (!Number.isInteger(pages) || pages < 1 || pages > 256) bad();
  if (
    wasm.length < 8 ||
    wasm[0] !== 0x00 ||
    wasm[1] !== 0x61 ||
    wasm[2] !== 0x73 ||
    wasm[3] !== 0x6d ||
    wasm[4] !== 0x01 ||
    wasm[5] !== 0x00 ||
    wasm[6] !== 0x00 ||
    wasm[7] !== 0x00
  ) {
    bad();
  }
  let i = 8;
  const byte = (limit: number) => {
    if (i >= limit) bad();
    return wasm[i++]!;
  };
  const readU32 = (limit: number) => {
    let n = 0;
    for (let shift = 0; shift <= 28; shift += 7) {
      const v = byte(limit);
      if (shift === 28 && (v & 0xf0) !== 0) bad();
      n += (v & 0x7f) * 2 ** shift;
      if (v < 0x80) return n;
    }
    return bad();
  };
  const skipSigned = (limit: number, maxBytes: number) => {
    for (let count = 0; count < maxBytes; count++) {
      const v = byte(limit);
      if (v < 0x80) return;
    }
    bad();
  };
  const readBlockType = (limit: number) => {
    const first = byte(limit);
    if (first === 0x40 || isNumericValType(first)) return;
    // Signed s33 type index (non-negative). Back up one byte and decode.
    if (first >= 0x40 && first < 0x80) bad();
    i -= 1;
    let value = 0;
    let shift = 0;
    for (let count = 0; count < 5; count++) {
      const b = byte(limit);
      value |= (b & 0x7f) << shift;
      shift += 7;
      if ((b & 0x80) === 0) {
        if ((b & 0x40) !== 0) bad(); // negative s33 not valid for MVP type index
        return;
      }
    }
    bad();
  };
  const walkInitExpr = (limit: number) => {
    while (i < limit) {
      const op = byte(limit);
      if (op === 0x0b) return;
      if (op === 0x23) {
        readU32(limit);
      } else if (op === 0x41) {
        skipSigned(limit, 5);
      } else if (op === 0x42) {
        skipSigned(limit, 10);
      } else if (op === 0x43) {
        if (i + 4 > limit) bad();
        i += 4;
      } else if (op === 0x44) {
        if (i + 8 > limit) bad();
        i += 8;
      } else {
        bad();
      }
    }
    bad();
  };
  const walkCode = (limit: number, start: number) => {
    const body: BodyTrace = { start, end: limit, blocks: [] };
    let split = true;
    let depth = 1;
    while (i < limit) {
      const op = byte(limit);
      if (trace) {
        if (split) body.blocks.push({ offset: i - 1, cost: 0 });
        body.blocks[body.blocks.length - 1]!.cost++;
        split = op <= 0x0f;
      }
      if (op === 0x00 || op === 0x01 || op === 0x0f || op === 0x1a || op === 0x1b) {
        continue;
      }
      if (op === 0x02 || op === 0x03 || op === 0x04) {
        readBlockType(limit);
        depth++;
        continue;
      }
      if (op === 0x05) {
        if (depth <= 1) bad();
        continue;
      }
      if (op === 0x0b) {
        depth--;
        if (depth === 0) break;
        continue;
      }
      if (op === 0x0c || op === 0x0d || op === 0x10) {
        readU32(limit);
        continue;
      }
      if (op === 0x0e) {
        const count = readU32(limit);
        for (let k = 0; k <= count; k++) readU32(limit);
        continue;
      }
      if (op === 0x11) {
        readU32(limit); // typeidx
        if (readU32(limit) !== 0) bad(); // tableidx 0 only
        continue;
      }
      if (op >= 0x20 && op <= 0x24) {
        readU32(limit);
        continue;
      }
      if (op >= 0x28 && op <= 0x3e) {
        readU32(limit); // align
        readU32(limit); // offset
        continue;
      }
      if (op === 0x3f || op === 0x40) {
        if (byte(limit) !== 0x00) bad();
        continue;
      }
      if (op === 0x41) {
        skipSigned(limit, 5);
        continue;
      }
      if (op === 0x42) {
        skipSigned(limit, 10);
        continue;
      }
      if (op === 0x43) {
        if (i + 4 > limit) bad();
        i += 4;
        continue;
      }
      if (op === 0x44) {
        if (i + 8 > limit) bad();
        i += 8;
        continue;
      }
      if (op >= 0x45 && op <= 0xc4) {
        continue;
      }
      if (op === 0xfc) {
        const sub = readU32(limit);
        if (sub <= 7) {
          // non-trapping float-to-int saturating conversions
          continue;
        }
        if (sub === 8) {
          // memory.init dataidx 0x00
          readU32(limit);
          if (byte(limit) !== 0x00) bad();
          continue;
        }
        if (sub === 9) {
          // data.drop dataidx
          readU32(limit);
          continue;
        }
        if (sub === 10) {
          // memory.copy 0x00 0x00
          if (byte(limit) !== 0x00 || byte(limit) !== 0x00) bad();
          continue;
        }
        if (sub === 11) {
          // memory.fill 0x00
          if (byte(limit) !== 0x00) bad();
          continue;
        }
        bad();
      }
      // Explicitly rejects 0xfb (WasmGC), 0xfd (SIMD), 0xfe (Atomics),
      // 0xd0-0xd6 (reference types), 0x06-0x0a/0x12-0x19 (exceptions/tail calls).
      bad();
    }
    if (depth !== 0 || i !== limit) bad();
    trace?.push(body);
  };

  const leb = (v: number) => (v < 128 ? [v] : [(v & 127) | 128, v >>> 7]);
  const parts: Uint8Array[] = [wasm.subarray(0, 8)];
  while (i < wasm.length) {
    const start = i;
    const id = wasm[i++]!;
    const size = readU32(wasm.length);
    const end = i + size;
    if (!ALLOWED_SECTIONS.has(id) || end > wasm.length) bad();
    if (id === 1) {
      const count = readU32(end);
      for (let t = 0; t < count; t++) {
        // Only MVP func (0x60) with numeric value types; reject WasmGC 0x4e/0x50/0x5e/0x5f.
        if (byte(end) !== 0x60) bad();
        const params = readU32(end);
        for (let k = 0; k < params; k++) if (!isNumericValType(byte(end))) bad();
        const results = readU32(end);
        for (let k = 0; k < results; k++) if (!isNumericValType(byte(end))) bad();
      }
      if (i !== end) bad();
      parts.push(wasm.subarray(start, end));
    } else if (id === 4 || id === 5) {
      if (readU32(end) !== 1) bad();
      const table = id === 4;
      if (table && byte(end) !== 0x70) bad();
      const flags = readU32(end);
      if (flags !== 0 && flags !== 1) bad();
      const minimum = readU32(end);
      const maximum = Math.min(
        table ? 4096 : pages,
        flags ? readU32(end) : Number.POSITIVE_INFINITY,
      );
      if (minimum > maximum || i !== end) bad();
      const fields = [1, ...(table ? [0x70] : []), 1, ...leb(minimum), ...leb(maximum)];
      parts.push(Uint8Array.of(id, fields.length, ...fields));
    } else if (id === 6) {
      const count = readU32(end);
      for (let g = 0; g < count; g++) {
        if (!isNumericValType(byte(end))) bad();
        const mut = byte(end);
        if (mut !== 0x00 && mut !== 0x01) bad();
        walkInitExpr(end);
      }
      if (i !== end) bad();
      parts.push(wasm.subarray(start, end));
    } else if (id === 9) {
      const count = readU32(end);
      for (let e = 0; e < count; e++) {
        const flags = readU32(end);
        if (flags === 0) {
          walkInitExpr(end);
          const fnCount = readU32(end);
          for (let k = 0; k < fnCount; k++) readU32(end);
        } else if (flags === 2) {
          if (readU32(end) !== 0) bad();
          walkInitExpr(end);
          if (byte(end) !== 0x00) bad();
          const fnCount = readU32(end);
          for (let k = 0; k < fnCount; k++) readU32(end);
        } else {
          bad();
        }
      }
      if (i !== end) bad();
      parts.push(wasm.subarray(start, end));
    } else if (id === 10) {
      const count = readU32(end);
      for (let f = 0; f < count; f++) {
        const bodySize = readU32(end);
        const bodyEnd = i + bodySize;
        if (bodyEnd > end) bad();
        const bodyStart = i;
        const localGroups = readU32(bodyEnd);
        for (let g = 0; g < localGroups; g++) {
          readU32(bodyEnd);
          if (!isNumericValType(byte(bodyEnd))) bad();
        }
        walkCode(bodyEnd, bodyStart);
      }
      if (i !== end) bad();
      parts.push(wasm.subarray(start, end));
    } else if (id === 11) {
      const count = readU32(end);
      for (let d = 0; d < count; d++) {
        const mode = readU32(end);
        if (mode === 0) {
          walkInitExpr(end);
        } else if (mode === 1) {
          // passive segment
        } else if (mode === 2) {
          if (readU32(end) !== 0) bad();
          walkInitExpr(end);
        } else {
          bad();
        }
        const len = readU32(end);
        if (i + len > end) bad();
        i += len;
      }
      if (i !== end) bad();
      parts.push(wasm.subarray(start, end));
    } else {
      parts.push(wasm.subarray(start, end));
      i = end;
    }
  }
  const raw = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let cursor = 0;
  for (const part of parts) {
    raw.set(part, cursor);
    cursor += part.length;
  }
  return raw;
}
