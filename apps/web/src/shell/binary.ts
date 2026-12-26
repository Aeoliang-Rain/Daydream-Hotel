const CANONICAL_BASE64_RE =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/][AQgw]==|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=)?$/;

export function isArrayBufferLike(value: unknown): value is ArrayBuffer {
  return (
    value instanceof ArrayBuffer || Object.prototype.toString.call(value) === "[object ArrayBuffer]"
  );
}

export function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunk) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunk));
  }
  return btoa(binary);
}

export function decodedBase64ByteLength(value: string): number {
  if (value.length === 0) return 0;
  const padding = value.endsWith("==") ? 2 : value.endsWith("=") ? 1 : 0;
  return (value.length / 4) * 3 - padding;
}

export function isCanonicalBase64(value: string): boolean {
  return CANONICAL_BASE64_RE.test(value);
}

export function decodeBase64Strict(value: string, maxBytes?: number): Uint8Array {
  if (typeof value !== "string") throw Error("INVALID_BASE64");
  if (maxBytes !== undefined) {
    const maxEncodedLength = Math.ceil(maxBytes / 3) * 4;
    if (value.length > maxEncodedLength) {
      throw Error("BASE64_TOO_LARGE");
    }
  }
  if (!CANONICAL_BASE64_RE.test(value)) throw Error("INVALID_BASE64");
  const expectedLength = decodedBase64ByteLength(value);
  if (maxBytes !== undefined && expectedLength > maxBytes) {
    throw Error("BASE64_TOO_LARGE");
  }
  if (expectedLength === 0) return new Uint8Array(0);
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

export function toOwnedArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  if (
    isArrayBufferLike(bytes.buffer) &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return bytes.buffer;
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function cloneToArrayBuffer(input: Uint8Array | ArrayBuffer): ArrayBuffer {
  if (isArrayBufferLike(input)) return input.slice(0);
  const copy = new Uint8Array(input.byteLength);
  copy.set(input);
  return copy.buffer;
}
