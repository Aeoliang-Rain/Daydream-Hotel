import { supportsLibrary } from "./index.js";

const encoder = new TextEncoder();
function label(value: unknown, limit: number) {
  return (
    typeof value === "string" &&
    value.trim().length > 0 &&
    encoder.encode(value).length <= limit &&
    !/[\p{Cc}\p{Cs}]/u.test(value)
  );
}
function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
function sorted(row: Record<string, unknown>) {
  return Object.fromEntries(
    Object.keys(row)
      .sort()
      .map((k) => [k, row[k]]),
  );
}
/** Verify the exact library/1 body. Do not fill absent optional fields,
 * reinterpret an SDK package version as a protocol, or trust the catalog view. */
export async function verifyLibrary(value: unknown, digest: string, allowed?: readonly number[]) {
  if (
    !object(value) ||
    !supportsLibrary(value, allowed) ||
    !Object.keys(value).every((k) =>
      [
        "format",
        "version",
        "sdk",
        "protocolVersion",
        "manifestVersion",
        "sdkVersion",
        "books",
      ].includes(k),
    ) ||
    typeof value.version !== "string" ||
    !/^[a-zA-Z0-9.+-]{1,48}$/.test(value.version) ||
    !Array.isArray(value.books) ||
    value.books.length === 0 ||
    value.books.length > 100
  )
    throw Error("INVALID_PACKAGE");
  const books = value.books.map((book) => {
    if (
      !object(book) ||
      Object.keys(book).length !== 2 ||
      !label(book.title, 240) ||
      !label(book.author, 160)
    )
      throw Error("INVALID_PACKAGE");
    return sorted(book);
  });
  // The builder canonicalizes JSON objects by key before signing the digest.
  // Only the fixed ASCII keys of the data-only library adapter are accepted.
  const body = encoder.encode(JSON.stringify(sorted({ ...value, books })));
  if (body.length > 32768) throw Error("INVALID_PACKAGE");
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", body));
  if (Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("") !== digest)
    throw Error("PACKAGE_DIGEST_MISMATCH");
}
