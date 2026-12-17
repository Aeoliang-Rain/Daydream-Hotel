import { webLightTheme } from "@fluentui/react-components";
// The host alone sees the file, its name, or its decryption material.
// DHCM1 has separate randomized AES-GCM blocks for the original and thumbnail.
// The descriptor is inside the authenticated message and is never an SDK result.
type Block = { key: string; size: number; sha256: string };
type Descriptor = { file: string; name: string; original: Block; thumbnail?: Block };
const limit = 16 * 1024 * 1024;
const invalid = () => Error("INVALID_PRIVATE_MEDIA");
const magic = new Uint8Array([68, 72, 67, 77, 49]);
const hash = async (bytes: Uint8Array<ArrayBuffer>) =>
  Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), (x) =>
    x.toString(16).padStart(2, "0"),
  ).join("");
const validName = (name: string) =>
  typeof name === "string" &&
  name.length > 0 &&
  name.length <= 240 &&
  !/[\p{Cc}\p{Cf}/\\]/u.test(name);
async function block(bytes: Uint8Array<ArrayBuffer>) {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  try {
    const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt"]);
    const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, bytes);
    const body = new Uint8Array(iv.length + encrypted.byteLength);
    body.set(iv);
    body.set(new Uint8Array(encrypted), iv.length);
    return {
      body,
      meta: { size: body.length, key: btoa(String.fromCharCode(...raw)), sha256: await hash(body) },
    };
  } finally {
    raw.fill(0);
    bytes.fill(0);
  }
}
async function open(bytes: Uint8Array<ArrayBuffer>, meta: Block) {
  if (
    !meta ||
    typeof meta.key !== "string" ||
    meta.key.length !== 44 ||
    bytes.length !== meta.size ||
    bytes.length < 29 ||
    (await hash(bytes)) !== meta.sha256
  )
    throw invalid();
  const raw = Uint8Array.from(atob(meta.key), (c) => c.charCodeAt(0));
  try {
    if (raw.length !== 32) throw invalid();
    const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
    const iv = bytes.subarray(0, 12);
    return new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, bytes.subarray(12)),
    );
  } finally {
    raw.fill(0);
  }
}
async function resized(source: Uint8Array<ArrayBuffer>, edge: number) {
  // Restrict the decoder to supported raster formats. Do not embed remote or active content.
  const header = String.fromCharCode(...source.subarray(0, 12));
  if (
    !header.startsWith("\x89PNG\r\n\x1a\n") &&
    !header.startsWith("\xff\xd8\xff") &&
    !(header.startsWith("RIFF") && header.endsWith("WEBP"))
  )
    throw invalid();
  const image = await createImageBitmap(new Blob([source]));
  try {
    if (image.width > 8192 || image.height > 8192 || image.width * image.height > 24 * 1024 * 1024)
      throw invalid();
    const scale = Math.min(1, edge / Math.max(image.width, image.height));
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(image.width * scale));
    canvas.height = Math.max(1, Math.round(image.height * scale));
    const painter = canvas.getContext("2d");
    if (!painter) throw invalid();
    try {
      painter.fillStyle = webLightTheme.colorNeutralBackground1;
      painter.fillRect(0, 0, canvas.width, canvas.height);
      painter.drawImage(image, 0, 0, canvas.width, canvas.height);
      return await new Promise<Blob>((resolve, reject) =>
        canvas.toBlob((b) => (b ? resolve(b) : reject(invalid())), "image/jpeg", 0.84),
      );
    } finally {
      canvas.width = canvas.height = 0;
    }
  } finally {
    image.close();
  }
}
export async function sealFile(source: File) {
  if (!(source instanceof File) || !source.size || source.size > limit || !validName(source.name))
    throw invalid();
  const bytes = new Uint8Array(await source.arrayBuffer());
  try {
    const thumbnail = source.type.startsWith("image/")
      ? await block(new Uint8Array(await (await resized(bytes, 192)).arrayBuffer()))
      : undefined;
    const original = await block(bytes);
    const header = new Uint8Array(14);
    header.set(magic);
    if (thumbnail) header[5] = 1;
    const view = new DataView(header.buffer);
    view.setUint32(6, original.body.length);
    view.setUint32(10, thumbnail?.body.length ?? 0);
    const body = new Blob([header, original.body, ...(thumbnail ? [thumbnail.body] : [])], {
      type: "application/ciphertext",
    });
    if (body.size > limit) throw invalid();
    return {
      body,
      describe: (file: string) =>
        JSON.stringify({
          file,
          name: source.name,
          original: original.meta,
          thumbnail: thumbnail?.meta,
        } satisfies Descriptor),
    };
  } finally {
    bytes.fill(0);
  }
}
export async function previewFile(stream: AsyncIterable<Uint8Array>, file: string, value: string) {
  const d = JSON.parse(value) as Descriptor;
  if (
    !d ||
    d.file !== file ||
    !validName(d.name) ||
    !Number.isSafeInteger(d.original?.size) ||
    d.original.size < 29 ||
    (d.thumbnail !== undefined &&
      (!Number.isSafeInteger(d.thumbnail?.size) ||
        d.thumbnail.size < 29 ||
        d.thumbnail.size > 256 * 1024))
  )
    throw invalid();
  const size = 14 + d.original.size + (d.thumbnail?.size ?? 0);
  if (size > limit) throw invalid();
  const encrypted = new Uint8Array(size);
  let offset = 0;
  for await (const chunk of stream) {
    if (offset + chunk.length > size) throw invalid();
    encrypted.set(chunk, offset);
    offset += chunk.length;
  }
  const view = new DataView(encrypted.buffer);
  if (
    offset !== size ||
    !magic.every((n, i) => encrypted[i] === n) ||
    encrypted[5] !== Number(!!d.thumbnail) ||
    view.getUint32(6) !== d.original.size ||
    view.getUint32(10) !== (d.thumbnail?.size ?? 0)
  )
    throw invalid();
  const orig = encrypted.subarray(14, 14 + d.original.size);
  if ((await hash(orig)) !== d.original.sha256) throw invalid();
  const render = async (large: boolean) => {
    const thumb = d.thumbnail;
    if (!thumb) throw invalid();
    const clear = large
      ? await open(orig, d.original)
      : await open(encrypted.subarray(14 + d.original.size), thumb);
    try {
      return await resized(clear, large ? 1280 : 192);
    } finally {
      clear.fill(0);
    }
  };
  return {
    name: d.name,
    bytes: d.original.size - 28,
    image: d.thumbnail ? render : undefined,
    original: async () => open(orig, d.original),
    dispose: () => encrypted.fill(0),
  };
}
export type PrivateFile = Awaited<ReturnType<typeof previewFile>>;
