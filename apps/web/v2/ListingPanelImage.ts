const maxBytes = 6 * 1024 * 1024;
const maxEdge = 8192;
const maxPixels = 4096 * 4096;

function reject(): never {
  throw new Error("INVALID_LISTING");
}

function check(width: number, height: number) {
  if (!width || !height || width > maxEdge || height > maxEdge || width * height > maxPixels)
    reject();
}

// Header inspection only. The browser still owns decoding and format validation.
function jpeg(view: DataView) {
  if (view.getUint16(0) !== 0xffd8) reject();
  let i = 2;
  while (i < view.byteLength) {
    if (view.getUint8(i++) !== 0xff) reject();
    while (view.getUint8(i) === 0xff) ++i;
    const marker = view.getUint8(i++);
    if (marker === 0xda || marker === 0xd9) reject();
    const length = view.getUint16(i);
    if (length < 2 || i + length > view.byteLength) reject();
    // Skip metadata and tables by segment length until the start of frame.
    if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker)) {
      if (length < 8) reject();
      return check(view.getUint16(i + 5), view.getUint16(i + 3));
    }
    i += length;
  }
  reject();
}

function webp(view: DataView) {
  if (view.getUint32(0) !== 0x52494646 || view.getUint32(8) !== 0x57454250) reject();
  const end = view.getUint32(4, true) + 8;
  if (end > view.byteLength) reject();
  for (let i = 12; i + 8 <= end; ) {
    const kind = view.getUint32(i);
    const length = view.getUint32(i + 4, true);
    const offset = i + 8;
    if (offset + length > end) reject();
    if (kind === 0x56503820) {
      // VP8
      if (length < 10 || (view.getUint32(offset + 2) & 0xffffff) !== 0x9d012a) reject();
      return check(
        view.getUint16(offset + 6, true) & 0x3fff,
        view.getUint16(offset + 8, true) & 0x3fff,
      );
    }
    if (kind === 0x5650384c) {
      // VP8L
      if (length < 5 || view.getUint8(offset) !== 0x2f) reject();
      const size = view.getUint32(offset + 1, true);
      return check((size & 0x3fff) + 1, ((size >>> 14) & 0x3fff) + 1);
    }
    if (kind === 0x56503858) {
      // VP8X canvas, followed by frame data
      if (length !== 10 || i !== 12) reject();
      const size = (at: number) => view.getUint16(at, true) + (view.getUint8(at + 2) << 16) + 1;
      check(size(offset + 4), size(offset + 7));
      if (view.getUint8(offset) & 2) return; // Animation uses the declared canvas.
    }
    i = offset + length + (length & 1);
  }
  reject();
}

async function preflight(file: File) {
  if (
    !["image/png", "image/jpeg", "image/webp"].includes(file.type) ||
    !file.size ||
    file.size > maxBytes
  )
    reject();
  const view = new DataView(await file.arrayBuffer());
  try {
    if (file.type === "image/jpeg") return jpeg(view);
    if (file.type === "image/webp") return webp(view);
    if (
      view.byteLength < 33 ||
      view.getUint32(0) !== 0x89504e47 ||
      view.getUint32(4) !== 0x0d0a1a0a ||
      view.getUint32(8) !== 13 ||
      view.getUint32(12) !== 0x49484452
    )
      reject();
    check(view.getUint32(16), view.getUint32(20));
  } catch (error) {
    if (error instanceof RangeError) reject();
    throw error;
  }
}

export async function scaledListingImage(file: File, icon: boolean, signal: AbortSignal) {
  signal.throwIfAborted();
  await preflight(file);
  signal.throwIfAborted();
  const img = await createImageBitmap(file).catch(reject);
  let canvas: HTMLCanvasElement | undefined;
  try {
    signal.throwIfAborted();
    check(img.width, img.height);
    const ratio = Math.min(1, (icon ? 96 : 1120) / Math.max(img.width, img.height));
    canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(img.width * ratio));
    canvas.height = Math.max(1, Math.round(img.height * ratio));
    const ctx = canvas.getContext("2d");
    if (!ctx) reject();
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    return icon ? canvas.toDataURL("image/png") : canvas.toDataURL("image/jpeg", 0.76);
  } finally {
    img.close();
    if (canvas) {
      canvas.width = 0;
      canvas.height = 0;
    }
  }
}
