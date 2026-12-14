import type {
  EncryptedMediaCleartextDescriptor as Descriptor,
  UploadEncryptedChatMediaResponse as Receipt,
} from "@daydream/contracts";
import { chatMedia, chatObjectUrl, currentSession } from "@daydream/sdk/host";
import { type Bytes, aes, b64, bytes, check, hash, random } from "./crypto";

export function preflight(files: File[]) {
  check(
    files.length <= 4 && files.reduce((sum, file) => sum + file.size, 0) <= 10485760,
    "最多 4 件，合计不超过 10 MiB",
  );
}
type Decoder = {
  tracks: { ready: Promise<void>; selectedTrack: { frameCount: number } };
  decode(options: { frameIndex: number }): Promise<{ image: VideoFrame }>;
  close(): void;
};
// Keep only the still-image chunks emitted by the canvas encoder. Browsers may add a color profile.
function pixelsOnly(webp: Bytes) {
  const view = new DataView(webp.buffer, webp.byteOffset, webp.byteLength);
  const fourcc = (i: number) => String.fromCharCode(...webp.subarray(i, i + 4));
  check(
    fourcc(0) === "RIFF" && fourcc(8) === "WEBP" && view.getUint32(4, true) + 8 === webp.length,
  );
  let to = 12;
  let pixels = false;
  for (let i = 12; i < webp.length; ) {
    check(i + 8 <= webp.length);
    const length = view.getUint32(i + 4, true);
    const end = i + 8 + length + (length % 2);
    check(end <= webp.length);
    const name = fourcc(i);
    if (["VP8X", "ALPH", "VP8 ", "VP8L"].includes(name)) {
      if (name === "VP8X") {
        check(length === 10);
        webp[i + 8] = view.getUint8(i + 8) & 0x10;
      }
      if (name === "VP8 " || name === "VP8L") pixels = true;
      webp.copyWithin(to, i, end);
      to += end - i;
    }
    i = end;
  }
  check(pixels);
  view.setUint32(4, to - 8, true);
  webp.fill(0, to);
  return webp.subarray(0, to);
}
async function redraw(raw: Bytes, type: string) {
  const DecoderClass = (
    globalThis as typeof globalThis & {
      ImageDecoder?: new (options: {
        data: Bytes;
        type: string;
        preferAnimation: boolean;
      }) => Decoder;
    }
  ).ImageDecoder;
  check(
    DecoderClass &&
      ["image/jpeg", "image/png", "image/gif", "image/webp", "image/avif"].includes(type),
    "当前设备不能安全处理此图片",
  );
  const decoder = new DecoderClass({ data: raw, type, preferAnimation: true });
  let pixels = 0;
  try {
    await decoder.tracks.ready;
    const count = decoder.tracks.selectedTrack?.frameCount ?? 0;
    check(count >= 1 && count <= 60, "图片最多 60 帧");
    let first: OffscreenCanvas | undefined;
    for (let i = 0; i < count; i++) {
      const { image } = await decoder.decode({ frameIndex: i });
      try {
        const w = image.displayWidth;
        const h = image.displayHeight;
        pixels += w * h;
        check(w > 0 && h > 0 && pixels <= 36000000, "图片累计像素超限");
        if (i === 0) {
          const ratio = Math.min(1, 2560 / Math.max(w, h));
          first = new OffscreenCanvas(
            Math.max(1, Math.floor(w * ratio)),
            Math.max(1, Math.floor(h * ratio)),
          );
          const ctx = first.getContext("2d");
          check(ctx);
          ctx.drawImage(image, 0, 0, first.width, first.height);
        }
      } finally {
        image.close();
      }
    }
    check(first);
    const encode = async (canvas: OffscreenCanvas, max: number) => {
      for (const quality of [0.9, 0.78, 0.6, 0.42, 0.25]) {
        const blob = await canvas.convertToBlob({ type: "image/webp", quality });
        check(blob.type === "image/webp");
        const bytes = pixelsOnly(new Uint8Array(await blob.arrayBuffer()));
        if (bytes.length + 28 <= max) return bytes;
        bytes.fill(0);
      }
      throw new Error("压缩后图片仍超限");
    };
    const scale = Math.min(1, 192 / Math.max(first.width, first.height));
    const thumb = new OffscreenCanvas(
      Math.max(1, Math.round(first.width * scale)),
      Math.max(1, Math.round(first.height * scale)),
    );
    const ctx = thumb.getContext("2d");
    check(ctx);
    ctx.drawImage(first, 0, 0, thumb.width, thumb.height);
    return {
      orig: await encode(first, 4194304),
      thumb: await encode(thumb, 20480),
      width: first.width,
      height: first.height,
    };
  } finally {
    decoder.close();
  }
}
async function block(data: Bytes) {
  const key = random();
  const iv = random(12);
  try {
    const body = new Uint8Array(data.length + 28);
    body.set(iv);
    body.set(await aes("encrypt", key, iv, data), 12);
    return { body, key: b64(key), iv: b64(iv), hash: hash(body) };
  } finally {
    key.fill(0);
    data.fill(0);
  }
}
export async function prepare(files: File[]) {
  preflight(files);
  const uploads = [];
  for (const file of files) {
    const raw = new Uint8Array(await file.arrayBuffer());
    const magic = Array.from(raw.slice(0, 12), (x) => String.fromCharCode(x)).join("");
    const detected = magic.startsWith("\xff\xd8")
      ? "image/jpeg"
      : magic.startsWith("\x89PNG")
        ? "image/png"
        : magic.startsWith("GIF8")
          ? "image/gif"
          : magic.endsWith("WEBP")
            ? "image/webp"
            : magic.includes("ftypavi")
              ? "image/avif"
              : file.type;
    const image = detected.startsWith("image/") ? await redraw(raw, detected) : null;
    const orig = await block(image?.orig ?? raw);
    const thumb = image ? await block(image.thumb) : null;
    raw.fill(0);
    const n = orig.body.length;
    const t = thumb?.body.length ?? 0;
    check(n <= (thumb ? 4194304 : 10485788) && t <= 20480);
    const header = new Uint8Array(14);
    header.set([68, 72, 67, 77, 49, t ? 1 : 0]);
    const view = new DataView(header.buffer);
    view.setUint32(6, n);
    view.setUint32(10, t);
    const request = {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Daydream-Idempotency-Key": crypto.randomUUID(),
        "X-Daydream-Media-Declare": `orig=${n};thumb=${t}`,
      },
      body: new Blob([header, orig.body, ...(thumb ? [thumb.body] : [])]),
    };
    const describe = (r: Receipt): Descriptor => {
      check(
        r.origCipherSize === n &&
          r.origCipherSha256 === orig.hash &&
          r.thumbCipherSize === t &&
          r.thumbCipherSha256 === (thumb?.hash ?? null),
      );
      return {
        mediaId: r.mediaId,
        mediaKind: image ? "image" : "file",
        originalFileName: file.name,
        mimeType: image ? "image/webp" : file.type,
        origKeyBase64: orig.key,
        origIvBase64: orig.iv,
        origCipherSize: n,
        origCipherSha256: orig.hash,
        ...(thumb && image
          ? {
              width: image.width,
              height: image.height,
              thumbKeyBase64: thumb.key,
              thumbIvBase64: thumb.iv,
              thumbCipherSize: t,
              thumbCipherSha256: thumb.hash,
            }
          : {}),
      };
    };
    uploads.push({ request, describe });
  }
  return uploads;
}
export async function openMedia(
  id: string,
  d: Descriptor,
  thumbnail: boolean,
  signal: AbortSignal,
) {
  const session = currentSession();
  const blob = await chatMedia(d.mediaId, thumbnail ? "thumbnail" : "original", signal);
  const cipher = new Uint8Array(await blob.arrayBuffer());
  const key = thumbnail ? d.thumbKeyBase64 : d.origKeyBase64;
  const iv = thumbnail ? d.thumbIvBase64 : d.origIvBase64;
  check(
    key &&
      iv &&
      cipher.length === (thumbnail ? d.thumbCipherSize : d.origCipherSize) &&
      hash(cipher) === (thumbnail ? d.thumbCipherSha256 : d.origCipherSha256) &&
      b64(cipher.subarray(0, 12)) === iv,
  );
  const secret = bytes(key, 32);
  try {
    const value = await aes("decrypt", secret, bytes(iv, 12), cipher.subarray(12));
    signal.throwIfAborted();
    check(session === currentSession());
    return chatObjectUrl(
      id,
      new Blob([value], {
        type: d.mediaKind === "image" ? "image/webp" : "application/octet-stream",
      }),
    );
  } finally {
    secret.fill(0);
  }
}
