import { webLightTheme } from "@fluentui/react-components";
import { openMedia, packMedia } from "../../../platform/sdk/src/private-media";
const invalid = () => Error("INVALID_PRIVATE_MEDIA");
export async function resized(source: Uint8Array<ArrayBuffer>, edge: number) {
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
export function sealFile(source: File) {
  return packMedia(source, resized);
}
export function previewFile(stream: AsyncIterable<Uint8Array>, file: string, value: string) {
  return openMedia(stream, file, value, resized);
}
export type PrivateFile = Awaited<ReturnType<typeof previewFile>>;
