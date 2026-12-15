import { describePlugin } from "../packages/contracts/dist/index.js";
export async function fixture(
  slug = "sample",
  roomCode = "01",
  displayMode = "standard",
  css = "body{}",
  code = "export default function Room(){}",
) {
  const manifest = JSON.stringify({
    slug,
    roomCode,
    displayMode,
    version: "1.0.0-Beta",
    name: "Test",
    description: "Test fixture",
    category: "Tools",
    author: "Test",
    accentPreset: "amber",
    icon: "Box",
    sdk: ">=2.0.0 <3.0.0",
    wasiVersion: "none",
    permissions: { kv: true, members: true },
  });
  return { manifest, css, code, item: await describePlugin(manifest, code, css) };
}
