import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

// Both fixtures use the same public, signed frontend contract as published dreams.
// The first exercises live state and unsaved input. The second scrolls independently.
function sample(source) {
  const pkg = JSON.parse(
    readFileSync(new URL("../fixtures/programs/manual/dream.json", import.meta.url), "utf8"),
  );
  const bytes = Buffer.from(source);
  const layer = pkg.layers.main;
  pkg.version = layer.version = "1.0.0";
  layer.body = bytes.toString("base64url");
  layer.sha256 = createHash("sha256").update(bytes).digest("hex");
  return pkg;
}

export function workspaceSamples() {
  return [
    sample(`var Dream = {
      view(state) {
        return { title: "旅途手记", text: "第 " + (state.step || 0) + " 站",
          input: { label: "旅途草稿", limit: 2000, revision: 0 },
          actions: [{ id: "step", label: "继续记录" }] };
      },
      interact(id, state) { return { state: { step: (state.step || 0) + 1 } }; }
    };`),
    sample(`var Dream = {
      view() {
        const text = Array.from({ length: 24 }, (_, i) =>
          "第 " + (i + 1) + " 夜\\n云海天文台\\n观察月亮的位置、明暗与星光。\\n"
        ).join("\\n");
        return { title: "星空年鉴", text, actions: [] };
      },
      interact() { return { state: {} }; }
    };`),
  ];
}
