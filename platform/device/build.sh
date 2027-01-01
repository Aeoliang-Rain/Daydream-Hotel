#!/usr/bin/env bash
# Run at the repository root. Only generated runtime files go into Vite's public directory.
set -euo pipefail
: "${RUNNER_TEMP:?}" "${CARGO_TARGET_DIR:?}"
rustup target add wasm32-unknown-unknown
tool=0.2.130
case "$(uname -s)" in
    Linux) arch=x86_64-unknown-linux-musl; exe=
      digest=9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f ;;
    MINGW*|MSYS*) arch=x86_64-pc-windows-msvc; exe=.exe
      digest=844d23f1b56097549b936dd2e0d561fadebc1e8c9e985d5068b6b919654104ad ;;
    *) echo "Unsupported CI machine" >&2; exit 1 ;;
esac
tmp="$(mktemp -d)"
trap 'rm -f -- "$tmp/tool.tgz" "$tmp/wasm-bindgen$exe"; rmdir -- "$tmp"' EXIT
pkg=wasm-bindgen-$tool-$arch
curl --proto '=https' --proto-redir '=https' --max-time 120 --retry 4 -fsSL \
    "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/$tool/$pkg.tar.gz" -o "$tmp/tool.tgz"
printf '%s  %s\n' "$digest" "$tmp/tool.tgz" | sha256sum --check
tar -xzf "$tmp/tool.tgz" -C "$tmp" --strip-components 1 "$pkg/wasm-bindgen$exe"
manifest=platform/device/Cargo.toml
cargo fetch --locked --manifest-path "$manifest"
# Keep the real password cost and all assertions. Only optimize this test dependency.
cargo test --config profile.test.package.argon2.opt-level=2 --locked --offline --manifest-path "$manifest"
RUSTFLAGS='--cfg getrandom_backend="wasm_js"' cargo build --release --locked --offline --target wasm32-unknown-unknown --manifest-path "$manifest"
out=platform/device/dist/device
mkdir -p "$out"
"$tmp/wasm-bindgen$exe" --target web --no-typescript --out-name device --out-dir "$out" \
    "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/daydream_device.wasm"
if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int "$out/device_bg.wasm" -o "$out/device_bg.wasm"
fi
cp platform/device/worker.js "$out/"
node platform/device/check.mjs
