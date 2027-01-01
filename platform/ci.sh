#!/usr/bin/env bash
# Build the platform against a disposable PostgreSQL database at the verified commit.
set -euo pipefail
: "${RUNNER_TEMP:?}" "${GITHUB_SHA:?}" "${TEST_DATABASE_URL:?}"
[[ "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
source platform/ci-pair.sh
bash platform/test-ci-pair.sh
# Check both deployment paths before building the native candidates.
docker compose version
python3 -I -B platform/compose/test_install.py
python3 -I -B platform/compose/test_routes.py
python3 -I -B platform/compose/test_verify.py
python3 -I -B platform/transfer/test_release.py
python3 -I -B platform/release/test_prepare_preview.py
python3 -I -B platform/checks/acceptance/test_cli.py
python3 -I -B platform/checks/acceptance/test_evidence.py
node --test platform/transfer/check-test-ports.mjs platform/checks/invite-site.test.mjs platform/checks/community-socket.test.mjs
export HOTEL_REVISION="$GITHUB_SHA"
export CARGO_TARGET_DIR="$RUNNER_TEMP/platform-target"
export RUSTFLAGS="--remap-path-prefix=$GITHUB_WORKSPACE=/source --remap-path-prefix=$HOME=/home/build"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export CARGO_PROFILE_RELEASE_OPT_LEVEL=2
export RUSTUP_TOOLCHAIN=1.100.1
rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal
out="$RUNNER_TEMP/platform-artifacts"
mkdir "$out"
pnpm exec tsc -p platform/sdk
node --test platform/sdk/test.mjs platform/sdk/program.test.mjs platform/sdk/agent.test.mjs
bash platform/device/build.sh
pnpm exec tsc -p apps/web/v2
pnpm test:web
node platform/check-identity-tools.mjs
node platform/check-identity-connections.mjs
npm pack ./platform/sdk --ignore-scripts --pack-destination "$out"
sdk="$RUNNER_TEMP/project-sdk"
mkdir -p "$sdk"
npm install --ignore-scripts --prefix "$sdk" --no-audit --no-fund "$out/daydream-sdk-0.7.0.tgz"
python3 -I -B platform/templates/package.py --out "$out" --cli "$sdk/node_modules/@daydream/sdk/bin/daydream.mjs"
python3 platform/guest-kit.py "$out/daydream-guest-0.7.0.zip" "$sdk/node_modules/@daydream/sdk/bin/daydream.mjs"
for product in traveler studio admin; do
  for version in 0.3.4 0.3.4-preview; do
  VITE_BUILD_VERSION="$version" VITE_PRODUCT="$product" pnpm --filter @daydream/web exec vite build --config v2/vite.config.mjs
  web="apps/web/v2/dist/$product"
  grep -q "data-product=\"$product\"" "$web/index.html"
  for file in device.js device_bg.wasm worker.js; do cmp "platform/device/dist/device/$file" "$web/device/$file"; done
  if [[ -d platform/device/dist/device/snippets ]]; then diff -ru platform/device/dist/device/snippets "$web/device/snippets"; fi
  test -s "$web/device/program.worker.js"
  python3 -I -B platform/transfer/check-device-routes.py "$web" platform/device/dist/device "$product" "$version"
  if [[ "$product" == studio ]]; then test -s "$web/device/StudioWorker.js"; fi
  for scene in day night; do test -s "$(find "$web/assets" -name "$scene-*.svg" -print -quit)"; done
  cp apps/web/v2/art/fonts/*txt "$web/"
  cp LICENSE THIRD-PARTY-NOTICES.txt "$web/"
  cp apps/web/node_modules/three/LICENSE "$web/THREE-LICENSE.txt"
  printf 'revision=%s\nproduct=%s\nversion=%s\nstatus=candidate\n' "$GITHUB_SHA" "$product" "$version" > "$web/BUILD"
  tar -C "$web" -czf "$out/$product-web-$version-candidate.tar.gz" .
  done
done
cd platform
# Test the two WASI reactors with the same runtime that executes guest modules.
rustup target add wasm32-wasip1
export DDH_WASI_FIXTURES="$RUNNER_TEMP/wasi-check"
mkdir -p "$DDH_WASI_FIXTURES"
for case_name in reactor clock; do
  rustc --edition 2024 --target wasm32-wasip1 --cfg "$case_name" -C opt-level=s -C panic=abort \
    fixtures/wasi_reactor.rs -o "$DDH_WASI_FIXTURES/$case_name.wasm"
done
cargo fetch --locked
cargo test --locked --offline
cargo test --locked --offline --lib -- --ignored --exact functions::tests::wasi_reactor_is_confined_to_the_guest_interface
cargo tree --locked --offline --edges normal --prefix none | sort -u > "$out/runtime-dependencies.txt"

build_channel() {
  local channel="$1" bin dir="$RUNNER_TEMP/daydream-$1"
  HOTEL_CHANNEL="$channel" cargo build --release --locked --offline --bins
  mkdir "$dir"
  for bin in hotel traveler studio admin identity hotel-transfer; do
    install -m755 "$CARGO_TARGET_DIR/release/$bin" "$dir/$bin"
    if grep -aFq "$GITHUB_WORKSPACE/" "$dir/$bin"; then exit 1; fi
    ldd "$dir/$bin" | grep -v 'linux-vdso' > "$out/$channel-$bin.ldd"
    if grep -q "not found" "$out/$channel-$bin.ldd"; then exit 1; fi
  done
}

build_stable() {
  build_channel stable
}

verify_channel() {
  local dir="$1"
  node verify.mjs "$dir"
  node check-native-access.mjs "$dir"
  node check-identity.mjs "$dir"
  node check-identity-flows.mjs "$dir"
  node transfer/check-prefix.mjs "$dir"
  node check-forge.mjs "$dir"
}

prepare_transfer_tests() {
  [[ "$TEST_DATABASE_URL" =~ ^postgres(ql)?://[^/]+@127\.0\.0\.1:[0-9]+/daydream_test$ ]]
  export TRANSFER_TEST_URL="${TEST_DATABASE_URL%/daydream_test}/postgres"
  export TRANSFER_TEST_DISPOSABLE=isolated
  export TEST_CREATOR_RUNTIME=1
}

verify_development() {
  export HOTEL_CHANNEL=development
  local dir="$RUNNER_TEMP/daydream-development" suite log
  verify_channel "$dir"
  # Distinct schemas still share database-level advisory locks.
  python3 -I -B ci_evidence.py discover
  for suite in verify-r1-presets.mjs verify-web-external-choices.mjs; do
    echo "Running $suite ($HOTEL_CHANNEL)"
    log=$(mktemp "$RUNNER_TEMP/selection-XXXXXXXX")
    node "$suite" "$dir" | tee "$log"
    python3 -I -B ci_evidence.py node "$suite" < "$log"
    rm -f -- "$log"
    echo "Passed $suite ($HOTEL_CHANNEL)"
  done
  prepare_transfer_tests
  if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    bash check-build-isolation.sh "$dir"
  else
    node check-builds.mjs "$dir"
  fi
  node verify-dream-identity.mjs "$dir"
  node verify-mls.mjs "$dir/hotel"
}

verify_stable() {
  export HOTEL_CHANNEL=stable
  verify_channel "$RUNNER_TEMP/daydream-stable"
}

verify_recovery() {
  export HOTEL_CHANNEL=development
  local dir="$RUNNER_TEMP/daydream-development"
  prepare_transfer_tests
  TRANSFER_STUDIO_DATA=1 node transfer/check-recovery.mjs "$dir/hotel"
  TRANSFER_STUDIO_DATA=0 node transfer/check-recovery.mjs "$dir/hotel"
  TRANSFER_STUDIO_DATA=0 TRANSFER_STORAGE=source-s3 node transfer/check-recovery.mjs "$dir/hotel"
}

# Finish copying and checking all development binaries before Cargo reuses the target.
build_channel development
ci_pair verify_development build_stable

# Recovery uses fresh databases and ports 20000–22999. Stable reserves ports
# below 32000. Run serially if the system may assign either range dynamically.
if [[ -r /proc/sys/net/ipv4/ip_local_port_range ]] &&
   read -r first_port _ < /proc/sys/net/ipv4/ip_local_port_range &&
   [[ "$first_port" =~ ^[0-9]+$ && "$first_port" -ge 32000 ]]; then
  ci_pair verify_stable verify_recovery
else
  (verify_recovery)
  (verify_stable)
fi

for channel in development stable; do
  export HOTEL_CHANNEL="$channel"
  dir="$RUNNER_TEMP/daydream-$channel"
  cp ../LICENSE release.json edge.conf "$dir/"
  python3 -I -B package-runtime-docs.py "$dir"
  cp identity/spow/LICENSE "$dir/SPOW-LICENSE.txt"
  cp ../apps/web/v2/art/fonts/NotoSansSC-OFL.txt "$dir/"
  cp identity/NOTICE.md "$dir/IDENTITY-NOTICE.md"
  printf 'commit=%s\nchannel=%s\nversion=0.3.4\nstatus=candidate\n' "$GITHUB_SHA" "$channel" > "$dir/BUILD"
  tar -C "$dir" -czf "$out/daydream-linux-x64-$channel-0.3.4-candidate.tar.gz" .
done
deploy="$RUNNER_TEMP/deploy-tools"
mkdir "$deploy"
cp ../LICENSE transfer/deploy/{release.py,routes.py,entry.py,entry.example.json,README.md,hotel.env.example,daydream-hotel.service,routes.disabled.json,routes.example.json} "$deploy/"
cp builder-role.sql builder.md forge-site.conf daydream-compiler.socket daydream-builder.service "$deploy/"
# systemd requires @ in the installed template. Repository paths exclude it.
install -m644 daydream-compiler.template.service "$deploy/daydream-compiler@.service"
printf 'commit=%s\nversion=0.3.4\nstatus=candidate\n' "$GITHUB_SHA" > "$deploy/BUILD"
tar -C "$deploy" -czf "$out/daydream-deploy-linux-0.3.4-candidate.tar.gz" .
# Optional isolated Rust node. Never mixed into the hotel runtime bundle.
rustnode="$RUNNER_TEMP/rust-node"
mkdir -p "$rustnode/src"
cp rust-node/{prepare.py,worker.py,README.md,Cargo.lock,daydream-rust.socket} "$rustnode/"
install -m644 rust-node/daydream-rust.template.service "$rustnode/daydream-rust@.service"
cp sdk-rust/{Cargo.toml,LICENSE} "$rustnode/"
cp sdk-rust/src/lib.rs "$rustnode/src/"
cp ../LICENSE "$rustnode/PLATFORM-LICENSE"
printf 'commit=%s\nversion=0.7.0\nstatus=candidate\n' "$GITHUB_SHA" > "$rustnode/BUILD"
tar -C "$rustnode" -czf "$out/daydream-rust-node-linux-x64-0.7.0-candidate.tar.gz" .
# Windows Studio setup files only, separate from Desktop installer channels.
python3 - "$out/daydream-studio-rust-windows-x64-0.7.0.zip" <<'PY'
import sys, zipfile
from pathlib import Path
with zipfile.ZipFile(sys.argv[1], "x") as z:
    def include(src, dest):
        z.writestr(zipfile.ZipInfo(dest), Path(src).read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    for src in ("Cargo.toml","LICENSE","src/lib.rs"):
        include("sdk-rust/"+src,src)
    for src in ("prepare-windows.py","Cargo.lock","Windows.md"):
        include("rust-node/"+src,src)
    include("../LICENSE","PLATFORM-LICENSE")
PY
cd "$out"
sha256sum ./* > SHA256SUMS
sha256sum -c SHA256SUMS
manifest_pin="$(sha256sum SHA256SUMS | cut -d' ' -f1)"
python3 -I -B "$GITHUB_WORKSPACE/platform/transfer/check-release.py" "$out" \
  --commit "$GITHUB_SHA" --pin "$manifest_pin"
