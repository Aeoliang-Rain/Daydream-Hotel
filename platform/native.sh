#!/usr/bin/env bash
set -euo pipefail
: "${GITHUB_SHA:?}" "${GITHUB_RUN_NUMBER:?}" "${RUNNER_TEMP:?}"
[[ "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
target="$1"
source platform/ci-pair.sh
bash platform/test-ci-pair.sh
# The SDK is already built. This no-emit check needs no generated device assets.
pnpm exec tsc -p apps/web/v2
export RUSTUP_TOOLCHAIN=1.100.1
rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal
if [[ "$target" == android ]]; then rustup target add aarch64-linux-android; fi
export HOTEL_REVISION="$GITHUB_SHA"
export CARGO_TARGET_DIR="$PWD/platform/host/target"
if [[ "$target" == windows ]]; then export CARGO_TARGET_DIR="$(pwd -W)/platform/host/target"; fi
out="$PWD/platform/host/dist"
mkdir "$out"
cargo fetch --manifest-path platform/host/Cargo.toml --locked
# Keep the real password cost and all assertions. Only optimize this test dependency.
cargo test --config profile.test.package.argon2.opt-level=2 --manifest-path platform/host/Cargo.toml --locked --offline -- --test-threads=1
bash platform/device/build.sh
check_android_jni() {
  local library="$1" report="$2" method
  llvm-readelf --wide --dyn-symbols "$library" > "$report"
  for method in HotelActivity_start HotelActivity_stop HotelActivity_windowSession SystemVerification_nativeBind NetworkMonitor_networkChanged \
      ProtectedChannel_status ProtectedChannel_exchange ProtectedChannel_release; do
    awk -v symbol="Java_org_daydream_nativeapp_$method" '
      $4 == "FUNC" && $5 == "GLOBAL" && $7 != "UND" && $8 == symbol { found = 1 }
      END { exit !found }
    ' "$report"
  done
}
case "$target" in
  windows)
    products=(traveler studio admin)
    cargo build --manifest-path platform/host/Cargo.toml --locked --offline --release --bin daydream
    ;;
  android)
    products=(traveler admin)
    export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
    export PATH="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
    export CC_aarch64_linux_android=aarch64-linux-android29-clang AR_aarch64_linux_android=llvm-ar
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=aarch64-linux-android29-clang
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
    cargo build --manifest-path platform/host/Cargo.toml --target aarch64-linux-android --lib --locked --release --offline
    shared="$CARGO_TARGET_DIR/aarch64-linux-android/release/libdaydream_native.so"
    check_android_jni "$shared" "$RUNNER_TEMP/android-exports"
    ;;
  *) exit 2;;
esac

package_candidates() {
  local channel product version web file scene
  # Both channels use the same Vite output directory. Leave preview assets last.
  for channel in stable preview; do
    for product in "${products[@]}"; do
      version=0.3.4
      if [[ "$channel" == preview ]]; then version=0.3.4-preview; fi
      VITE_PRODUCT="$product" VITE_BUILD_VERSION="$version" pnpm --filter @daydream/web exec vite build --config v2/vite.config.mjs
      web="apps/web/v2/dist/$product"
      test -s "$web/device/program.worker.js"
      for file in device.js device_bg.wasm worker.js; do cmp "platform/device/dist/device/$file" "$web/device/$file"; done
      if [[ -d platform/device/dist/device/snippets ]]; then diff -ru platform/device/dist/device/snippets "$web/device/snippets"; fi
      for scene in day night; do test -s "$(find "$web/assets" -name "$scene-*.svg" -print -quit)"; done
      cp apps/web/v2/art/fonts/*txt LICENSE THIRD-PARTY-NOTICES.txt "$web/"
      cp apps/web/node_modules/three/LICENSE "$web/THREE-LICENSE.txt"
      if [[ "$target" == windows ]]; then
        python platform/package-windows.py "$product" "$version" "$web" "$out"
      else
        python3 platform/package-android.py "$product" "$version" "$web" "$out/$product-arm64-$version-unsigned.apk" "$shared"
      fi
    done
  done
}

build_windows_loopback() {
  local loopback_target testdir
  # Always start cold. Keep the test CA binary out of the release target and dist.
  mkdir "$RUNNER_TEMP/ddh-windows-loopback-target"
  loopback_target="$(cd "$RUNNER_TEMP/ddh-windows-loopback-target" && pwd -W)"
  CARGO_TARGET_DIR="$loopback_target" cargo build --manifest-path platform/host/Cargo.toml --locked --offline --release --bin daydream --features loopback-test-ca
  testdir="$RUNNER_TEMP/ddh-windows-loopback-test"
  mkdir "$testdir"
  cp "$RUNNER_TEMP/ddh-windows-loopback-target/release/daydream.exe" "$testdir/daydream-loopback-test.exe"
  (cd "$testdir" && sha256sum daydream-loopback-test.exe > SHA256SUMS)
}

build_emulator_library() {
  rustup target add x86_64-linux-android
  export CC_x86_64_linux_android=x86_64-linux-android29-clang AR_x86_64_linux_android=llvm-ar
  export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER=x86_64-linux-android29-clang
  export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
  cargo build --manifest-path platform/host/Cargo.toml --target x86_64-linux-android --lib --locked --release --offline --features loopback-test-ca
  check_android_jni "$emulator_library" "$RUNNER_TEMP/android-emulator-exports"
}

if [[ "$target" == android && "${GITHUB_EVENT_NAME:-}" == workflow_dispatch && "${GITHUB_REF:-}" == refs/heads/dev ]]; then
  emulator_library="$CARGO_TARGET_DIR/x86_64-linux-android/release/libdaydream_native.so"
  ci_pair package_candidates build_emulator_library
  # Both ABI checks and both preview Web builds must pass before emulator packaging.
  testdir="$RUNNER_TEMP/ddh-emulator"
  mkdir "$testdir"
  for product in traveler admin; do
    python3 platform/package-android.py "$product" 0.3.4-preview "apps/web/v2/dist/$product" \
        "$testdir/$product-emulator-unsigned.apk" "$emulator_library" --emulator
  done
  (cd "$testdir" && sha256sum *.apk > SHA256SUMS)
elif [[ "$target" == windows && "${GITHUB_EVENT_NAME:-}" == workflow_dispatch && "${GITHUB_REF:-}" == refs/heads/dev ]]; then
  ci_pair package_candidates build_windows_loopback
else
  package_candidates
fi
cd "$out"
if [[ "$target" == windows ]]; then
  sha256sum *.exe *.msi > SHA256SUMS
else
  sha256sum *.apk > SHA256SUMS
fi
sha256sum --check SHA256SUMS
