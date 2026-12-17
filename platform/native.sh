#!/usr/bin/env bash
set -euo pipefail
: "${GITHUB_SHA:?}" "${GITHUB_RUN_NUMBER:?}" "${RUNNER_TEMP:?}"
[[ "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
target="$1"
export RUSTUP_TOOLCHAIN=1.100.1
rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal
if [[ "$target" == android ]]; then rustup target add aarch64-linux-android; fi
export HOTEL_REVISION="$GITHUB_SHA"
export CARGO_TARGET_DIR="$PWD/platform/host/target"
if [[ "$target" == windows ]]; then export CARGO_TARGET_DIR="$(pwd -W)/platform/host/target"; fi
out="$PWD/platform/host/dist"
mkdir "$out"
cargo fetch --manifest-path platform/host/Cargo.toml --locked
cargo test --manifest-path platform/host/Cargo.toml --locked --offline
pnpm exec tsc -p apps/web/v2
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
    llvm-readelf --wide --dyn-symbols "$shared" > "$RUNNER_TEMP/android-exports"
    for method in start stop; do grep -Fq "Java_org_daydream_nativeapp_HotelActivity_$method" "$RUNNER_TEMP/android-exports"; done
    ;;
  *) exit 2;;
esac
for product in "${products[@]}"; do
  for channel in stable preview; do
    version=2.0.0
    if [[ "$channel" == preview ]]; then version=2.0.0-preview; fi
    VITE_PRODUCT="$product" VITE_BUILD_VERSION="$version" pnpm --filter @daydream/web exec vite build --config v2/vite.config.mjs
    web="apps/web/v2/dist/$product"
    for scene in day night; do test -s "$(find "$web/assets" -name "$scene-*.svg" -print -quit)"; done
    cp apps/web/v2/art/fonts/*txt LICENSE THIRD-PARTY-NOTICES.txt "$web/"
    cp apps/web/node_modules/three/LICENSE "$web/THREE-LICENSE.txt"
    if [[ "$target" == windows ]]; then
      name="$product-win-x64-$version"
      folder="$out/$name"
      mkdir "$folder"
      cp -r "$web" "$folder/web"
      cp "$CARGO_TARGET_DIR/release/daydream.exe" "$folder/$product.exe"
      printf '%s\n' "$product" > "$folder/product.txt"
      printf '%s\n%s\n' "$GITHUB_SHA" "$version" > "$folder/BUILD"
      "$folder/$product.exe" --smoke
      (cd "$folder" && 7z a -tzip -mx=5 "../$name.zip" .)
    else
      python3 platform/package-android.py "$product" "$version" "$web" "$out/$product-arm64-$version-unsigned.apk" "$shared"
    fi
  done
done
cd "$out"
if [[ "$target" == windows ]]; then sha256sum *.zip > SHA256SUMS; else sha256sum *.apk > SHA256SUMS; fi
sha256sum --check SHA256SUMS
