"""Bundle the already tested native host. Tauri is used only for packaging."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PRODUCTS = {
    "traveler": ("Daydream Hotel", "org.daydream.hotel", "daydream-desktop"),
    "studio": ("Daydream Studio", "org.daydream.hotel.studio", "daydream-studio"),
    "admin": ("Daydream Hotel Admin", "org.daydream.hotel.admin", "daydream-admin"),
}


def package(product, version, web, out, cli, *, fixture=False):
    name, identifier, binary = PRODUCTS[product]
    preview = version.endswith("-preview")
    base = version.removesuffix("-preview")
    windows_version = base
    msi_version = base
    if preview:
        name += " Preview"
        identifier += ".preview"
        binary += "-preview"
        # Windows Installer compares only three numeric fields. The preview
        # channel has its own upgrade family and an increasing build counter.
        run = int(os.environ["GITHUB_RUN_NUMBER"]) - int(fixture)
        if not 1 <= run <= 65535:
            raise ValueError("Preview MSI build counter out of range")
        windows_version = f"{base}-{run}"
        msi_version = f"{base.rsplit('.', 1)[0]}.{run}"

    target = Path(os.environ["CARGO_TARGET_DIR"]).resolve()
    stage = target / ("fixture-installers" if fixture else "installers") / binary
    release = stage / "target/release"
    release.mkdir(parents=True)
    exe = release / (binary + ".exe")
    shutil.copyfile(target / "release/daydream.exe", exe)
    shutil.copytree(web, stage / "web")
    notices = "WEBVIEW2-NOTICES.txt"
    shutil.copyfile(ROOT / "platform/host/windows" / notices, stage / notices)
    if f'data-product="{product}"' not in (stage / "web/index.html").read_text("utf8"):
        raise ValueError("Wrong frontend")
    (stage / "product.txt").write_text(product + "\n", encoding="ascii")
    (stage / "BUILD").write_text(os.environ["GITHUB_SHA"] + "\n" + version + "\n", encoding="ascii")

    # Give the bundler one binary target with a product-specific process name.
    shutil.copyfile(ROOT / "platform/host/src/main.rs", stage / "main.rs")
    (stage / "Cargo.toml").write_text(
        f'[package]\nname="{binary}"\nversion="{windows_version}"\nedition="2024"\n'
        f'publish=false\n[[bin]]\nname="{binary}"\npath="main.rs"\n', encoding="ascii"
    )
    png = (ROOT / "platform/android/app/src/main/res/drawable/whale.png").read_bytes()
    width, height = struct.unpack(">II", png[16:24])
    if not 0 < width == height <= 256:
        raise ValueError("Expected a square PNG up to 256 px")
    header = struct.pack("<HHHBBBBHHII", 0, 1, 1, width % 256, height % 256, 0, 0, 1, 32, len(png), 22)
    (stage / "whale.ico").write_bytes(header + png)
    config = {
        "productName": name, "identifier": identifier, "version": windows_version,
        "bundle": {
            "active": True, "publisher": "daydream", "icon": ["whale.ico"],
            "resources": ["product.txt", "BUILD", "whale.ico", notices, "web/"],
            "windows": {
                "allowDowngrades": False,
                "webviewInstallMode": {"type": "skip"},
                "wix": {"version": msi_version},
                "nsis": {"installMode": "currentUser", "compression": "zlib"},
            },
        },
    }
    if product == "traveler":
        # Keep separate upgrade families and protocol ownership in each channel.
        scheme = "daydream-hotel-preview" if preview else "daydream-hotel"
        templates = ROOT / "platform/host/windows"
        for path in ("notification.nsh", "notification.wxs"):
            source = (templates / path).read_text("utf8")
            (stage / path).write_text(source.replace("@SCHEME@", scheme).replace("@BINARY@", binary), encoding="utf8")
        installer = config["bundle"]["windows"]
        installer["nsis"]["installerHooks"] = "notification.nsh"
        installer["wix"].update(fragmentPaths=["notification.wxs"], componentRefs=["DaydreamNotification"])
    (stage / "tauri.conf.json").write_text(json.dumps(config), encoding="utf8")
    subprocess.run([*cli, "bundle", "--bundles", "msi,nsis", "--ci"], cwd=stage, check=True,
                   env={**os.environ, "CARGO_TARGET_DIR": str(stage / "target")})
    for tool, ext in (("msi", "msi"), ("nsis", "exe")):
        installer, = (release / "bundle" / tool).glob("*." + ext)
        shutil.copyfile(installer, out / f"{product}-win-x64-{version}.{ext}")


if __name__ == "__main__":
    cli = [shutil.which("pnpm.cmd"), "dlx", "@tauri-apps/cli@2.10.0"]
    product, version, web, out = sys.argv[1], sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4])
    if version not in ("0.3.4", "0.3.4-preview"):
        raise ValueError("Unexpected version")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        fixtures = Path(os.environ["RUNNER_TEMP"]) / "platform-install-fixtures"
        fixtures.mkdir(exist_ok=True)
        package(product, version.replace("0.3.4", "0.2.1"), web, fixtures, cli, fixture=True)
    package(product, version, web, out, cli)
