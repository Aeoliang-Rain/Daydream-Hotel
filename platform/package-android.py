"""Build the dependency-free native client with the pinned Android SDK."""
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
from xml.etree import ElementTree as ET
from subprocess import run
import os
import sys

product, version, web, output, lib, *options = sys.argv[1:]
assert options in ([], ["--emulator"])
emulator = bool(options)
abi = "x86_64" if emulator else "arm64-v8a"
assert product in ("traveler", "admin")
assert version in ("0.2.1", "0.2.1-preview")
preview = version.endswith("-preview")
package = "top.aeoliang.hotel" + (".admin" if product == "admin" else "") + (".preview" if preview else "")
label = ("白日梦酒店后台" if product == "admin" else "白日梦酒店") + (" Preview" if preview else "")
if emulator:
    assert preview and "emulator" in Path(output).name
    package += ".emulator"
    label += " · 模拟验收"
number = int(os.environ["GITHUB_RUN_NUMBER"])
assert 0 < number < 2_100_000_000
android = Path(os.environ["ANDROID_HOME"])
sdk = android / "platforms/android-35/android.jar"
tools = android / "build-tools/35.0.0"
source = Path(__file__).resolve().parent / "android/app/src/main"
java = Path(os.environ["JAVA_HOME"]) / "bin"
aapt = tools / "aapt2"
align = tools / "zipalign"
ns = "{http://schemas.android.com/apk/res/android}"
ET.register_namespace("android", ns[1:-1])
assert f'data-product="{product}"' in (Path(web) / "index.html").read_text("utf-8")

def execute(*args):
    run(args, check=True)

with TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as directory:
    tmp = Path(directory)
    manifest = ET.parse(source / "AndroidManifest.xml")
    manifest.getroot().set("package", package)
    manifest.find("application").set(ns + "label", label)
    manifest.find("application/activity").set(ns + "name", "org.daydream.nativeapp.HotelActivity")
    manifest.write(tmp / "AndroidManifest.xml", encoding="utf-8")
    (tmp / "BuildConfig.java").write_text(
        'package org.daydream.nativeapp; final class BuildConfig {'
        f'static final String PRODUCT="{product}"; static final int VERSION_CODE={number};'
        '}', encoding="utf-8")
    classes = tmp / "classes"
    classes.mkdir()
    execute(java / "javac", "-encoding", "UTF-8", "--release", "17", "-classpath", sdk, "-d", classes,
            tmp / "BuildConfig.java", source / "java/org/daydream/nativeapp/HotelActivity.java")
    execute(java / "java", "-cp", tools / "lib/d8.jar", "com.android.tools.r8.D8",
            "--release", "--lib", sdk, "--min-api", "29", "--output", tmp, *sorted(classes.rglob("*.class")))
    execute(aapt, "compile", "--dir", source / "res", "-o", tmp / "res.zip")
    apk = tmp / "app.apk"
    execute(aapt, "link", "-I", sdk, "--manifest", tmp / "AndroidManifest.xml",
            "--min-sdk-version", "29", "--target-sdk-version", "35", "--version-code", str(number),
            "--version-name", version, "-A", web, "-o", apk, tmp / "res.zip")
    packed = tmp / "packed.apk"
    with ZipFile(apk) as source_zip, ZipFile(packed, "w") as archive:
        for info in source_zip.infolist():
            archive.writestr(info.filename, source_zip.read(info), compress_type=info.compress_type)
        archive.write(tmp / "classes.dex", "classes.dex")
        archive.write(lib, f"lib/{abi}/libdaydream_native.so")
    execute(align, "-P", "16", "4", packed, output)
    execute(align, "-c", "-P", "16", "4", output)
    info = run([tools / "aapt", "dump", "badging", output], check=True, capture_output=True).stdout
    assert f"package: name='{package}' versionCode='{number}' versionName='{version}'".encode() in info
    assert b"launchable-activity: name='org.daydream.nativeapp.HotelActivity'" in info
    with ZipFile(output) as archive:
        assert archive.testzip() is None
        assert archive.read("assets/index.html") == (Path(web) / "index.html").read_bytes()
        for asset in ("device/worker.js", "device/device.js", "device/device_bg.wasm"):
            assert archive.read("assets/" + asset) == (Path(web) / asset).read_bytes()
        libraries = [name for name in archive.namelist() if name.startswith("lib/")]
        assert libraries == [f"lib/{abi}/libdaydream_native.so"]
        elf = archive.read(libraries[0])[:20]
        assert elf[:6] == b"\x7fELF\x02\x01" and int.from_bytes(elf[18:20], "little") == (62 if emulator else 183)
    print(f"Verified {package} {version} {abi} {number}")
