"""Build the native client with the pinned Android SDK and WebKit adapter."""
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
from xml.etree import ElementTree as ET
from subprocess import PIPE, run
from hashlib import sha256
from urllib.error import URLError
from urllib.request import urlopen
import os
import json
import sys
import time

product, version, web, output, lib, *options = sys.argv[1:]
assert options in ([], ["--emulator"])
emulator = bool(options)
abi = "x86_64" if emulator else "arm64-v8a"
assert product in ("traveler", "admin")
assert version in ("0.3.4", "0.3.4-preview")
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
def executable(root, name):
    return root / (name + (".exe" if os.name == "nt" else ""))

aapt = executable(tools, "aapt2")
inspect = executable(tools, "aapt")
align = executable(tools, "zipalign")
app_sources = source / "java/org/daydream/nativeapp"
activities = {"HotelActivity": "true", "ApprovalActivity": "false", "LoginActivity": "false", "LocalConsentActivity": "false"}
namespace = "org.daydream.nativeapp."
ns = "{http://schemas.android.com/apk/res/android}"
ET.register_namespace("android", ns[1:-1])
assert f'data-product="{product}"' in (Path(web) / "index.html").read_text("utf-8")

notice = json.loads((Path(web) / "notice.json").read_text("utf-8"))
assert (notice["app"], notice["version"]) == (product, version)
assert len(notice["summary"]) >= 3 and all(s in notice["text"] for s in notice["summary"])
assert sha256(notice["text"].encode()).hexdigest() == notice["digest"]

def execute(*args):
    run(args, check=True)

def download_webkit(url, checksum, attempts=5, initial_delay=2.0, opener=urlopen, sleeper=time.sleep):
    last_error = None
    for attempt in range(1, attempts + 1):
        try:
            with opener(url, timeout=60) as response:
                data = response.read(2_000_001)
            if sha256(data).hexdigest() != checksum:
                raise ValueError("Unexpected AndroidX WebKit download")
            return data
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            last_error = exc
            if attempt == attempts:
                break
            sleeper(initial_delay * (2 ** (attempt - 1)))
    raise last_error


def webkit(directory):
    # Only the system WebView engine is used. AndroidX exposes its supported
    # origin-restricted document messaging and application credential APIs.
    checksum = "265604786ea1c9679e3f860f7f13072375c141f46db9092ed8ef5ecd599a516d"
    url = "https://dl.google.com/dl/android/maven2/androidx/webkit/webkit/1.14.0/webkit-1.14.0.aar"
    aar = Path(os.environ["RUNNER_TEMP"]) / f"webkit-{checksum}.aar"
    if not aar.exists():
        data = download_webkit(url, checksum)
        tmp_aar = aar.with_name(f"{aar.name}.{os.getpid()}.tmp")
        try:
            tmp_aar.write_bytes(data)
            tmp_aar.replace(aar)
        finally:
            if tmp_aar.exists():
                tmp_aar.unlink(missing_ok=True)
    data = aar.read_bytes()
    if sha256(data).hexdigest() != checksum:
        raise ValueError("Invalid AndroidX WebKit cache")
    from io import BytesIO
    with ZipFile(BytesIO(data)) as artifact:
        jar = directory / "webkit.jar"
        jar.write_bytes(artifact.read("classes.jar"))
        return jar, artifact.read("META-INF/androidx/webkit/webkit/LICENSE.txt")

with TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as directory:
    tmp = Path(directory)
    adapter, license_text = webkit(tmp)
    manifest = ET.parse(source / "AndroidManifest.xml")
    manifest.getroot().set("package", package)
    manifest.find("application").set(ns + "label", label)
    # Keep the standalone packager in sync with the traveler-only Gradle overlay.
    permission_overlay = ET.parse(source.parent / "traveler/AndroidManifest.xml")
    private_permissions = {"android.permission." + name for name in (
        "ACCESS_NETWORK_STATE", "ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION", "RECORD_AUDIO", "CAMERA", "USE_BIOMETRIC")}
    if product == "traveler":
        for entry in permission_overlay.getroot():
            if entry.tag == "uses-feature" and entry.get(ns + "required") == "false":
                manifest.getroot().insert(0, entry)
            elif entry.tag == "uses-permission" and entry.get(ns + "name") in private_permissions:
                manifest.getroot().insert(0, entry)
            else:
                raise ValueError("Unexpected traveler permission or feature")
    else:
        # The administration app does not request notification or boot access.
        for element in manifest.findall("uses-permission"):
            if element.get(ns+"name") in ("android.permission.POST_NOTIFICATIONS","android.permission.RECEIVE_BOOT_COMPLETED"):
                manifest.getroot().remove(element)
        for element in manifest.findall("application/receiver"):
            if element.get(ns+"name")==namespace+"ReminderReceiver":
                manifest.find("application").remove(element)
    # Channel-specific application IDs never change Java package names.
    # Match classes by name so a new activity cannot overwrite the launcher.
    found = set()
    for activity in manifest.findall("application/activity"):
        short = activity.get(ns + "name", "").removeprefix(".")
        if short not in activities or short in found or activity.get(ns + "exported") != activities[short]:
            raise ValueError("Unexpected or duplicate activity declaration")
        if short != "HotelActivity" and (activity.get(ns + "excludeFromRecents") != "true"
                or activity.get(ns + "process") != ":" + short.removesuffix("Activity").lower()
                or activity.find("intent-filter") is not None):
            raise ValueError("Approval requires a private isolated activity")
        found.add(short)
        activity.set(ns + "name", namespace + short)
    if found != set(activities):
        raise ValueError("Incomplete Android activities")
    manifest.write(tmp / "AndroidManifest.xml", encoding="utf-8")
    (tmp / "BuildConfig.java").write_text(
        'package org.daydream.nativeapp; final class BuildConfig {'
        f'static final String PRODUCT="{product}"; static final int VERSION_CODE={number};'
        '}', encoding="utf-8")
    classes = tmp / "classes"
    classes.mkdir()
    execute(executable(java, "javac"), "-encoding", "UTF-8", "--release", "17", "-classpath", os.pathsep.join(map(str,(sdk,adapter))), "-d", classes,
            tmp / "BuildConfig.java", *sorted(app_sources.glob("*.java")))
    test_log = ""
    if product == "traveler" and not emulator:
        # Run against the actual application classes. Keep test classes out of D8.
        tests = tmp / "test-classes"
        tests.mkdir()
        suite = "NativeAppSecurityAndUiTest"
        test_source = source.parent / "test/java/org/daydream/nativeapp" / (suite + ".java")
        classpath = os.pathsep.join(map(str, (classes, sdk, adapter)))
        execute(executable(java, "javac"), "-encoding", "UTF-8", "--release", "17",
                "-classpath", classpath, "-d", tests, test_source)
        test_log = run([executable(java, "java"), "-ea", "-cp",
                        str(tests) + os.pathsep + classpath, namespace + suite],
                       check=True, stdout=PIPE, text=True).stdout
        print(test_log, end="")
    for short in activities:
        if not (classes / "org/daydream/nativeapp" / (short + ".class")).is_file():
            raise ValueError("Activity was not compiled")
    execute(executable(java, "java"), "-cp", tools / "lib/d8.jar", "com.android.tools.r8.D8",
            "--release", "--lib", sdk, "--min-api", "29", "--output", tmp, adapter, *sorted(classes.rglob("*.class")))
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
        archive.writestr("META-INF/androidx.webkit-1.14.0-LICENSE.txt",license_text)
        archive.write(lib, f"lib/{abi}/libdaydream_native.so")
    execute(align, "-P", "16", "4", packed, output)
    execute(align, "-c", "-P", "16", "4", output)
    info = run([inspect, "dump", "badging", output], check=True, capture_output=True).stdout
    assert f"package: name='{package}' versionCode='{number}' versionName='{version}'".encode() in info
    assert b"launchable-activity: name='org.daydream.nativeapp.HotelActivity'" in info
    tree = run([inspect, "dump", "xmltree", output, "AndroidManifest.xml"], check=True, capture_output=True).stdout
    for permission in private_permissions:
        assert (permission.encode() in tree) == (product == "traveler"), permission
    assert b"android.permission.ACCESS_BACKGROUND_LOCATION" not in tree
    assert b"android.permission.HIDE_OVERLAY_WINDOWS" in tree
    with ZipFile(output) as archive:
        dex = archive.read("classes.dex")
        for short in activities:
            name = (namespace + short).encode()
            assert name in tree and b"L" + name.replace(b".", b"/") + b";" in dex
        for short in ("ProtectedActivity", "ProtectedChannel"):
            assert b"L" + (namespace + short).replace(".", "/").encode() + b";" in dex
        assert archive.read("res/raw/protected_operations.js") == (source / "res/raw/protected_operations.js").read_bytes()
        assert archive.testzip() is None
        assert archive.read("assets/notice.json") == (Path(web) / "notice.json").read_bytes()
        assert archive.read("assets/index.html") == (Path(web) / "index.html").read_bytes()
        for name in ("NOTICE.txt", "NotoSansSC-OFL.txt", "NotoSerifSC-OFL.txt", "JetBrainsMono-OFL.txt"):
            assert archive.read("assets/" + name) == (Path(web) / name).read_bytes(), name
        for pattern in ("NotoSansSC-VF-*.ttf", "NotoSerifSC-subset-*.woff2", "JetBrainsMono-VF-*.woff2"):
            (font,) = (Path(web) / "assets").glob(pattern)
            assert archive.read("assets/assets/" + font.name) == font.read_bytes(), font.name
        for asset in ("device/worker.js", "device/device.js", "device/device_bg.wasm"):
            assert archive.read("assets/" + asset) == (Path(web) / asset).read_bytes()
        for snippet in sorted((Path(web) / "device/snippets").rglob("*")):
            if snippet.is_file():
                rel = snippet.relative_to(Path(web)).as_posix()
                assert archive.read("assets/" + rel) == snippet.read_bytes(), rel
        libraries = [name for name in archive.namelist() if name.startswith("lib/")]
        assert libraries == [f"lib/{abi}/libdaydream_native.so"]
        elf = archive.read(libraries[0])[:20]
        assert elf[:6] == b"\x7fELF\x02\x01" and int.from_bytes(elf[18:20], "little") == (62 if emulator else 183)
    run([sys.executable, "-I", "-B", Path(__file__).with_name("ci_evidence.py"),
         "apk", output, product, version, abi], input=test_log, text=True, check=True)
    print(f"Verified {package} {version} {abi} {number}")
