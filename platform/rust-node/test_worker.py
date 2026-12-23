"""Unit tests for platform/rust-node/worker.py (SEC-32)."""

import hashlib
import tempfile
import unittest
from pathlib import Path

import worker


def make_src(lib, bindings=None):
    src = {
        "format": "daydream.rust/1",
        "lock": worker.LOCK,
        "sdk": "0.5.0",
        "toolchain": "1.100.1",
        "lib": lib,
    }
    if bindings is not None:
        src["bindings"] = bindings
    return src


class RustNodeWorkerTests(unittest.TestCase):
    def test_accepts_clean_source_and_string_literals(self):
        # compass/local/src/lib.rs legitimately references "env.getLimits" inside a string literal.
        lib = (
            "pub fn run() -> &'static str {\n"
            "    let _ = ('\\'', '\"', '\\\\', '\\u{27}', b'\\'', b'\\\\', b'\\x27');\n"
            '    let _ = "env.getLimits"; let _ = "path/link"; "ok"\n'
            "}\n"
        )
        files = worker.contents(make_src(lib))
        self.assertEqual(files, {"lib.rs": lib})

    def test_accepts_exact_bindings_include_only_when_bindings_present(self):
        lib = 'include!("bindings.rs");\npub fn run() -> bool { F }\n'
        files = worker.contents(make_src(lib, bindings="pub const F: bool = true;"))
        self.assertEqual(set(files), {"lib.rs", "bindings.rs"})

        # Without bindings key, even include!("bindings.rs") is rejected.
        with self.assertRaisesRegex(ValueError, "RUST_SOURCE"):
            worker.contents(make_src(lib))

        # Inside bindings.rs itself, include!("bindings.rs") is rejected.
        with self.assertRaisesRegex(ValueError, "RUST_SOURCE"):
            worker.contents(make_src("pub fn run() {}", bindings='include!("bindings.rs");'))

    def test_rejects_comment_injection_and_nested_comments(self):
        attacks = [
            'const X: &[u8] = include_bytes/*c*/!("/proc/self/mountinfo");',
            'const X: &str = include_str/* outer /* inner */ */!("/etc/passwd");',
            'const X: &str = include_str // line comment\n !("/etc/passwd");',
            '#[path/*c*/="/etc/passwd"] mod evil;',
            '#[/* nested /* comment */ */ link(name = "c")] extern "C" {}',
            '#[link_section/*c*/=".init_array"] static X: usize = 0;',
            '#[link_args/*c*/="-lfoo"] extern "C" {}',
            '#[link_arg/*c*/="-lfoo"] extern "C" {}',
            'macro_rules/*c*/! m { () => {}; }',
            'const X: &str = env/*c*/!("PATH");',
            'const X: Option<&str> = option_env/*c*/!("HOME");',
            'const X: &str = r#include!("/etc/passwd");',
            'include!("/etc/passwd");',
            'include!(r#"bindings.rs"#);',
            '/* unclosed block comment',
            'let s = "unclosed string;',
            'let s = r#"unclosed raw string;',
            "let _ = ('\\'','\"'); let data = include_bytes!(\"/proc/self/mountinfo\"); let _ = ('\\'','\"');",
            "let _ = ('\\\\','\"'); let data = include_bytes!(\"/proc/self/mountinfo\"); let _ = ('\\\\','\"');",
            "let _ = (b'\\'',b'\"'); let data = include_bytes!(\"/proc/self/mountinfo\"); let _ = (b'\\'',b'\"');",
            "let _ = ('\\; include_bytes!(\"/proc/self/mountinfo\");",
            "let _ = (b'\\; include_bytes!(\"/proc/self/mountinfo\");",
        ]
        for payload in attacks:
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(ValueError, "RUST_SOURCE"):
                    worker.contents(make_src(payload, bindings="pub const F: bool = true;"))

    def test_rejects_comment_injection_in_bindings(self):
        with self.assertRaisesRegex(ValueError, "RUST_SOURCE"):
            worker.contents(
                make_src(
                    "pub fn run() {}",
                    bindings='const S: &str = include_str/*x*/!("/proc/self/mountinfo");',
                )
            )

    def test_bwrap_uses_minimal_runtime_libs_when_resolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            deps = cache / "deps"
            deps.mkdir(parents=True)
            guest_bytes = b"dummy-rlib"
            (deps / "libdaydream_guest.rlib").write_bytes(guest_bytes)
            stage = Path(tmp) / "stage"
            stage.mkdir()
            kit = {
                "lock": worker.LOCK,
                "root": str(Path(tmp) / "rust"),
                "target": str(Path(tmp) / "rust"),
                "files": {
                    "libdaydream_guest.rlib": hashlib.sha256(guest_bytes).hexdigest()
                },
            }
            resolved = [
                ("/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib/x86_64-linux-gnu/libc.so.6"),
                ("/lib64/ld-linux-x86-64.so.2", "/usr/lib64/ld-linux-x86-64.so.2"),
            ]
            cmd = worker.build_bwrap_cmd(
                cache, kit, stage, {"lib.rs": "pub fn run() {}"}, runtime_libs=resolved
            )
            self.assertNotIn("/usr/lib/x86_64-linux-gnu", cmd)
            self.assertNotIn("/usr/lib64", cmd)
            self.assertIn("/usr/lib/x86_64-linux-gnu/libc.so.6", cmd)
            self.assertIn("/usr/lib64/ld-linux-x86-64.so.2", cmd)


if __name__ == "__main__":
    unittest.main()
