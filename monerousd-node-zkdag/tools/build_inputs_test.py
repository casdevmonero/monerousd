"""Exercise the real node build script in a tiny, offline Cargo dependency graph.

No wallet, node or proof is built here. The consumer models the wallet dependency
and the other build includes the test-only harness. Cargo reports what it reused.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class BuildInputs(unittest.TestCase):
    def test_harness_change_invalidates_only_the_harness_build(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            node = root / "node"
            src = node / "src"
            (src / "harness").mkdir(parents=True)
            (src / "nested").mkdir()
            (root / "src").mkdir()
            (root / "Cargo.toml").write_text(
                '[package]\nname="consumer"\nversion="0.1.0"\nedition="2021"\n'
                '[dependencies]\ninput_probe={path="node",default-features=false}\n')
            (root / "src/lib.rs").write_text("pub use input_probe::STAMP;\n")
            (node / "Cargo.toml").write_text(
                '[package]\nname="input_probe"\nversion="0.1.0"\nedition="2021"\n'
                '[features]\npins-harness=[]\n[build-dependencies]\nblake3="1"\n')
            (src / "lib.rs").write_text(
                'pub const STAMP: &str = env!("MONEROUSD_SRC_FINGERPRINT");\n'
                'pub mod nested;\n#[cfg(all(test,feature="pins-harness"))] mod harness;\n')
            harness = src / "harness/mod.rs"
            live = src / "nested/mod.rs"
            harness.write_text("pub const TEST_VALUE: u8 = 1;\n")
            live.write_text("pub const VALUE: u8 = 1;\n")
            (src / "other.rs").write_text("// part of the ordinary source tree\n")
            crate = Path(__file__).resolve().parents[1]
            shutil.copyfile(crate / "build.rs", node / "build.rs")
            shutil.copyfile(crate / "src/build_inputs.rs", src / "build_inputs.rs")
            for package in (root, node):
                shutil.copyfile(crate / "Cargo.lock", package / "Cargo.lock")
            script = None

            def build(test, directory="first"):
                nonlocal script
                command = ["cargo", "check", "--offline", "--message-format=json",
                           "--target-dir", str(root / "target")]
                if test:
                    command += ["--tests", "--features", "pins-harness"]
                result = subprocess.run(command, cwd=node if test else root, timeout=18,
                                        env=dict(os.environ, LIBP2P_FFI_DIR=str(root / directory)),
                                        capture_output=True, text=True)
                events = [json.loads(line) for line in result.stdout.splitlines()]
                diagnostics = [e["message"]["rendered"] for e in events if e["reason"] == "compiler-message"]
                self.assertEqual(result.returncode, 0, result.stderr + "\n".join(diagnostics))
                key = "MONEROUSD_SRC_FINGERPRINT"
                stamp, = [dict(e["env"])[key] for e in events
                          if e["reason"] == "build-script-executed" and key in dict(e["env"])]
                script, = [e["filenames"][0] for e in events if e["reason"] == "compiler-artifact"
                           and Path(e["target"]["src_path"]).resolve() == (node / "build.rs").resolve()]
                artifacts = {e["target"]["name"]: e["fresh"] for e in events
                             if e["reason"] == "compiler-artifact" and e["target"]["name"] in ("input_probe","consumer")}
                self.assertIn("input_probe", artifacts)
                if not test:
                    self.assertIn("consumer", artifacts)
                return stamp, artifacts

            before, _ = build(False)
            pin, _ = build(True)
            harness.write_text("pub const TEST_VALUE: u8 = 123;\n")
            unchanged, cached = build(False)
            changed, tests = build(True)
            self.assertFalse(tests["input_probe"])
            self.assertNotEqual(changed, pin)
            self.assertTrue(all(cached.values()), cached)
            self.assertEqual(unchanged, before)
            for component in [live, src / "other.rs", src / "lib.rs"]:
                component.write_text(component.read_text() + "// edited\n")
                updated, rebuilt = build(False)
                self.assertFalse(any(rebuilt.values()), (component, rebuilt))
                self.assertNotEqual(updated, before)
                before = updated

            # This environment variable belongs only to the optional desktop link.
            with self.subTest(case="inactive link path"):
                stamp, cached = build(False, "different")
                self.assertEqual(cached, {"input_probe": True, "consumer": True})
                self.assertEqual(stamp, before)

            # Run the same compiled build script directly. Restoring an mtime
            # can keep Cargo from invoking it, independently of its digest.
            def report(ffi=False, target="macos"):
                env = dict(os.environ, CARGO_MANIFEST_DIR=str(node), CARGO_CFG_TARGET_OS=target,
                           LIBP2P_FFI_DIR=str(root / "link"))
                for feature in ("CARGO_FEATURE_PINS_HARNESS", "CARGO_FEATURE_LIBP2P_ONION_FFI"):
                    env.pop(feature, None)
                if ffi:
                    env["CARGO_FEATURE_LIBP2P_ONION_FFI"] = "1"
                return subprocess.check_output([script], cwd=node, env=env, timeout=3, text=True).splitlines()

            def digest():
                stamp, = [s.split("=",2)[-1] for s in report() if s.startswith("cargo:rustc-env=MONEROUSD_SRC_FINGERPRINT=")]
                return stamp

            with self.subTest(case="active desktop link"):
                desktop = report(True)
                self.assertIn("cargo:rerun-if-env-changed=LIBP2P_FFI_DIR", desktop)
                self.assertIn("cargo:rerun-if-changed=" + str(root / "link/liblibp2p_ffi.dylib"), desktop)
            with self.subTest(case="mobile never links desktop library"):
                self.assertNotIn("cargo:rerun-if-env-changed=LIBP2P_FFI_DIR", report(True, "ios"))
            saved = live.stat().st_mtime_ns
            original = digest()
            live.write_text(live.read_text().replace("= 1;", "= 2;"))
            os.utime(live, ns=(saved, saved))
            edited = digest()
            with self.subTest(case="same length and timestamp"):
                self.assertNotEqual(original, edited)
            os.utime(live, ns=(saved, saved + 5_000_000_000))
            with self.subTest(case="touch only"):
                self.assertEqual(edited, digest())
            data = src / "nested/table.bin"
            data.write_bytes(b"abc")
            first = digest()
            data.write_bytes(b"xyz")
            with self.subTest(case="embedded data"):
                self.assertNotEqual(first, digest())
                self.assertRegex(first, r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
