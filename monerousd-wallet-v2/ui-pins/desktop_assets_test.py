"""Verify what Cargo actually embeds in the desktop wallet and the core.

Pass the --message-format=json output of cargo check --lib --tests
--bin monerousd-wallet-v2. This is a local build regression check only.
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
NATIVE = ROOT / "src-tauri"
LIB = "monerousd_wallet_v2_lib"
APP = "monerousd-wallet-v2"


def asset_files():
    files = {p.resolve() for p in DIST.rglob("*") if p.is_file()}
    if not {DIST / f for f in ["app.js", "index.html", "styles.css"]} <= files:
        raise ValueError("Missing shipped wallet assets")
    if any(not p.is_relative_to(DIST) for p in files):
        raise ValueError("Asset outside the wallet source tree")
    return files


def digest(files):
    h = hashlib.sha3_256(b"monerousd/desktop-assets/v1\0")
    for path in sorted(files):
        for chunk in (path.relative_to(DIST).as_posix().encode(), path.read_bytes()):
            h.update(len(chunk).to_bytes(8, "big"))
            h.update(chunk)
    return h.hexdigest()


def embedded(metadata):
    if not metadata.is_file() or metadata.suffix != ".rmeta":
        raise ValueError("Cargo check metadata missing")
    dep = metadata.with_name(metadata.stem.removeprefix("lib") + ".d")
    # Each dependency also has its own makefile rule. Avoid splitting
    # paths with spaces or accidentally counting the target itself.
    paths = set()
    for line in dep.read_text().splitlines():
        if not line.endswith(":"):
            continue
        file = (NATIVE / line[:-1].replace("\\ ", " ")).resolve()
        if file.is_relative_to(DIST):
            paths.add(file)
    return paths


def verify(lines):
    files = asset_files()
    seen = set()
    failures = []
    built = False
    for line in lines:
        item = json.loads(line)
        if item.get("reason") == "build-finished":
            built = item["success"]
        if item.get("reason") != "compiler-artifact":
            continue
        target = item["target"]
        name = target["name"]
        if name not in (APP, LIB) or Path(item["manifest_path"]).resolve() != NATIVE / "Cargo.toml":
            continue
        unit = (name, item["profile"]["test"])
        seen.add(unit)
        meta, = (Path(f) for f in item["filenames"] if f.endswith(".rmeta"))
        actual = embedded(meta)
        print(unit, "fresh", item["fresh"], "UI inputs", len(actual))
        expected = files if name == APP else set()
        if expected != actual:
            failures.append((unit, sorted(str(p.relative_to(DIST)) for p in expected ^ actual)))
    if not built or not {(target, test) for target in [APP, LIB] for test in [True, False]} <= seen:
        raise ValueError("Require a successful check of the desktop binary, core and both test targets")
    if failures:
        raise ValueError("Unexpected UI inputs " + str(failures))
    print(len(files), "desktop assets, source SHA3-256", digest(files))


if __name__ == "__main__":
    with Path(sys.argv[1]).open() as report:
        verify(report)
