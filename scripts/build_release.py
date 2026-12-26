#!/usr/bin/env python3
"""Build release/oci-attest-verify-gap-p113r.zip + release/SHA256SUMS.
Manifest: every project file except release/, handoff/, __pycache__,
egg-info, LaTeX aux. verify.py checks zip against same manifest."""
import hashlib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ZIP_NAME = "oci-attest-verify-gap-p113r.zip"
PREFIX = "p113r-establishment"
EXCLUDE_DIRS = {"release", "handoff", "__pycache__"}
EXCLUDE_SUFFIXES = {".aux", ".log", ".out", ".pyc"}


def manifest(root=ROOT):
    out = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in EXCLUDE_DIRS or part.endswith(".egg-info")
               for part in rel.parts):
            continue
        if p.suffix in EXCLUDE_SUFFIXES and rel.parts[0] == "paper":
            continue
        if p.suffix == ".pyc":
            continue
        out.append(rel.as_posix())
    return sorted(out)


def main():
    files = manifest()
    release = ROOT / "release"
    release.mkdir(exist_ok=True)
    zpath = release / ZIP_NAME
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel in files:
            zf.write(ROOT / rel, f"{PREFIX}/{rel}")
    digest = hashlib.sha256(zpath.read_bytes()).hexdigest()
    (release / "SHA256SUMS").write_text(f"{digest}  {ZIP_NAME}\n")
    print(f"{ZIP_NAME}: {len(files)} files, {zpath.stat().st_size} bytes, "
          f"sha256 {digest}")


if __name__ == "__main__":
    main()
