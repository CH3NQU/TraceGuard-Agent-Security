"""Restore the two compressed, pinned Linux dependencies. Run from a WSL/Linux checkout."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent
BUNDLES = ROOT / "bundles"


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def restore(name, expected):
    out = ROOT / "final" / "dependencies" / name
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        if digest(out) != expected:
            raise SystemExit(f"Refusing to overwrite modified file: {out}")
    else:
        with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
            candidate = Path(tmp) / out.name
            with gzip.open(BUNDLES / (out.name + ".gz"), "rb") as archive, candidate.open("wb") as dst:
                shutil.copyfileobj(archive, dst)
            if digest(candidate) != expected:
                raise SystemExit(f"Checksum mismatch: {name}")
            os.replace(candidate, out)
    out.chmod(0o755 if name == "node/bin/node" else 0o644)
    print(f"Verified {out.relative_to(ROOT)}")


if __name__ == "__main__":
    hashes = json.loads((BUNDLES / "sha256.json").read_text())
    for name in ("node/bin/node", "toolnode-runtime.tar"):
        restore(name, hashes[name])
