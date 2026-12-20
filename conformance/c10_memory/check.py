"""Replay public C10 memory programs or regenerate them from the stock Rust IVM."""

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REFERENCE = "a1fce15b3107a013076970f0cba0b91b6e4fe681"
FIXTURE = HERE / f"memory-{REFERENCE[:10]}.bin.gz"
SHA256 = "f95fbeadabf81da0a7ddd634810c6237a7c84c9bbc9a72375736aba839e151f6"
CASES = 93


def generate(library):
    dep = library.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / "reference"
        subprocess.run(
            ["rustc", "--edition=2024", "-L", f"dependency={dep.parent}",
             "--extern", f"ivm={dep}", HERE / "reference.rs", "-o", oracle],
            check=True,
        )
        return subprocess.check_output([oracle])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--ivm-rlib", type=Path, help="compare live Rust observations")
    parser.add_argument("--write-fixture", action="store_true")
    args = parser.parse_args()
    if args.write_fixture and not args.ivm_rlib:
        parser.error("--write-fixture requires --ivm-rlib")
    if args.ivm_rlib:
        vectors = generate(args.ivm_rlib)
    else:
        vectors = gzip.decompress(FIXTURE.read_bytes())
    digest = hashlib.sha256(vectors).hexdigest()
    if digest != SHA256:
        raise ValueError(f"observations {digest} differ from the {REFERENCE} pin")
    if args.ivm_rlib and not args.write_fixture:
        if vectors != gzip.decompress(FIXTURE.read_bytes()):
            raise ValueError("stored fixture differs from the regenerated Rust stream")

    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    native = subprocess.run(
        [HERE / "target/debug/ivm_c10_memory_vectors"],
        input=CASES.to_bytes(8, "little") + vectors,
        stdout=subprocess.PIPE,
        env={**os.environ, "PATH": ""},
    )
    if native.returncode or native.stdout.strip() != str(CASES).encode():
        raise ValueError(f"checked Makoto returned {native.returncode} {native.stdout!r}")
    if args.write_fixture:
        FIXTURE.write_bytes(gzip.compress(vectors, mtime=0))
    print(f"{CASES} Rust {REFERENCE[:10]} C10 memory cases matched checked Makoto")


if __name__ == "__main__":
    main()
