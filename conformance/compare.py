"""Replay the pinned C10 scalar corpus or regenerate it with the Rust IVM."""
import argparse
import gzip
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REFERENCE = "a1fce15b3107a013076970f0cba0b91b6e4fe681"
FIXTURE = HERE / f"scalar-{REFERENCE[:10]}.bin.gz"
SHA256 = "315c6844d93e6e16222945f373889494d9c156a05e145f631dd4f700fa999e64"


def generate(library, legacy):
    flags = ["--cfg", "legacy_baseline"] if legacy else []
    dep = library.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / "reference"
        subprocess.run(["rustc", "--edition=2024", *flags, "-L", f"dependency={dep.parent}",
                        "--extern", f"ivm={dep}", HERE / "reference.rs", "-o", oracle],
                       check=True)
        rust = subprocess.run([oracle], capture_output=True, check=True)
        return rust.stdout, int(rust.stderr.split()[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ivm-rlib", type=Path, help="regenerate the Rust vectors")
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--legacy-baseline", action="store_true",
                        help="also exercise historical vector gas on an archived Rust build")
    parser.add_argument("--write-fixture", action="store_true")
    args = parser.parse_args()
    if args.legacy_baseline and not args.ivm_rlib:
        parser.error("--legacy-baseline requires an archived --ivm-rlib")
    if args.write_fixture and (args.legacy_baseline or not args.ivm_rlib):
        parser.error("--write-fixture requires a current --ivm-rlib")
    if args.ivm_rlib:
        vectors, count = generate(args.ivm_rlib, args.legacy_baseline)
    else:
        vectors, count = gzip.decompress(FIXTURE.read_bytes()), 2740
    if not args.legacy_baseline:
        digest = hashlib.sha256(vectors).hexdigest()
        if digest != SHA256:
            raise ValueError(f"vector digest {digest} differs from the {REFERENCE} pin")
        if args.ivm_rlib and not args.write_fixture:
            if vectors != gzip.decompress(FIXTURE.read_bytes()):
                raise ValueError("stored fixture differs from the regenerated Rust stream")
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    native = subprocess.run([HERE / "target/debug/ivm_scalar_vectors"], input=vectors,
                            env={**os.environ, "PATH": ""}, stdout=subprocess.PIPE)
    if native.returncode or native.stdout.split()[:1] != [str(count).encode()]:
        raise ValueError(f"native mismatch {native.returncode} at case {native.stdout.decode()}")
    if args.write_fixture:
        FIXTURE.write_bytes(gzip.compress(vectors, mtime=0))
    label = "legacy baseline" if args.legacy_baseline else f"C10 {REFERENCE[:10]}"
    print(f"{count} Rust {label} IVM vectors matched checked Makoto")


if __name__ == "__main__":
    main()
