"""Compare an invocation's exact durable physical key with the Rust contract namespace."""
import argparse
import hashlib
from pathlib import Path
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
U32 = struct.Struct("<I")
ADDRESSES = (
    b"irohac1qyqqqqqqqqqqqqxkgm5u7wc6xgar5qwnq4qdn273064heeqc9g0j4",
    b"irohac1qyqqqqqqqqqqqqz5cvzv4jl3rz9y8j5gwgjmh27p79c0djgpsceut",
)


def paths():
    for value in ("", "a", "/", "sc", "lc", "sc/x", "scammer", "lcx/x", "/sc/", "//", "a/b/c",
                  "@", "#", "$", "a\0", "a\u009f", "a\u00a0", "a\u202e", "a\u2069", "a\u3000",
                  "é/東京", "e\u0301", "한글", "\u1100\u1161", "Å\u0327", "x\u0301\u0327",
                  "\u0327\u0301", "a\u0305\u0301", "\U0001f408", "\uf900", "sc/../lc"):
        yield value.encode()
    for n in (254, 255, 256, 257, 16315, 16316, 16317, 16383, 16384, 16385):
        yield b"x" * n
        yield b"z" * (n - 2) + "é".encode()
        yield ("é" * (n // 2)).encode() + b"z" * (n % 2)
    for n in (127, 128, 4000):
        for suffix in ("", "\u0327"):
            yield ("b" + "\u0305" * n + suffix).encode()
    for first in ("a", "b", "α", "ṩ", "가", "\u0327"):
        for mark in ("\u0301", "\u0323", "\u0345", "\u05b0", "\u11a8"):
            yield (first + mark).encode()
    yield from (b"\xff", b"a\xc0\x80", b"\xed\xa0\x80", b"x\xf0\x9f")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--iroha", type=Path, required=True)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--kamotsu", type=Path, required=True)
    p.add_argument("--rustc", default="rustc")
    p.add_argument("--built", action="store_true")
    args = p.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    archive = args.iroha.resolve() / "target/debug/deps/libivm-486ec441140ff42c.rlib"
    fingerprint = runpy.run_path(str(HERE.parent / "typed_data/compare.py"))["RUST_HASH"]
    with archive.open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == fingerprint
    deps = runpy.run_path(str(HERE.parent / "compare_contracts.py"))["dependency_graph"](archive)
    command = [args.rustc, "--edition=2024", "-C", "debuginfo=0", "-C", "strip=debuginfo",
               "-L", f"dependency={archive.parent}"]
    for crate in ("iroha_data_model", "ivm"):
        command += ["--extern", f"{crate}={deps[crate]}"]
    reference = work / "namespace-reference"
    subprocess.run([*command, HERE / "reference.rs", "-o", reference], check=True)
    cases = [U32.pack(len(path)) + address + path for address in ADDRESSES for path in paths()]
    stock = subprocess.check_output([reference], input=b"".join(cases))
    assembled = bytearray()
    position = accepted = 0
    for case in cases:
        size, = U32.unpack_from(stock, position)
        accepted += bool(size)
        assembled.extend(case)
        assembled.extend(stock[position:position + 4 + size])
        position += 4 + size
    assert position == len(stock)
    if not args.built:
        subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    run = subprocess.run([HERE / "target/debug/namespace_cases"], input=assembled, capture_output=True)
    assert (run.returncode, run.stdout.strip()) == (0, str(len(cases)).encode()), (run.stdout, run.stderr)
    print(f"{len(cases)} pinned Rust namespace derivations matched, {accepted} accepted, "
          f"{len(cases)-accepted} rejected.")


if __name__ == "__main__":
    main()
