"""Compare standalone baseline executions on the Rust IVM and both Makoto backends."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--ivm-rlib", type=Path, required=True)
    suites = parser.add_mutually_exclusive_group()
    suites.add_argument("--memory", action="store_true", help="run the public memory instruction corpus")
    suites.add_argument("--host", action="store_true", help="run the standalone DefaultHost syscall corpus")
    args = parser.parse_args()
    lib = args.ivm_rlib.resolve(strict=True)
    compiler = args.kamotsu.resolve(strict=True)
    suite = "host" if args.host else "memory" if args.memory else "baseline"
    package = HERE / suite
    command = [compiler, "--package", package]
    subprocess.run([*command, "build"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "rust_baseline"
        subprocess.run(["rustc", "--edition=2024", "-L", f"dependency={lib.parent}",
                        "--extern", f"ivm={lib}", HERE / f"{suite}.rs", "-o", exe], check=True)
        ref = subprocess.run([exe], check=True, capture_output=True)
        n = int(ref.stderr.splitlines()[-1])
        data = ref.stdout
    records = []
    at = 0
    for _ in range(n):
        words, = struct.unpack_from("<Q", data, at)
        fields = 19 if args.host else 42 if args.memory else 16
        next_at = at + (fields + words) * 8
        if args.host:
            guest, published = struct.unpack_from("<QQ", data, next_at - 16)
            next_at += guest + published
        records.append(data[at:next_at])
        at = next_at
    if at != len(data):
        raise ValueError("incomplete Rust oracle records")
    prefix = struct.pack("<Q", 1) if args.memory else b""
    batches = []
    for at in range(0, n, 16):
        group = records[at:at+16]
        batches.append((prefix + b"".join(group), len(group)))
    native = [package / f"target/debug/{suite}_cases"]
    runs = [("checked native", native, [(prefix + data, n)]),
            ("interpreter", [*command, "run"], batches)]
    if args.memory:
        runs.insert(0, ("checked native full memory image", native, [(struct.pack("<Q", 0) + data, n)]))
    for label, run, records in runs:
        count = 0
        for batch, size in records:
            response = subprocess.run(run, input=batch, capture_output=True)
            if response.returncode or response.stdout.splitlines()[-1:] != [str(size).encode()]:
                raise ValueError(f"{label} mismatch after {count}: {response.stdout[-700:]!r} {response.stderr[-500:]!r}")
            count += size
        print(f"{count} Rust {suite} runs matched the {label}.", flush=True)


if __name__ == "__main__":
    main()
