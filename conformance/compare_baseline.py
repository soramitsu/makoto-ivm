"""Compare public scalar baseline executions on the Rust IVM and both Makoto backends."""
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
    args = parser.parse_args()
    lib = args.ivm_rlib.resolve(strict=True)
    compiler = args.kamotsu.resolve(strict=True)
    package = HERE / "baseline"
    command = [compiler, "--package", package]
    subprocess.run([*command, "build"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "rust_baseline"
        subprocess.run(["rustc", "--edition=2024", "-L", f"dependency={lib.parent}",
                        "--extern", f"ivm={lib}", HERE / "baseline.rs", "-o", exe], check=True)
        ref = subprocess.run([exe], check=True, capture_output=True)
        n = int(ref.stderr.splitlines()[-1])
        data = ref.stdout
    batches = []
    start = at = 0
    for case in range(1, n + 1):
        words, = struct.unpack_from("<Q", data, at)
        at += (16 + words) * 8
        if case % 16 == 0 or case == n:
            batches.append((data[start:at], (case - 1) % 16 + 1))
            start = at
    if at != len(data):
        raise ValueError("incomplete Rust oracle records")
    for label, run, records in [("checked native", [package / "target/debug/baseline_cases"], [(data, n)]),
                                 ("interpreter", [*command, "run"], batches)]:
        count = 0
        for batch, size in records:
            response = subprocess.run(run, input=batch, capture_output=True)
            if response.returncode or response.stdout.splitlines()[-1:] != [str(size).encode()]:
                raise ValueError(f"{label} mismatch after {count}: {response.stdout[-700:]!r} {response.stderr[-500:]!r}")
            count += size
        print(f"{count} Rust baseline runs matched the {label}.", flush=True)


if __name__ == "__main__":
    main()
