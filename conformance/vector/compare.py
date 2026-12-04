"""Check ordinary Rust and Makoto baseline image execution for public vector instructions."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def split_records(stream):
    at = 0
    while at < len(stream):
        size, = struct.unpack_from("<Q", stream, at)
        end = at + 24 + size + 256 * 8 + 6 * 8
        if end > len(stream):
            raise ValueError("truncated register evidence")
        yield stream[at:end]
        at = end


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--ivm-rlib", type=Path, required=True)
    parser.add_argument("--rustc", default="rustc")
    parser.add_argument("--backend", choices=["native", "interpreter", "both"], default="both")
    args = parser.parse_args()
    ivm = args.ivm_rlib.resolve(strict=True)
    compiler = args.kamotsu.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "reference"
        subprocess.run([args.rustc, "--edition=2024", "-L", f"dependency={ivm.parent}",
                        "--extern", f"ivm={ivm}", HERE / "reference.rs", "-o", exe], check=True)
        output = subprocess.run([exe], check=True, capture_output=True)
    cases = list(split_records(output.stdout))
    if len(cases) != int(output.stderr.splitlines()[-1]):
        raise ValueError("incomplete Rust observations")
    for mode in ["native", "interpreter"]:
        if args.backend not in (mode, "both"):
            continue
        if mode == "native":
            subprocess.run([compiler, "--package", HERE, "build"], check=True)
            command = [HERE / "target/debug/vector_cases"]
            batch = len(cases)
        else:
            command = [compiler, "--package", HERE, "run"]
            batch = 8
        for i in range(0, len(cases), batch):
            group = cases[i:i + batch]
            result = subprocess.run(command, input=b"".join(group), capture_output=True)
            if result.returncode or result.stdout.splitlines()[-1:] != [str(len(group)).encode()]:
                raise AssertionError(f"{mode} after {i}: {result.stdout[-300:]!r} {result.stderr[-700:]!r}")
        print(f"{mode} matched all {len(cases)} Rust images, six machine fields and 256 registers each.", flush=True)


if __name__ == "__main__":
    main()
