"""Compare complete stock baseline hash executions with the two Makoto backends."""

import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def records(stream):
    offset = 0
    while offset < len(stream):
        size, = struct.unpack_from("<Q", stream, offset)
        # Eight leading words, the original image, initial and final register files, and RAM.
        end = offset + 64 + size + 2 * 256 * 8 + 1024
        if end > len(stream):
            raise ValueError("truncated Rust hash-program observation")
        yield stream[offset:end]
        offset = end


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--ivm-rlib", type=Path, required=True)
    parser.add_argument("--rustc", default="rustc")
    parser.add_argument("--interpreter", type=Path, help="optional extended-budget Kamotsu interpreter")
    args = parser.parse_args()
    ivm = args.ivm_rlib.resolve(strict=True)
    kamotsu = args.kamotsu.resolve(strict=True)
    with tempfile.TemporaryDirectory() as work:
        oracle = Path(work) / "oracle"
        subprocess.run([args.rustc, "--edition=2024", "-L", f"dependency={ivm.parent}",
                        "--extern", f"ivm={ivm}", HERE / "reference.rs", "-o", oracle], check=True)
        stock = subprocess.run([oracle], check=True, capture_output=True)
    cases = list(records(stock.stdout))
    reported_count = int(stock.stderr.splitlines()[-1].split()[0])
    if not cases or reported_count != len(cases):
        raise ValueError("incomplete Rust corpus")

    subprocess.run([kamotsu, "--package", HERE, "build"], check=True)
    interpreter = [args.interpreter.resolve(strict=True), HERE] if args.interpreter else [
        kamotsu, "--package", HERE, "run",
    ]
    for backend, command, batch_size in [
        ("checked native", [HERE / "target/debug/crypto_cases"], len(cases)),
        ("reference interpreter", interpreter, 4),
    ]:
        for start in range(0, len(cases), batch_size):
            batch = cases[start:start + batch_size]
            result = subprocess.run(command, input=b"".join(batch), capture_output=True)
            if result.returncode or result.stdout.splitlines()[-1:] != [str(len(batch)).encode()]:
                raise ValueError(f"{backend} diverged from Rust at record {start}: "
                                 f"{result.stdout[-500:]!r} {result.stderr[-500:]!r}")
        print(f"{backend} matched {len(cases)} whole Rust hash-program results", flush=True)


if __name__ == "__main__":
    main()
