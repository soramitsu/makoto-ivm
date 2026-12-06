"""Compare full-artifact admission with the baseline signed complete-empty access declaration."""
import argparse
import hashlib
from pathlib import Path
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--iroha", type=Path, required=True, help="Rust source tree the oracle was built from")
    p.add_argument("--rust-deps", type=Path, required=True, help="deps directory of the Rust oracle build")
    p.add_argument("--rustc", default="rustc")
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--kamotsu", type=Path, required=True)
    p.add_argument("--capture", action="store_true")
    p.add_argument("--built", action="store_true")
    args = p.parse_args()
    root, work = args.iroha.resolve(), args.work.resolve()
    work.mkdir(exist_ok=True, parents=True)
    oracle_archives = runpy.run_path(str(HERE.parent / "rust_oracle.py"))
    archive = oracle_archives["archive"](args.rust_deps, "ivm")
    print(oracle_archives["describe"](archive), flush=True)
    fixture = (root / "crates/iroha_core/tests/contract_execution_header_binding.rs").read_text()
    start = fixture.index("fn contract_artifact() -> Vec<u8> {")
    end = fixture.index("\n}", start) + 2
    program = work / "access-reference.rs"
    program.write_text((HERE / "reference.rs").read_text() + "\n" + fixture[start:end] + "\n")
    cmd = [args.rustc, "--edition=2024", "-L", f"dependency={archive.parent}"]
    for name, file in runpy.run_path(str(HERE.parent/"compare_contracts.py"))["dependency_graph"](archive).items():
        cmd += ["--extern", f"{name}={file}"]
    rust = work / "access-reference"
    if not args.built:
        subprocess.run([*cmd, program, "-o", rust], check=True)
    rows, _, _ = runpy.run_path(str(HERE.parent/"abi_v1_coverage.py"))["read_surface"](root)
    words = [op << 24 | n for n, _ in rows for op in (0x60, 0x62)]
    words.extend([0x62ffffff,0x62001234,0x600000ef])
    packet = b"".join(struct.pack("<I", w) for w in words)
    observations = subprocess.check_output([rust], input=packet)
    (work/"admission.tsv").write_bytes(observations)
    if args.capture:
        return
    if not args.built:
        subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    got = subprocess.check_output([HERE/"target/debug/entry_access_cases"], input=packet).splitlines()
    assert len(got)==len(words)==len(observations.splitlines())
    accepted = denied = 0
    for actual, observed in zip(got, observations.splitlines()):
        _, local, stock, why = observed.split(b" ", 3)
        assert actual == stock, (actual, observed)
        if stock == b"1":
            assert local == b"1"
            accepted += 1
        else:
            assert why
            denied += 1
    print(f"{len(words)} signed complete-empty-hint admission results matched, {accepted} accepted and {denied} refused.")


if __name__ == "__main__":
    main()
