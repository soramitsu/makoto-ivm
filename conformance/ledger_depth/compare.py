"""Compare emitted SetParameter records, VM traps and gas with the selected Rust CoreHost."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
RECORD = struct.Struct("<20Q")


def rust_command(core, ivm):
    deps = core.parent
    stamps = deps.parent / ".fingerprint"
    description = json.loads((stamps / core.stem[3:] / "lib-iroha_core.json").read_bytes())
    externs = {"iroha_core": core}
    required = {"ivm", "iroha_data_model"}
    for _, name, _, stamp in description["deps"]:
        if name in required:
            digest = stamp.to_bytes(8, "little").hex()
            matches = [deps / f"lib{path.parent.name}.rlib" for path in stamps.glob(f"*/lib-{name}")
                       if path.read_text().strip() == digest]
            externs[name], = [path for path in matches if path.is_file()]
    if externs.get("ivm") != ivm or not required <= externs.keys():
        raise ValueError("the supplied IVM and CoreHost must belong to the same Cargo build")
    command = ["rustc", "--edition=2024", "-C", "debuginfo=0", "-L", f"dependency={deps}"]
    for name, path in externs.items():
        command.extend(["--extern", f"{name}={path}"])
    for path in sorted((deps.parent / "build").glob("*/out")):
        if any(path.glob("*.a")):
            command.extend(["-L", f"native={path}"])
    return command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iroha-core-rlib", required=True, type=Path)
    parser.add_argument("--ivm-rlib", required=True, type=Path)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--oracle-only", action="store_true", help="measure the stock fees and output record size")
    args = parser.parse_args()
    kamotsu = args.kamotsu.resolve(strict=True)
    if not args.oracle_only:
        subprocess.run([kamotsu, "--package", HERE, "build"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "core_depth"
        command = rust_command(args.iroha_core_rlib.resolve(strict=True), args.ivm_rlib.resolve(strict=True))
        subprocess.run([*command, HERE / "reference.rs", "-o", exe], check=True)
        cases = subprocess.check_output([exe])
    rows = list(RECORD.iter_unpack(cases))
    if not rows or not {0, 1, 2, 3} <= {row[6] for row in rows}:
        raise ValueError("Rust did not produce the complete depth outcome corpus")
    if args.oracle_only:
        return
    for label, command in [
        ("checked native", [HERE / "target/debug/ledger_depth_cases"]),
        ("interpreter", [kamotsu, "--package", HERE, "run"]),
    ]:
        # Bounded batches fit the reference interpreter's ordinary step limit.
        for start in range(0, len(rows), 20):
            group = rows[start:start + 20]
            packet = b"".join(RECORD.pack(*row) for row in group)
            run = subprocess.run(command, input=packet, capture_output=True)
            if run.returncode or run.stdout.splitlines()[-1:] != [str(len(group)).encode()]:
                raise ValueError(f"{label} mismatch at batch {start}: {run.stdout[-512:]!r} {run.stderr[-512:]!r}")
        print(f"{len(rows)} Rust CoreHost depth executions matched {label}.", flush=True)


if __name__ == "__main__":
    main()
