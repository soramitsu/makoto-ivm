"""Run signed Rust contract artifacts in the Makoto baseline IVM."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def dependency_graph(root):
    deps = root.parent
    fingerprints = deps.parent / ".fingerprint"
    chosen = {}
    queue = [root.stem.removeprefix("lib")]
    while queue:
        build = queue.pop()
        name = build.rsplit("-", 1)[0]
        if build in chosen:
            continue
        chosen[build] = name
        fp = fingerprints / build
        record = fp / ("lib-" + name + ".json")
        if not record.is_file():
            continue
        for _, crate, _, stamp in json.loads(record.read_bytes())["deps"]:
            if crate not in {"iroha_model_base", "iroha_primitives", "ivm_abi", "iroha_data_model", "iroha_crypto", "norito", "iroha_allocation"}:
                continue
            stamp_hex = stamp.to_bytes(8, "little").hex()
            for candidate in fingerprints.glob("*/lib-" + crate):
                if candidate.read_text().strip() == stamp_hex:
                    queue.append(candidate.parent.name)
                    break
    return {crate: deps / ("lib" + build + ".rlib") for build, crate in chosen.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iroha", type=Path, required=True)
    parser.add_argument("--ivm-rlib", type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--core-rlib", type=Path, help="same stock build as --ivm-rlib, required for registrations and balances")
    parser.add_argument("--rustc", default="rustc")
    parser.add_argument("--compiler-deps", type=Path, help="also run the reference interpreter from these compiler rlibs")
    parser.add_argument("--compiler-rustc", default="rustc")
    selected = parser.add_mutually_exclusive_group()
    selected.add_argument("--termination", action="store_true", help="compare EXIT and ABORT before the protected return")
    selected.add_argument("--sm4-ccm", action="store_true", help="run signed CCM calls and gas controls")
    selected.add_argument("--state-records", action="store_true", help="compare typed scalar records, faults and rollback")
    selected.add_argument("--state-scan", action="store_true", help="compare deployed Boolean-key map pages and bound cursors")
    selected.add_argument("--state-count", action="store_true", help="compare funded prefix traversal, tombstones and rollback")
    selected.add_argument("--state-writes", action="store_true", help="compare protected scalar mutation, reads and rollback")
    selected.add_argument("--state-reads", action="store_true", help="compare protected scalar state presence and length")
    selected.add_argument("--entry-values", action="store_true", help="compare signed typed return utilities")
    selected.add_argument("--json-values", action="store_true", help="compare signed JSON constructors, transport and typed getters")
    selected.add_argument("--pointer-codecs", action="store_true", help="compare signed pointer transport and Name decoding")
    selected.add_argument("--state-path", action="store_true", help="compare signed canonical state path constructors")
    selected.add_argument("--balances",action="store_true",help="compare singular balance queries with the stock ledger")
    selected.add_argument("--registrations", action="store_true", help="compare queued account registration with the ledger CoreHost")
    selected.add_argument("--quantity-family", action="store_true", help="compare every Quantity call on signed registered entries")
    selected.add_argument("--decimal-family", action="store_true", help="compare every Decimal call on signed registered entries")
    selected.add_argument("--int-family", action="store_true", help="compare every frozen integer call on signed registered entries")
    selected.add_argument("--int-words", action="store_true", help="run signed scalar Int construction and stage-exhaustion controls")
    selected.add_argument("--chain-id", action="store_true", help="run signed chain-ID reads and allocation boundaries")
    selected.add_argument("--arguments", action="store_true", help="test signed entries with prepared canonical Boolean records")
    selected.add_argument("--sm4-gcm", action="store_true", help="run signed GCM calls and gas controls")
    args = parser.parse_args()
    if (args.state_writes or args.state_count or args.state_scan or args.state_records) and args.compiler_deps:
        parser.error("the interpreter reader accepts fixed-size records; use checked native for the variable state originals")
    root = args.iroha.resolve(strict=True)
    ivm = args.ivm_rlib.resolve(strict=True)
    if args.arguments:
        package = HERE / "arguments"
        binary_name = "typed_argument_cases"
        memory_bytes = 144
    else:
        package = HERE / "contracts"
        binary_name = "contract_cases"
        memory_bytes = 176
    with tempfile.TemporaryDirectory() as temp:
        build = Path(temp)
        if args.arguments:
            combined = HERE / "typed_arguments.rs"
        else:
            fixture = (root / "crates/iroha_core/tests/contract_execution_header_binding.rs").read_text()
            start = fixture.index("fn contract_artifact() -> Vec<u8> {")
            end = fixture.index("\n}", start) + 2
            (build / "state_records.rs").write_bytes((HERE / "state_records.rs").read_bytes())
            (build / "state_scan.rs").write_bytes((HERE / "state_scan.rs").read_bytes())
            combined = build / "contracts.rs"
            combined.write_text((HERE / "contracts.rs").read_text() + "\n" + fixture[start:end] + "\n")
        cmd = [args.rustc, "--edition=2024", "-L", f"dependency={ivm.parent}"]
        for name, path in dependency_graph(ivm).items():
            cmd += ["--extern", f"{name}={path}"]
        if args.registrations or args.balances:
            if not args.core_rlib:
                parser.error("registration and balance comparisons require --core-rlib")
            (build / "balances.rs").write_bytes((HERE / "balances.rs").read_bytes())
            (build / "registrations.rs").write_bytes((HERE / "registrations.rs").read_bytes())
            cmd += ["--cfg", "ledger_core", "--extern", f"iroha_core={args.core_rlib.resolve()}"]
        binary = build / "rust-contracts"
        subprocess.run([*cmd, combined, "-o", binary], check=True)
        selection = ["--sm4-ccm"] if args.sm4_ccm else ["--sm4-gcm"] if args.sm4_gcm else []
        if args.state_records:
            selection = ["--state-records"]
        if args.state_scan:
            selection = ["--state-scan"]
        if args.state_count:
            selection = ["--state-count"]
        if args.state_writes:
            selection = ["--state-writes"]
        if args.state_reads:
            selection = ["--state-reads"]
        if args.entry_values:
            selection = ["--entry-values"]
        if args.json_values:
            selection = ["--json-values"]
        if args.pointer_codecs:
            selection = ["--pointer-codecs"]
        if args.state_path:
            selection = ["--state-path"]
        if args.balances:
            selection=["--balances"]
        if args.registrations:
            selection = ["--registrations"]
        if args.quantity_family:
            selection = ["--quantity-family"]
        if args.decimal_family:
            selection = ["--decimal-family"]
        if args.int_family:
            selection = ["--int-family"]
        if args.int_words:
            selection = ["--int-words"]
        if args.chain_id:
            selection = ["--chain-id"]
        if args.termination:
            selection = ["--termination"]
        stock = subprocess.run([binary, *selection], capture_output=True)
        if stock.returncode:
            raise ValueError(stock.stderr.decode())
        wanted = int(stock.stderr.splitlines()[-1])
    subprocess.run([args.kamotsu.resolve(strict=True), "--package", package, "build"], check=True)
    actual = subprocess.run([package / "target/debug" / binary_name], input=stock.stdout,
                            capture_output=True, env={**os.environ, "PATH": ""})
    if actual.returncode or actual.stdout.strip() != str(wanted).encode():
        raise ValueError((actual.returncode, actual.stdout, actual.stderr))
    print(f"{wanted} Rust signed contract executions and controls matched checked-native Makoto.", flush=True)
    if args.compiler_deps:
        deps = args.compiler_deps.resolve(strict=True)
        with tempfile.TemporaryDirectory() as temp:
            binary = Path(temp) / "contract-interpreter"
            cmd = [args.compiler_rustc, "--edition=2024", "-O", "-L", f"dependency={deps}"]
            for crate in ["kamotsu", "makoto_core", "makoto_interp"]:
                rlib, = deps.glob(f"lib{crate}-*.rlib")
                cmd += ["--extern", f"{crate}={rlib}"]
            subprocess.run([*cmd, HERE / "contract_interpreter.rs", "-o", binary], check=True)
            result = subprocess.run([binary, package, str(memory_bytes), "16" if args.arguments else "17"], input=stock.stdout, capture_output=True)
            if result.returncode or result.stdout.strip() != str(wanted).encode():
                raise ValueError((result.returncode, result.stdout, result.stderr))
            print(f"{wanted} Rust signed contract executions and controls matched the Makoto reference interpreter.")


if __name__ == "__main__":
    main()
