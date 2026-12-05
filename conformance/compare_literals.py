"""Compare original Rust generic IVM images on checked-native and reference Makoto."""
import argparse
from pathlib import Path
import subprocess
from importlib import util
import tempfile

from compare_contracts import dependency_graph

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--ivm-rlib", required=True, type=Path)
    parser.add_argument("--compiler-deps", required=True, type=Path)
    parser.add_argument("--iroha-rustc", default="rustc")
    parser.add_argument("--makoto-rustc", default="rustc")
    parser.add_argument("--native-only", action="store_true", help="skip the reference interpreter replay")
    parser.add_argument("--oracle", type=Path,
                        help="reuse a stock oracle already built from this literals.rs and the pinned archives")
    selected = parser.add_mutually_exclusive_group()
    selected.add_argument("--debug", action="store_true", help="exercise DEBUG_PRINT and DEBUG_LOG")
    selected.add_argument("--digests", action="store_true", help="exercise all six digest host calls")
    selected.add_argument("--signature-opcodes", action="store_true", help="exercise the direct signature instructions")
    selected.add_argument("--signatures", action="store_true", help="exercise the three VERIFY_SIGNATURE schemes")
    selected.add_argument("--standalone-proof", action="store_true", help="exercise the standalone verify-proof refusal")
    parser.add_argument("--iroha-core-rlib", type=Path, help="matching ledger CoreHost archive for --core-inputs")
    selected.add_argument("--core-inputs", action="store_true", help="exercise the ledger public-input registry and trigger context")
    selected.add_argument("--memory-merkle", action="store_true", help="exercise full and compact memory proofs")
    selected.add_argument("--register-merkle", action="store_true", help="exercise compact register proofs")
    selected.add_argument("--public-inputs", action="store_true", help="exercise named public host inputs")
    selected.add_argument("--sm2", action="store_true", help="exercise SM2 verification")
    selected.add_argument("--sm4-ccm", action="store_true", help="exercise SM4 CCM seal and open")
    selected.add_argument("--sm4-gcm", action="store_true", help="exercise SM4 GCM seal and open")
    args = parser.parse_args()
    rust_ivm = args.ivm_rlib.resolve(strict=True)
    compiler = args.kamotsu.resolve(strict=True)
    deps = args.compiler_deps.resolve(strict=True)
    package = HERE / "literals"
    subprocess.run([compiler, "--package", package, "build"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / "stock-ivm"
        interpreted = Path(tmp) / "literal-interpreter"
        dependencies = dependency_graph(rust_ivm)
        if args.core_inputs:
            if args.iroha_core_rlib is None:
                parser.error("--core-inputs requires --iroha-core-rlib")
            spec = util.spec_from_file_location("ledger_depth", HERE / "ledger_depth/compare.py")
            depth = util.module_from_spec(spec)
            spec.loader.exec_module(depth)
            cmd = depth.rust_command(args.iroha_core_rlib.resolve(strict=True), rust_ivm)
            cmd[0] = args.iroha_rustc
            cmd.extend(["--cfg", "ledger_inputs"])
        else:
            cmd = [args.iroha_rustc, "--edition=2024", "-L", f"dependency={rust_ivm.parent}",
                   "--extern", f"ivm={rust_ivm}"]
        if args.oracle is not None:
            # A prebuilt oracle stands in when the pinned dependency archives can no longer be linked.
            if args.oracle.stat().st_mtime < (HERE / "literals.rs").stat().st_mtime:
                parser.error("--oracle is older than literals.rs")
            oracle = args.oracle.resolve(strict=True)
        else:
            cmd.extend(["--extern", f"iroha_crypto={dependencies['iroha_crypto']}", HERE / "literals.rs", "-o", oracle])
            subprocess.run(cmd, check=True)
        build = [args.makoto_rustc, "--edition=2024", "-O", "-L", f"dependency={deps}"]
        for crate in ["kamotsu", "makoto_core", "makoto_interp"]:
            libs = list(deps.glob(f"lib{crate}-*.rlib"))
            if len(libs) != 1:
                raise ValueError(f"expected one {crate} rlib from this compiler build, found {libs}")
            build.extend(["--extern", f"{crate}={libs[0]}"])
        subprocess.run([*build, HERE / "literal_interpreter.rs", "-o", interpreted], check=True, cwd=deps)
        selection = ["--signature-opcodes"] if args.signature_opcodes else ["--signatures"] if args.signatures else []
        if args.sm4_ccm:
            selection = ["--sm4-ccm"]
        if args.sm4_gcm:
            selection = ["--sm4-gcm"]
        if args.standalone_proof:
            selection = ["--standalone-proof"]
        if args.core_inputs:
            selection = ["--core-inputs"]
        if args.memory_merkle:
            selection = ["--memory-merkle"]
        if args.register_merkle:
            selection = ["--register-merkle"]
        if args.public_inputs:
            selection = ["--public-inputs"]
        if args.sm2:
            selection = ["--sm2"]
        if args.debug:
            selection = ["--debug"]
        if args.digests:
            selection = ["--digests"]
        stock = subprocess.run([oracle, *selection], check=True, capture_output=True)
        count = int(stock.stderr.splitlines()[-1])
        runs = [("checked native", [package / "target/debug/literal_cases"])]
        if not args.native_only:
            runs.append(("reference interpreter", [interpreted, package]))
        for name, run in runs:
            response = subprocess.run(run, input=stock.stdout, capture_output=True)
            if response.returncode or response.stdout.strip() != str(count).encode():
                raise ValueError(f"{name} mismatch: {response.stdout[-250:]} {response.stderr[-400:]}")
            print(f"{count} stock generic IVM literal images matched the {name}.", flush=True)


if __name__ == "__main__":
    main()
