"""Compare original Rust generic IVM images on checked-native and reference Makoto."""
import argparse
from pathlib import Path
import subprocess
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
    selected = parser.add_mutually_exclusive_group()
    selected.add_argument("--signature-opcodes", action="store_true", help="exercise the direct signature instructions")
    selected.add_argument("--state-path", action="store_true", help="exercise Name conversion and its host gas escrow")
    selected.add_argument("--signatures", action="store_true", help="exercise the three VERIFY_SIGNATURE schemes")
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
        models=dependency_graph(rust_ivm)
        subprocess.run([args.iroha_rustc, "--edition=2024", "-L", f"dependency={rust_ivm.parent}",
                        "--extern", f"ivm={rust_ivm}", "--extern", f"iroha_crypto={models['iroha_crypto']}",
                        "--extern", f"ivm_abi={models['ivm_abi']}", "--extern", f"iroha_model_base={models['iroha_model_base']}", HERE / "literals.rs", "-o", oracle], check=True)
        build = [args.makoto_rustc, "--edition=2024", "-O", "-L", f"dependency={deps}"]
        for crate in ["kamotsu", "makoto_core", "makoto_interp"]:
            libs = list(deps.glob(f"lib{crate}-*.rlib"))
            if len(libs) != 1:
                raise ValueError(f"expected one {crate} rlib from this compiler build, found {libs}")
            build.extend(["--extern", f"{crate}={libs[0]}"])
        subprocess.run([*build, HERE / "literal_interpreter.rs", "-o", interpreted], check=True, cwd=deps)
        selection = ["--signature-opcodes"] if args.signature_opcodes else ["--signatures"] if args.signatures else []
        if args.state_path:
            selection = ["--state-path"]
        if args.sm4_ccm:
            selection = ["--sm4-ccm"]
        if args.sm4_gcm:
            selection = ["--sm4-gcm"]
        stock = subprocess.run([oracle, *selection], check=True, capture_output=True)
        count = int(stock.stderr.splitlines()[-1])
        for name, run in [
            ("checked native", [package / "target/debug/literal_cases"]),
            ("reference interpreter", [interpreted, package]),
        ]:
            response = subprocess.run(run, input=stock.stdout, capture_output=True)
            if response.returncode or response.stdout.strip() != str(count).encode():
                raise ValueError(f"{name} mismatch: {response.stdout[-250:]} {response.stderr[-400:]}")
            print(f"{count} stock generic IVM literal images matched the {name}.", flush=True)


if __name__ == "__main__":
    main()
