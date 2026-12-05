"""Compare canonical ContractCallBindingV1 decoding with the pinned Iroha ABI."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from compare_contracts import dependency_graph


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ivm-rlib", required=True, type=Path)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--rustc", default="rustc")
    args = parser.parse_args()
    archive = args.ivm_rlib.resolve(strict=True)
    compiler = args.kamotsu.resolve(strict=True)
    command = [args.rustc, "--edition=2024", "-L", f"dependency={archive.parent}"]
    libraries = dependency_graph(archive)
    for name in ("ivm_abi", "iroha_crypto", "norito"):
        command.extend(["--extern", f"{name}={libraries[name]}"])
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / "binding-oracle"
        subprocess.run([*command, HERE / "reference.rs", "-o", oracle], check=True)
        stock = subprocess.run([oracle], check=True, capture_output=True)
    subprocess.run([compiler, "--package", HERE, "build"], check=True)
    native = subprocess.run([HERE / "target/debug/call_binding_cases"], input=stock.stdout, capture_output=True, check=True)
    if native.stdout.strip() != stock.stderr.strip():
        raise ValueError((native.stdout, stock.stderr))
    print(f"{native.stdout.decode().strip()} canonical child binding records matched Rust.")


if __name__ == "__main__":
    main()
