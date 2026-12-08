"""Compare the complete deployed subject TLV and runtime costs with stock WsvHost."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from compare_contracts import dependency_graph


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--iroha", type=Path, required=True, help="matching Rust source checkout")
    parser.add_argument("--ivm", type=Path, required=True, help="stock Rust IVM library")
    args = parser.parse_args()
    stock = args.ivm.resolve()
    kamotsu = args.kamotsu.resolve()
    graph = dependency_graph(stock)
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / "subject-reference"
        fixture = (args.iroha / "crates/iroha_core/tests/contract_execution_header_binding.rs").read_text()
        start = fixture.index("fn contract_artifact() -> Vec<u8> {")
        end = fixture.index("\n}", start) + 2
        source = Path(tmp) / "reference.rs"
        source.write_text((HERE / "reference.rs").read_text() + "\n" + fixture[start:end] + "\n")
        build = ["rustc", "--edition=2024", source, "-L", f"dependency={stock.parent}"]
        for name in ["ivm", "iroha_data_model", "iroha_crypto", "norito", "ivm_abi", "iroha_allocation"]:
            build += ["--extern", f"{name}={graph[name]}"]
        for native in (stock.parent.parent / "build").glob("*/out"):
            build += ["-L", f"native={native}"]
        subprocess.run([*build, "-o", oracle], check=True)
        evidence = subprocess.check_output([oracle])
        assert len(evidence) > 12 * (60 + 8 + 158)
        subprocess.run([kamotsu, "--package", HERE, "build"], check=True)
        subprocess.run([HERE / "target/debug/subject_cases"], input=evidence, check=True)
        print("Matched stock contract subjects, gas and all 158 TLV bytes in 12 executions; "
              "checked exact and one-less gas on a signed registered entry, invalid rebinding and absent scope.", flush=True)
