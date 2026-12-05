"""Compare ordinary SYSVAR_CHAIN_ID executions with stock IVM registers, gas and all resident bytes."""
import argparse
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ivm-rlib", type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--rustc", default="rustc")
    args = parser.parse_args()
    dep = args.ivm_rlib.resolve(strict=True)
    compiler = args.kamotsu.resolve(strict=True)
    with tempfile.TemporaryDirectory() as temp:
        oracle = Path(temp) / "chain_reference"
        subprocess.run([args.rustc, "--edition=2024", "-L", f"dependency={dep.parent}",
                        "--extern", f"ivm={dep}", HERE/"reference.rs", "-o", oracle], check=True)
        stock = subprocess.check_output([oracle])
    assert len(stock.splitlines()) == 80
    subprocess.run([compiler, "--package", HERE, "build"], check=True)
    for backend, cmd in [("checked-native", [HERE/"target/debug/chain_id_cases"]),
                         ("interpreter", [compiler, "--package", HERE, "run"])]:
        result = subprocess.run(cmd, capture_output=True, check=True)
        if result.stdout != stock:
            a = result.stdout.splitlines()
            b = stock.splitlines()
            index = next((i for i, (x,y) in enumerate(zip(a,b)) if x != y), min(len(a),len(b)))
            raise ValueError((backend,index,a[index:index+1],b[index:index+1]))
        print(f"80 stock IVM chain-ID cases matched {backend}.")


if __name__ == "__main__":
    main()
