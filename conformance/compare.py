"""Compare checked Makoto to the Rust IVM built from the revision under test."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ivm-rlib', required=True, type=Path)
    parser.add_argument('--kamotsu', required=True, type=Path)
    args = parser.parse_args()
    dep = args.ivm_rlib.resolve(strict=True)
    subprocess.run([args.kamotsu.resolve(), '--package', HERE, 'build'], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / 'reference'
        subprocess.run(['rustc', '--edition=2024', '-L', f'dependency={dep.parent}', '--extern', f'ivm={dep}', HERE/'reference.rs', '-o', oracle], check=True)
        rust = subprocess.run([oracle], capture_output=True, check=True)
        native = subprocess.run([HERE/'target/debug/ivm_scalar_vectors'], input=rust.stdout, env={**os.environ,'PATH':''},capture_output=True)
        if native.returncode or native.stdout.split()[:1] != rust.stderr.split()[:1]:
            raise ValueError(f'native mismatch {native.returncode} at case {native.stdout.decode()}')
        print(rust.stderr.decode().strip(), 'matched checked Makoto')

if __name__ == '__main__':
    main()
