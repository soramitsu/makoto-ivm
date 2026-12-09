"""Check every reviewed ABI row against the production runtime handler gate."""
import argparse
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--kamotsu", type=Path, required=True)
args = parser.parse_args()
ivm = Path(__file__).resolve().parents[1]
spec = ivm.parent / "ivm_abi/src/baseline_surface.spec.mkt"
rows = [line.split("|") for line in spec.read_text().splitlines() if line.startswith("// | 0x")]
assert rows and all(row[5].strip() in ("run", "admit") for row in rows)
numbers = [int(row[1], 16) for row in rows]
assert len(set(numbers)) == len(numbers)
with tempfile.TemporaryDirectory(dir=ivm / "conformance") as temp:
    package = Path(temp)
    (package / "src").mkdir()
    (package / "Kamotsu.toml").write_text(
        '[package]\nname="dispatch_check"\nversion="0.1.0"\nedition="2027"\n'
        '[toolchain]\nmakoto="0.1.0"\n[dependencies]\n'
        f'ivm={{path="../.."}}\n[capabilities]\nio=true\n')
    (package / "src/main.mkt").write_text(
        'fn main()->u8 uses io {\n'
        f'let numbers=[{",".join(str(n)+"u32" for n in numbers)}];\n'
        'let mut i=0usize; while i<numbers.len() decreases numbers.len()-i {\n'
        'if baseline_run::has_handler(numbers[i],true,true,true,true) { print_uint(1); } '
        'else { print_uint(0); } println(); i+=1; } 0 }\n')
    subprocess.run([args.kamotsu.resolve(), "--package", package, "build"], check=True)
    flags = subprocess.check_output([package / "target/debug/dispatch_check"]).splitlines()
    for row, flag in zip(rows, flags, strict=True):
        assert flag in (b"0", b"1")
        assert (flag == b"1") == (row[5].strip() == "run"), row
    print(f"{len(rows)} ABI entries matched production dispatch, {flags.count(b'1')} executing.")
