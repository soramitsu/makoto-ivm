"""Exercise both immediate encodings of every assigned baseline syscall in an actual program."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from abi_v1_coverage import read_surface

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--kamotsu", type=Path, required=True)
p.add_argument("--ivm-rlib", type=Path, required=True)
p.add_argument("--iroha", type=Path, required=True)
p.add_argument("--work", type=Path, required=True)
p.add_argument("--rustc", default="rustc +1.99.1", help="compiler that built the Rust archive")
args = p.parse_args()
archive = args.ivm_rlib.resolve()
with archive.open("rb") as source:
    print(f"Rust archive {archive.name} sha256 {hashlib.file_digest(source, 'sha256').hexdigest()}", flush=True)
args.work.mkdir(parents=True, exist_ok=True)
oracle = args.work / "opcode-alias-reference"
subprocess.run([*args.rustc.split(), "--edition=2024", "-L", f"dependency={archive.parent}", "--extern",
                f"ivm={archive}", HERE / "reference.rs", "-o", oracle], check=True)
subprocess.run([args.kamotsu, "--package", HERE, "build"], check=True)
rows, _, _ = read_surface(args.iroha)
words = [opcode << 24 | number for number, _ in rows for opcode in (0x60, 0x62)]
data = b"".join(struct.pack("<I", word) for word in words)
native = HERE / "target/debug/opcode_aliases"
expected = subprocess.check_output([oracle], input=data).splitlines()
actual = subprocess.check_output([native], input=data).splitlines()
assert len(actual) == len(expected) == len(words)
for word, ref, result in zip(words, expected, actual):
    assert ref == result, (hex(word), ref, result)
print(f"{len(words)} matched SCALL/SYSTEM program executions over {len(rows)} syscall IDs with four units of gas")
