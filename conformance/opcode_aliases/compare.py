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
args = p.parse_args()
archive = args.ivm_rlib.resolve()
assert hashlib.file_digest(archive.open("rb"), "sha256").hexdigest() == "0517fffa24355c12e49c241bd1bf2838ab0c68c890b901a71e307464b1946168"
args.work.mkdir(parents=True, exist_ok=True)
oracle = args.work / "opcode-alias-reference"
subprocess.run(["rustc", "+1.99.1", "--edition=2024", "-L", f"dependency={archive.parent}", "--extern",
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
