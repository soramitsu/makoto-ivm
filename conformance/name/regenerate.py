"""Reproduce name normalization tables from the ICU4X dependency of the pinned Rust IVM."""
from pathlib import Path
import argparse
import hashlib
import json
import subprocess
import sys

HERE = Path(__file__).resolve().parent
p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--ivm-rlib", type=Path, required=True)
p.add_argument("--work", type=Path, required=True)
p.add_argument("--rustc", default="rustc")
args = p.parse_args()
root = args.ivm_rlib.resolve()
assert hashlib.file_digest(root.open("rb"), "sha256").hexdigest() == "0517fffa24355c12e49c241bd1bf2838ab0c68c890b901a71e307464b1946168"
fingerprints = root.parent.parent / ".fingerprint"


def child(parent, name):
    build = parent.stem.removeprefix("lib")
    manifest = fingerprints / build / ("lib-" + build.rsplit("-", 1)[0] + ".json")
    stamp, = [n.to_bytes(8, "little").hex() for _, crate, _, n in json.loads(manifest.read_bytes())["deps"]
              if crate == name]
    paths = sorted(entry for entry in fingerprints.glob("*/lib-" + name)
                   if entry.read_text().strip() == stamp)
    for entry in paths:
        archive = root.parent / ("lib" + name + "-" + entry.parent.name.rsplit("-", 1)[1] + ".rlib")
        if archive.is_file():
            return archive
    raise ValueError(f"missing {name} archive referenced by {parent.name}")


abi = child(root, "ivm_abi")
model = child(abi, "iroha_model_base")
deps = [("iroha_model_base", model), ("icu_normalizer", child(model, "icu_normalizer")), ("norito", child(abi, "norito"))]
args.work.mkdir(exist_ok=True, parents=True)
binary = args.work / "unicode-properties"
cmd = [args.rustc, "--edition=2024", "-O", "-L", f"dependency={root.parent}"]
for crate, file in deps:
    cmd.extend(["--extern", f"{crate}={file}"])
subprocess.run([*cmd, HERE / "unicode.rs", "-o", binary], check=True)
properties = args.work / "properties.txt"
with properties.open("wb") as output:
    subprocess.run([binary], stdout=output, check=True)
tables = args.work / "nfc_tables.mkt"
subprocess.run([sys.executable, HERE / "tables.py", properties, tables], check=True)
if tables.read_bytes() != (HERE.parents[1] / "src/nfc_tables.mkt").read_bytes():
    raise SystemExit(f"generated normalization tables differ: {tables}")
print("Normalization tables reproduced byte-for-byte.")
