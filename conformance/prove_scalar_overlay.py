"""Prove mutation journaling, reservation, enumeration or decimal rounding decisions in the selected production module."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--kamotsu", type=Path, required=True)
selection = parser.add_mutually_exclusive_group()
selection.add_argument("--host-output", action="store_true", help="prove output limit priority and publication")
selection.add_argument("--decimal-round", action="store_true", help="prove all signed rounding directions")
selection.add_argument("--state-walk", action="store_true", help="prove count and page traversal decisions")
selection.add_argument("--state-reserve", action="store_true", help="prove general State reservation accounting")
args = parser.parse_args()
module = "state_walk" if args.state_walk else "scalar_overlay"
name = "walk_proof" if args.state_walk else "overlay_proof"
if args.host_output:
    module, name = "host_output", "output_proof"
if args.decimal_round:
    module, name = "decimal_round", "round_proof"
if args.state_reserve:
    module, name = "state_reserve", "reserve_proof"
source = Path(__file__).resolve().parents[1] / "src"
with tempfile.TemporaryDirectory(prefix=f"{module}-") as tmp:
    package = Path(tmp)
    (package / "src").mkdir()
    (package / "Kamotsu.toml").write_text(
        f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2027"\n'
        f'[toolchain]\nmakoto = "0.1.0"\n[library]\nmodules = ["{module}"]\n')
    for filename in (f"{module}.mkt", f"{module}.spec.mkt"):
        shutil.copyfile(source / filename, package / "src" / filename)
    shutil.copytree(Path(__file__).resolve().parent / module,
                    package / "proofs" / module)
    subprocess.run([args.kamotsu.resolve(), "--package", package, "prove"], check=True)
