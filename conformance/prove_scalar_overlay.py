"""Prove mutation authority, staging and rollback in the production module."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--kamotsu", type=Path, required=True)
args = parser.parse_args()
source = Path(__file__).resolve().parents[1] / "src"
with tempfile.TemporaryDirectory(prefix="scalar-overlay-") as tmp:
    package = Path(tmp)
    (package / "src").mkdir()
    (package / "Kamotsu.toml").write_text(
        '[package]\nname = "overlay_proof"\nversion = "0.1.0"\nedition = "2027"\n'
        '[toolchain]\nmakoto = "0.1.0"\n[library]\nmodules = ["scalar_overlay"]\n')
    for name in ("scalar_overlay.mkt", "scalar_overlay.spec.mkt"):
        shutil.copyfile(source / name, package / "src" / name)
    shutil.copytree(Path(__file__).resolve().parent / "scalar_overlay",
                    package / "proofs" / "scalar_overlay")
    subprocess.run([args.kamotsu.resolve(), "--package", package, "prove"], check=True)
