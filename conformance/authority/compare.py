"""Compare the checked-native and interpreted guest with a stock certified caller corpus."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent

def corpus(evidence):
    report = json.loads((evidence / "authority.json").read_bytes())
    def read(name):
        return (evidence / name).read_bytes()
    image, manifest = read("clock.to"), read("2.signing.nrt")
    caller = bytes.fromhex(report["public_key"])
    artifact = read("2.artifact.bare")
    assert len(caller) == 32 and len(artifact) == 43 and report["ivm_gas"] > 0
    header = struct.pack("<QQQ", len(image), len(manifest), report["ivm_gas"])
    return (header + image + manifest + read("manifest-signer.bin")
            + read("manifest-signature.bin") + artifact[-32:] + caller)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--compiler-deps", required=True, type=Path)
    parser.add_argument("--rustc", default="rustc", help="rustc matching the supplied compiler libraries")
    args = parser.parse_args()
    packet = corpus(args.evidence)
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    expected = subprocess.check_output([HERE / "target/debug/authority_cases"], input=packet)
    print(expected.decode().strip(), flush=True)
    with tempfile.TemporaryDirectory() as d:
        runner = Path(d) / "reference-interpreter"
        deps = args.compiler_deps.resolve()
        cmd = [args.rustc, "--edition=2024", "-O", "-L", f"dependency={deps}"]
        for crate in ["kamotsu", "makoto_interp"]:
            (rlib,) = deps.glob(f"lib{crate}-*.rlib")
            cmd.extend(["--extern", f"{crate}={rlib}"])
        subprocess.run([*cmd, HERE / "interpreter.rs", "-o", runner], check=True)
        actual = subprocess.check_output([runner, HERE], input=packet)
        if actual != expected:
            raise ValueError((actual, expected))
    print("The reference interpreter reproduced all three stock cases.")

if __name__ == "__main__":
    main()
