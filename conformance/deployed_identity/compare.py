"""Compare the checked-native and interpreted guest with a stock registered identity corpus."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent

def corpus(evidence):
    report = json.loads((evidence / "identity.json").read_bytes())
    def read(name):
        return (evidence / name).read_bytes()
    image, manifest = read("clock.to"), read("2.signing.nrt")
    address = report["address"].encode("ascii")
    artifact = read("2.artifact.bare")
    assert len(address) == 60 and len(artifact) == 43 and report["ivm_gas"] > 0
    controls = json.loads(read("simulation-controls.json"))
    low = controls["below"]
    budget = report["ivm_gas"]
    site = low["fault"]["site"]
    assert controls["exact"]["ok"] and controls["exact"]["gas_used"] == budget
    assert not low["ok"] and low["gas_limit"] == budget - 1
    assert low["fault"]["kind"]["kind"] == "OutOfGas"
    assert site["selector"] == {"kind": "Entrypoint", "value": 0}
    assert site["position"]["kind"] == "Execute"
    diagnostic = low["vm_diagnostic"]
    assert diagnostic["pc"] - diagnostic["entrypoint_pc"] == site["position"]["value"]["pc_offset"]
    assert diagnostic["gas_used"] == low["gas_used"]
    header = struct.pack("<QQQQQ", len(image), len(manifest), budget,
                         low["gas_used"], diagnostic["pc"])
    return (header + image + manifest + read("manifest-signer.bin")
            + read("manifest-signature.bin") + artifact[-32:] + address)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--compiler-deps", required=True, type=Path)
    parser.add_argument("--rustc", default="rustc", help="rustc matching the supplied compiler libraries")
    args = parser.parse_args()
    packet = corpus(args.evidence)
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    expected = subprocess.check_output([HERE / "target/debug/identity_cases"], input=packet)
    print(expected.decode().strip(), flush=True)
    with tempfile.TemporaryDirectory() as d:
        runner = Path(d) / "reference-interpreter"
        deps = args.compiler_deps.resolve()
        cmd = [args.rustc, "--edition=2024", "-O", "-L", f"dependency={deps}"]
        for crate in ["kamotsu", "makoto_interp"]:
            (rlib,) = deps.glob(f"lib{crate}-*.rlib")
            cmd.extend(["--extern", f"{crate}={rlib}"])
        subprocess.run([*cmd, HERE.parent / "authority/interpreter.rs", "-o", runner], check=True)
        actual = subprocess.check_output([runner, HERE], input=packet)
        if actual != expected:
            raise ValueError((actual, expected))
    print("The reference interpreter reproduced the signed identity and its policy and gas controls.")

if __name__ == "__main__":
    main()
