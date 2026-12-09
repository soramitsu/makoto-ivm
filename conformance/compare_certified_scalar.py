"""Compare signed scalar execution, gas and the changed World row with a certified Rust Worker."""
import argparse
from hashlib import blake2b
import json
from pathlib import Path
import struct
import subprocess


def word(n):
    return struct.pack("<Q", n)


def unbox(data):
    assert data[:8] == word(len(data) - 8)
    return data[8:]


def digest(data):
    raw = bytearray(blake2b(data, digest_size=32).digest())
    raw[-1] |= 1
    return bytes(raw)


def commitment(bare):
    if bare is None:
        return None
    return digest(b"iroha:world-net-delta:value:bare-v1\0" + bare + word(len(bare))).hex()


def compare(binary, root):
    # Use the exact signed deployment, including its signer and contract address.
    image = unbox((root / "2.code.bare").read_bytes())
    frame = (root / "2.signing.nrt").read_bytes()
    key = (root / "2.signer").read_bytes()
    signature = (root / "2.signature").read_bytes()
    code_hash = (root / "2.artifact.bare").read_bytes()[-32:]
    address = (root / "2.address.bare").read_bytes()
    assert len(key) == 32 and len(signature) == 64
    assert len(address) == 61 and address[0] == 60
    bare_key = (root / "state-path.bare").read_bytes()
    slot = bare_key.rsplit(b"/", 1)[-1]
    assert slot in (b"balance", b"pkdeploy_verified_lane_relay_shadow")
    reserved = slot != b"balance"
    path = b"sc/" + digest(address[1:]).hex().encode() + b"/" + slot
    assert bare_key == bytes([len(path)]) + path

    previous = root / "closing.nrt"
    opening = None
    for height in ((3,) if reserved else (3, 4, 5)):
        case = root / f"fresh-height-{height}"
        assert (case / "opening.nrt").read_bytes() == previous.read_bytes()
        previous = case / "closing.nrt"
        manifest = json.loads((case / "manifest.json").read_text())
        refused = reserved or height == 5
        decision = 182 if reserved else 180 if refused else 1
        assert manifest["decisions"] == [decision]
        limit = int((case / "call-limit.txt").read_text())
        charge = int((case / "gas-0.txt").read_text())
        # State originals are expected results only. Check their commitments
        # against the complete change set extracted from the Worker Worlds.
        output = case / "closing-state.bare"
        closing = output.read_bytes() if output.exists() else None
        name = "world.smart_contract_state"
        changes = [row for row in manifest["execution_changes"] if row["field"] == name]
        expected = [] if opening == closing else [
            dict(field=name, key=commitment(bare_key),
                 before=commitment(opening), after=commitment(closing))
        ]
        assert changes == expected, (changes, expected)
        if refused:
            assert closing == opening

        # The certified Rust oracle checks the exact rejection site in the
        # typed Worker failure. Send the predecessor bytes to the signed entry.
        # The native checker reads expected value bytes only after it returns.
        record = b"" if closing is None else unbox(closing)
        status = 13 if reserved else int(refused)
        offset = 16 if reserved else 40
        fields = [len(image), len(frame), 3, limit, status, offset, limit - charge]
        fields += [0] * 9 + [7 if opening is None else 8]
        data = (struct.pack("<17Q", *fields) + image + frame + b"run" + key + signature
                + code_hash + address[1:] + word(len(slot)) + slot
                + (b"" if opening is None else unbox(opening))
                + word(int(not refused)) + word(len(record)) + record + word(0))
        result = subprocess.run([binary], input=data, capture_output=True)
        assert result.returncode == 0 and result.stdout.strip() == b"1", (height, result)
        print(f"H{height} matched signed Worker decision, {charge} gas and scalar World delta.")
        opening = closing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("fixtures", type=Path, nargs="+",
                        help="makoto_certified_world_execution OUT --contract-state-{write,clear,reserved}")
    args = parser.parse_args()
    package = Path(__file__).resolve().parent / "contracts"
    subprocess.run([args.kamotsu, "--package", package, "build"], check=True)
    for root in args.fixtures:
        compare(package / "target/debug/contract_cases", root)


if __name__ == "__main__":
    main()
