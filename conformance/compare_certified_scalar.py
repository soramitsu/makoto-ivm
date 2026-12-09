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


def split(data):
    size = 0
    for i, byte in enumerate(data[:10]):
        size |= (byte & 127) << (7*i)
        if byte < 128:
            start = i+1
            assert size <= len(data)-start
            return data[start:start+size], data[start+size:]
    raise ValueError("bad compact field")


def fields(data):
    while data:
        field, data = split(data)
        yield field


def caps(case):
    # The fifth top-level Parameters field governs smart contract execution.
    # The adjacent executor limits can differ.
    parts = list(fields((case / "parameters.bare").read_bytes()))
    fuel, memory, depth, items, size = fields(parts[4])
    assert len(items) == len(size) == 8
    return struct.unpack("<QQ", items + size)


def worker_fault(case, code_hash):
    # External -> transaction outcome -> Err -> Validation -> IvmFaultV1.
    data = (case / "output-0.bare").read_bytes()
    assert data[:4] == bytes(4)
    external, = fields(data[4:])
    _, transaction, _ = fields(external)
    error, _ = split(transaction)
    assert error[0] == 1
    rejection, = fields(error[1:])
    assert rejection[:4] == struct.pack("<I", 2)
    validation, = fields(rejection[4:])
    assert validation[:4] == struct.pack("<I", 4)
    fault, = fields(validation[4:])
    kind, site = fields(fault)
    code, selector, position = fields(site)
    assert code == code_hash and selector == bytes.fromhex("010000000400000000")
    assert position[:5] == bytes.fromhex("0100000008")
    return int.from_bytes(kind, "little"), int.from_bytes(position[5:], "little")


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
    path = b"sc/" + digest(address[1:]).hex().encode() + b"/" + slot
    assert bare_key == bytes([len(path)]) + path

    def replay(items, capacity, limit, kind, offset, charge, opening, closing, expected_usage=None):
        status = {-1: 0, 0: 1, 20: 13, 25: 25, 26: 26}[kind]
        returned = kind == -1
        record = b"" if closing is None else unbox(closing)
        usage = (1, len(path) + 64 + len(record)) if returned else (0, 0)
        if expected_usage is not None:
            assert usage == expected_usage
        args = [len(image), len(frame), 3, limit, status, offset, limit - charge]
        args += [items, capacity, *usage] + [0] * 5 + [7 if opening is None else 8]
        data = (struct.pack("<17Q", *args) + image + frame + b"run" + key + signature
                + code_hash + address[1:] + word(len(slot)) + slot
                + (b"" if opening is None else unbox(opening))
                + word(int(returned)) + word(len(record)) + record + word(0))
        result = subprocess.run([binary], input=data, capture_output=True)
        assert result.returncode == 0 and result.stdout.strip() == b"1", (args, result)

    previous = root / "closing.nrt"
    opening = None
    heights = [h for h in (3, 4, 5) if (root / f"fresh-height-{h}").is_dir()]
    assert heights in ([3], [3, 4, 5])
    for height in heights:
        case = root / f"fresh-height-{height}"
        assert (case / "opening.nrt").read_bytes() == previous.read_bytes()
        previous = case / "closing.nrt"
        manifest = json.loads((case / "manifest.json").read_text())
        decision, = manifest["decisions"]
        refused = decision != 1
        items, capacity = caps(case)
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
        kind, offset = worker_fault(case, code_hash) if refused else (-1, 0)
        replay(items, capacity, limit, kind, offset, charge, opening, closing)
        print(f"H{height} matched signed Worker decision, {charge} gas and scalar World delta "
              f"(limits {items}/{capacity}, kind {kind}, PC {offset}).")
        opening = closing

    # The production host retains a provisional overlay until its transaction
    # owner handles a trap. The protected entry exposes only committed effects.
    limits = root / "output-limits.txt"
    if limits.exists():
        first = root / "fresh-height-3/closing-state.bare"
        stored = first.read_bytes() if first.exists() else None
        rows = limits.read_text().splitlines()[1:]
        outcomes = set()
        for row in rows:
            (items, capacity, limit, kind, pc, charged, count, size,
             diagnostic_kind, diagnostic_pc, diagnostic_charge) = map(int, row.split())
            outcomes.add(kind)
            if kind in (25, 26) and count:
                assert (count, size) == (1, 64 + len(path))
            replay(items, capacity, limit, kind, pc, charged, None,
                   stored if kind == -1 else None, (count, size) if kind == -1 else (0, 0))
            # WsvHost omits the consensus output meter. Run the same call
            # under the ordinary ample caps to compare its independent result.
            replay(4096, 8388608, limit, diagnostic_kind, diagnostic_pc,
                   diagnostic_charge, None, stored if diagnostic_kind == -1 else None)
        assert outcomes == {-1, 0, 25, 26}
        print(f"{len(rows)} deployed output boundaries matched both Rust hosts.")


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
