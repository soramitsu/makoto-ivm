"""Compare Int comparisons and scalar projections with the Rust IVM at each gas stage."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
INPUT = 0x200000
HEAP = 0x100000
SCHEMA = bytes.fromhex("07c039457363b9e1d36bbd31d93dec4a")


def crc(data):
    value = (1 << 64) - 1
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0xc96c5795d7870f42 if value & 1 else 0)
    return value ^ ((1 << 64) - 1)


def frame(body):
    return b"NRT0\0\0" + SCHEMA + b"\0" + struct.pack("<QQB", len(body), crc(body), 0) + body


def envelope(value):
    tag = bytearray(hashlib.blake2b(value, digest_size=32).digest())
    tag[-1] |= 1
    return struct.pack(">HBI", 17, 1, len(value)) + value + tag


def integer(number):
    width = 0
    if number:
        width = 1
        while not -(1 << (8 * width - 1)) <= number < (1 << (8 * width - 1)):
            width += 1
    digits = number.to_bytes(width, "little", signed=True)
    return envelope(frame(struct.pack("<I", width) + digits))


def change(data, offset, value):
    out = bytearray(data)
    out[offset] = value
    return bytes(out)


def cases():
    rows = []

    def add(op, left, right, gas=4096, lhs=INPUT, rhs=INPUT + 160, heap=0, r12=0, r13=0, mode=0):
        memory = bytearray(320)
        memory[:len(left)] = left
        memory[160:160 + len(right)] = right
        rows.append(struct.pack("<8Q", op, gas, lhs, rhs, heap, r12, r13, mode) + memory)

    minimum = -(1 << 511)
    maximum = (1 << 511) - 1
    zero = integer(0)
    for op in range(10, 16):
        for lhs, rhs in [
            (0, 0), (-1, 0), (0, -1), (127, 128), (-129, -128), (-128, -129),
            (maximum, minimum), (minimum, maximum), (maximum, maximum), (minimum, minimum),
            (maximum, maximum - 1), (minimum + 1, minimum), (1 << 448, 1 << 447),
            (-(1 << 448), -(1 << 447)),
        ]:
            add(op, integer(lhs), integer(rhs))
        # Both operands may name the same allocation; each read pays its own staged fee.
        for lhs, rhs, used in [
            (HEAP, HEAP + 160, 320), (HEAP, INPUT + 160, 160),
            (INPUT, HEAP + 160, 320), (HEAP, HEAP, 160), (INPUT, INPUT, 0),
            (HEAP, HEAP + 160, 160), (HEAP, INPUT, 8),
        ]:
            add(op, integer(maximum), integer(minimum), lhs=lhs, rhs=rhs, heap=used)

    for byte in range(1, 64):
        pivot = 1 << (byte * 8 - 1)
        a, b = (-pivot - 1, -pivot) if byte & 1 else (pivot - 1, pivot)
        add(10 + byte % 6, integer(a), integer(b))

    good = frame(b"\0" * 4)
    malformed = [
        change(zero, 1, 0), change(zero, 1, 6), change(zero, 2, 2),
        change(zero, 6, 109), change(zero, -1, zero[-1] ^ 1), envelope(b""),
        envelope(change(good, 4, 1)), envelope(change(good, 6, 0)),
        envelope(change(good, 22, 1)), envelope(change(good, 23, 5)),
        envelope(change(good, 31, good[31] ^ 1)), envelope(change(good, 39, 1)),
        envelope(frame(b"\0" * 3)), envelope(frame(b"\x41\0\0\0")),
        envelope(frame(b"\x01\0\0\0")), envelope(frame(b"\x01\0\0\0\0")),
        envelope(frame(b"\x02\0\0\0\xff\xff")), envelope(frame(b"\x02\0\0\0\x7f\0")),
        envelope(frame(b"\0" * 5)),
    ]
    for i, invalid in enumerate(malformed):
        add(10 + i % 6, invalid, zero)
        add(10 + i % 6, zero, invalid)
    for pointer in (0, HEAP, 0x210000, 0x20fff9):
        add(10, zero, zero, lhs=pointer)
        add(11, zero, zero, rhs=pointer)

    # Cross both occurrences of every stage, the instruction fee and the HALT charge.
    left = integer(minimum)
    right = integer(1 << 64)
    costs = [5, 384]
    for value in (left, right):
        n = len(value) - 39
        costs.extend([7, n, 32 + n, 4 * ((n + 7) // 8), 4 * ((n - 40 + 7) // 8)])
    costs.extend([32, 1])
    limit = 0
    for cost in costs:
        limit += cost
        for gas in (limit - 1, limit, limit + 1):
            add(12, left, right, gas)
    for op in [2, 3]:
        for n in [minimum, -(1 << 64), -(1 << 63) - 1, -(1 << 63), -(1 << 63) + 1,
                  -1, 0, 1, (1 << 63) - 1, 1 << 63, (1 << 64) - 1, 1 << 64, maximum]:
            for mode in [0, 1]:
                add(op, integer(n), zero, rhs=0, mode=mode)
                add(op, integer(n), zero, lhs=HEAP, rhs=0, heap=160, mode=mode)
        for reserved, r12, r13, mode in [
            (0, 0, 0, 2), (0, 0, 0, (1 << 64) - 1),
            (1, 0, 0, 1), (0, 1, 0, 0), (0, 0, 1, 1), (1, 1, 1, 2),
        ]:
            add(op, zero, zero, rhs=reserved, r12=r12, r13=r13, mode=mode)
            add(op, malformed[1], zero, rhs=reserved, r12=r12, r13=r13, mode=mode)
        for invalid in malformed:
            add(op, invalid, zero, rhs=0, mode=1)
        for pointer in [0, HEAP, 0x210000, 0x20fff9, (1 << 64) - 1]:
            add(op, zero, zero, lhs=pointer, rhs=0, mode=1)
        # The eight-limb arithmetic debit is required even for an inexact projection.
        limit = 0
        for cost in [5, 384, *costs[2:7], 32, 1]:
            limit += cost
            for gas in [limit - 1, limit, limit + 1]:
                add(op, left, zero, rhs=0, gas=gas, mode=1)
    return rows


def compare(backend, command, batches):
    outcomes = set()
    count = 0
    for data, expected in batches:
        run = subprocess.run(command, input=data, capture_output=True)
        if run.returncode:
            raise RuntimeError(f"{backend} stopped at case {count}: {run.stderr.decode()}")
        actual = run.stdout.splitlines()
        if actual != expected:
            first = next((i for i, pair in enumerate(zip(expected, actual)) if pair[0] != pair[1]),
                         min(len(actual), len(expected)))
            raise ValueError((backend, count + first, expected[first:first+1], actual[first:first+1]))
        outcomes.update(int(line.split()[0]) for line in actual)
        count += len(expected)
    required = {0, 1, 10, 11, 12, 13, 14, 15, 16, 31, 32, 34, 35, 36, 37, 38, 39, 40, 41,
                57, 61, 62}
    assert outcomes >= required, outcomes
    print(f"{count} stock Int comparison/projection executions matched {backend}, including {len(outcomes)} outcomes.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ivm-rlib", type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--rustc", default="rustc")
    args = parser.parse_args()
    dep = args.ivm_rlib.resolve(strict=True)
    kamotsu = args.kamotsu.resolve(strict=True)
    rows = cases()
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / "stock"
        subprocess.run([args.rustc, "--edition=2024", "-L", f"dependency={dep.parent}",
                        "--extern", f"ivm={dep}", HERE / "reference.rs", "-o", oracle], check=True)
        batches = []
        for start in range(0, len(rows), 16):
            batch = rows[start:start + 16]
            data = struct.pack("<Q", len(batch)) + b"".join(batch)
            expected = subprocess.check_output([oracle], input=data).splitlines()
            assert len(expected) == len(batch)
            batches.append((data, expected))
    subprocess.run([kamotsu, "--package", HERE, "build"], check=True)
    compare("checked-native", [HERE / "target/debug/int_comparison_cases"], batches)
    compare("interpreter", [kamotsu, "--package", HERE, "run"], batches)


if __name__ == "__main__":
    main()
