"""Run every public Decimal call through both Rust hosts and the native baseline runner."""

import argparse
from dataclasses import dataclass, replace
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from compare import BASE, HERE, envelope, frame, integer, runtime_rows, signed


def decimal(n, scale=0):
    magnitude = signed(n)
    schema = bytes.fromhex("ba2ffed52e4d8ee16f17efefe1828524")
    body = struct.pack("<I", len(magnitude)) + magnitude + bytes([scale])
    return envelope(frame(body, schema), kind=18)


@dataclass(frozen=True)
class Case:
    number: int
    regs: tuple
    memory: bytes
    gas: int = 1_000_000
    reserve: int = 0
    heap: int = 640

    def encode(self, image):
        size = len(self.memory)
        header = struct.pack("<11Q", self.number, self.gas, *self.regs[:5], size,
                             self.reserve or size, self.heap, self.regs[5])
        return header + self.memory + struct.pack("<Q", len(image)) + image

    def register(self, index, value):
        regs = list(self.regs)
        regs[index] = value
        return replace(self, regs=tuple(regs))


def call(op, a, b=(2, 0), c=(3, 0), scale=2, rounding=4, mode=0):
    regs = [0] * 6
    frames = [integer(a[0]) if op == 0 else decimal(*a)]
    if 2 <= op <= 12 or op == 16:
        frames.append(decimal(*b))
    if op == 16:
        frames.extend([decimal(*c), integer(scale)])
        regs[4] = rounding
    elif op == 6:
        frames.append(integer(scale))
        regs[3] = rounding
    elif op == 15:
        regs[3] = rounding
    if 1 <= op <= 6 or op == 13:
        regs[4] = mode
    memory = bytearray()
    for index, value in enumerate(frames):
        regs[index] = BASE + len(memory)
        memory.extend(value)
    return Case(0x10120 + op, tuple(regs), bytes(memory))


def cases():
    # Representative successful executions for the complete debit walk.
    samples = [call(op, (37, 1), (25, 1)) for op in range(17)]
    samples[5] = call(5, (7, 0), (8, 0))
    samples[13] = call(13, (-5, 0))
    samples.extend([call(5, (17, 0), (21, 0), mode=1), call(2, (199, 2), (1, 2)),
                    call(13, (19, 1), mode=1), call(4, (1, 28), (1, 1), mode=1)])
    controls = []
    for op, row in enumerate(samples[:17]):
        count = 4 if op == 16 else 3 if op == 6 else 2 if 2 <= op <= 12 else 1
        for index in range(count):
            at = row.regs[index] - BASE
            controls.append(row.register(index, 0))
            controls.append(row.register(index, row.regs[index] - BASE + 0x100000))
            for offset, data in [(0, b"\x00\x12" if row.memory[at + 1] == 17 else b"\x00\x11"),
                                 (2, b"\x02"), (3, b"\xff" * 4), (8, b"\x01")]:
                start = at + offset
                controls.append(replace(row, memory=row.memory[:start] + data + row.memory[start + len(data):]))
        if op < 7 or op >= 13:
            controls.append(replace(row, reserve=65536))
            controls.append(replace(row, reserve=65536, heap=320 if len(row.memory) <= 320 else 352))
        if 1 <= op <= 6 or op == 13:
            controls.append(row.register(4, 2))
        if 1 <= op <= 5 or op in (13, 15):
            controls.append(row.register(2, 1))
        if op in (6, 15, 16):
            controls.append(row.register(4 if op == 16 else 3, 7))
        if op == 16:
            controls.append(row.register(5, 1).register(0, 0))
        for n, scale in [(0, 0), (-1, 28), ((1 << 511) - 1, 0), (-(1 << 511), 0)]:
            controls.append(call(op, (n, scale), (-1, 0), mode=1))
    # Structural faults, nominal limits, redundant mantissas, invalid scales,
    # and trailing bytes after a funded canonicality probe.
    valid = decimal(7, 1)[7:-32]
    schema = valid[6:22]
    bad = [b"", bytes(110), frame(valid[40:]), frame(valid[40:] + b"x", schema),
           frame(bytes([1, 0, 0, 0, 0, 1]), schema), decimal(100, 1)[7:-32],
           decimal(0, 2)[7:-32], decimal(1, 29)[7:-32], valid[:-1]]
    for value in bad:
        controls.append(replace(samples[1], memory=envelope(value, kind=18)))
    for mode in [0, 1]:
        controls.extend([call(1, (-(1 << 511), 0), mode=mode),
                         call(4, (1, 28), (1, 28), mode=mode),
                         call(5, (1, 0), (0, 0), mode=mode),
                         call(5, (2, 0), (7, 0), mode=mode),
                         call(5, (1, 0), (1 << 30, 0), mode=mode),
                         call(6, (1, 0), scale=29, mode=mode),
                         call(13, (-7, 1), mode=mode)])
    controls.extend([call(16, (2, 1), scale=-1), call(16, (1, 0), c=(0, 0)),
                     call(16, (1 << 500, 0), (1 << 500, 0), (1 << 500, 0)),
                     call(5, (0, 0), (7, 2)), call(5, (-11, 2), (11, 4))])
    for mode in range(7):
        for n in [-35, -25, -1, 1, 25, 35]:
            controls.extend([call(15, (n, 1), rounding=mode),
                             call(6, (n, 0), (-10, 0), scale=0, rounding=mode),
                             call(16, (n, 0), (1, 0), (-10, 0), scale=0, rounding=mode)])
    # A denominator may need a long Euclidean or factor sequence. Exercise
    # both extreme directions of scale alignment and a full-width product.
    maximum = (1 << 511) - 1
    controls.extend([call(5, (1, 0), (1 << 510, 0)),
                     call(5, (1, 0), (5 ** 200, 0)),
                     call(16, (maximum, 0), (maximum, 0), (1, 28), scale=28),
                     call(16, (maximum, 28), (maximum, 28), (maximum, 0), scale=0),
                     call(16, (maximum, 28), (10 ** 28, 0), (1, 0), scale=0),
                     call(4, (2 ** 28, 28), (5 ** 28, 28)),
                     call(6, (1, 0), scale=29, rounding=7, mode=2),
                     call(16, (1, 0), scale=29, rounding=7)])
    # Every power used by comparison's conservative alignment bound.
    for places in range(29):
        controls.append(call(9, (1 << (64 + places), 0), (1, places)))
    rng = random.Random(0x10120)
    def value():
        n = rng.getrandbits(rng.choice([17, 64, 127, 501])) | 1
        return (-n if rng.randrange(2) else n, rng.randrange(29))
    for op in range(17):
        for _ in range(18):
            controls.append(call(op, value(), value(), value(), rng.randrange(29), rng.randrange(7), 1))
    return samples, controls


def compare(oracle, native, family, corpus, required):
    samples, controls = corpus()
    images = {row.number: subprocess.check_output([oracle, str(row.number)], input=integer(-1))
              for row in samples}
    def observe(rows):
        return runtime_rows([oracle], rows, images)

    # Rust keeps the unfunded stage's gas. Starting at completion, one gas
    # below the spent prefix therefore exposes the preceding completed debit.
    pending = samples
    cuts = set()
    while pending:
        previous = []
        for row, output in zip(pending, observe(pending), strict=True):
            spent = row.gas - int(output.split()[2])
            assert 0 <= spent <= row.gas
            if spent:
                previous.append(replace(row, gas=spent-1))
                cuts.update([previous[-1], replace(row, gas=spent)])
        pending = previous
    rows = samples + controls + sorted(cuts, key=lambda r: (r.number, r.gas, r.memory))
    statuses = set()
    for start in range(0, len(rows), 32):
        group = rows[start:start+32]
        expected = observe(group)
        actual = runtime_rows([native], group, images)
        for i, (rust, makoto) in enumerate(zip(expected, actual, strict=True)):
            case = group[i]
            if rust != makoto:
                raise ValueError((start+i, hex(case.number), case, rust, makoto))
            statuses.add(int(rust.split()[0]))
            if start+i < 17:
                assert rust.split()[0] == b"0" and rust.split()[6] == b"1"
    assert required <= statuses, required - statuses
    print(f"{len(rows)} {family} programs across 17 calls matched Rust CoreHost and DefaultHost, including {len(cuts)} gas controls.")


def main(family, corpus, required):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--ivm-rlib", required=True, type=Path)
    args = parser.parse_args()
    lib = args.ivm_rlib.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="decimal-operands-") as tmp:
        oracle = Path(tmp) / "oracle"
        subprocess.run(["rustc", "--edition=2024", "-L", f"dependency={lib.parent}",
                        "--extern", f"ivm={lib}", HERE/"reference.rs", "-o", oracle], check=True)
        subprocess.run([args.kamotsu, "--package", HERE, "build"], check=True)
        compare(oracle, HERE/"target/debug/int_operand_cases", family, corpus, required)


if __name__ == "__main__":
    main("Decimal", cases, {0, 1, 2, *range(10, 19), *range(101, 108), 110, 111, 112,
                201, 204, 205, 206, 208, 209, 210, 211})
