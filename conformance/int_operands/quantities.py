"""Exercise every Quantity syscall, preserving nominal frames even at zero."""

from dataclasses import replace
import random
import struct

from compare import BASE, envelope, frame, integer, signed
from decimals import Case, decimal, main


def quantity(n, scale=0):
    magnitude = signed(n)
    schema = bytes.fromhex("e4769984c81ce0e8b678f2eb06274ee3")
    body = struct.pack("<I", len(magnitude)) + magnitude + bytes([scale])
    return envelope(frame(body, schema), kind=16)


def call(op, a, b=(2, 0), c=(3, 0), scale=2, rounding=4, mode=0):
    regs = [0] * 6
    if op == 0:
        frames = [integer(a[0])]
    elif op == 1:
        frames = [decimal(*a)]
    else:
        frames = [quantity(*a)]
    if op >= 3:
        frames.append(decimal(*b) if op in (5, 6, 7, 16) else quantity(*b))
    if op == 16:
        frames.extend([decimal(*c), integer(scale)])
        regs[4] = rounding
    elif op in (7, 9):
        frames.append(integer(scale))
        regs[3] = rounding
    if op in (0, 1) or 3 <= op <= 9:
        regs[4] = mode
    memory = bytearray()
    for i, encoded in enumerate(frames):
        regs[i] = BASE + len(memory)
        memory.extend(encoded)
    return Case(0x10140 + op, tuple(regs), bytes(memory))


def cases():
    samples = [call(op, (37, 1), (2, 0)) for op in range(17)]
    controls = []
    for op, row in enumerate(samples):
        count = 4 if op == 16 else 3 if op in (7, 9) else 2 if op >= 3 else 1
        for index in range(count):
            at = row.regs[index] - BASE
            controls.extend([row.register(index, 0), row.register(index, 0x100000 + at)])
            wrong = 17 if row.memory[at + 1] == 16 else 16
            for offset, data in [(1, bytes([wrong])), (2, b"\x02"),
                                 (3, b"\xff" * 4), (8, b"\x01")]:
                start = at + offset
                controls.append(replace(row, memory=row.memory[:start] + data + row.memory[start + len(data):]))
        if op < 10 or op == 16:
            controls.extend([replace(row, reserve=65536), replace(row, reserve=65536, heap=352)])
        if op in (0, 1, 3, 4, 5, 6, 8):
            controls.append(row.register(2, 1))
        if op < 10:
            controls.append(row.register(4, 2))
        if op in (7, 9, 16):
            controls.append(row.register(4 if op == 16 else 3, 7))
            controls.append(call(op, (2, 0), scale=29))
        for n, scale in [(0, 0), (-1, 28), ((1 << 511) - 1, 0), (-(1 << 511), 0)]:
            controls.append(call(op, (n, scale), (-1, 0), mode=1))
    controls.append(samples[16].register(5, 1).register(0, 0))
    valid = quantity(7, 1)[7:-32]
    schema = valid[6:22]
    for value in [b"", bytes(110), frame(valid[40:]), frame(valid[40:] + b"x", schema),
                  quantity(-1, 1)[7:-32], quantity(100, 1)[7:-32],
                  quantity(0, 2)[7:-32], quantity(1, 29)[7:-32], valid[:-1]]:
        controls.append(replace(samples[2], memory=envelope(value, kind=16)))
    for mode in [0, 1]:
        samples.extend([call(0, (-1, 0), mode=mode), call(1, (-1, 28), mode=mode),
                        call(4, (1, 0), mode=mode), call(5, (1, 0), (-1, 0), mode=mode),
                        call(6, (1, 0), (0, 0), mode=mode), call(8, (1, 0), (3, 0), mode=mode)])
        controls.extend([call(3, ((1 << 511) - 1, 0), mode=mode),
                         call(5, (1, 28), (1, 1), mode=mode),
                         call(7, (1, 0), (-2, 0), scale=0, mode=mode),
                         call(9, (1, 0), scale=-1, mode=mode)])
    rng = random.Random(0x10140)
    def value():
        return (rng.getrandbits(rng.choice([17, 64, 127, 501])) | 1, rng.randrange(29))
    for op in range(17):
        for _ in range(18):
            controls.append(call(op, value(), value(), value(), rng.randrange(29), rng.randrange(7), 1))
    return samples, controls


if __name__ == "__main__":
    main("Quantity", cases, {0, 1, 2, *range(10, 19), 108, 109, 110, 111, 112,
                             201, 204, 205, 206, 208, 209, 210, 211})
