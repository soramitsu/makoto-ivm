"""Compare whole baseline images, charged gas and published bytes for the three pointer codecs."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from compare import BASE, HERE, MASK, SCHEMA, Row, envelope, frame, integer, runtime_rows, signed

NAME, WRAP, UNWRAP = 0x5C, 0x5D, 0x5E
DECIMAL = bytes.fromhex("ba2ffed52e4d8ee16f17efefe1828524")
QUANTITY = bytes.fromhex("e4769984c81ce0e8b678f2eb06274ee3")
NAME_SCHEMA = bytes.fromhex("b73a6bf4d29e5b67bc7360d7dc5ea5b9")


def name(text, schema=NAME_SCHEMA):
    n = len(text)
    prefix = bytes([n]) if n < 128 else bytes([128 | (n & 127), n >> 7])
    wire = bytearray(frame(prefix + text, schema))
    wire[39] = 2
    return bytes(wire)


def scaled(n, scale, schema):
    data = signed(n)
    return frame(struct.pack("<I", len(data)) + data + bytes([scale]), schema)


def cases():
    def row(op, data, selector=0, pointer=BASE, gas=100000, reserve=None, heap=640):
        return Row(op, gas, (pointer, selector, 0, 0, 0), data,
                   len(data) if reserve is None else reserve, heap)

    for tag in (*range(21), 65535, 65536, 65553, MASK):
        yield row(UNWRAP, b"x", tag, pointer=0)
    yield row(WRAP, b"x", pointer=0)
    yield row(NAME, b"x", pointer=0)
    yield row(WRAP, b"x", pointer=24)
    for op in (NAME, WRAP, UNWRAP):
        for ptr in (1, 25, 0x100000 + 319, BASE + 65535, MASK):
            yield row(op, b"x", pointer=ptr)
    numbers = [integer(-(1 << 511)), integer(0), integer((1 << 511) - 1)]
    numbers += [envelope(scaled(-125, 2, DECIMAL), 18), envelope(scaled(125, 2, QUANTITY), 16)]
    values = numbers + [envelope(b"", 6), envelope(b"payload", 9), envelope(name(b"ko"), 3)]
    invalid = [
        envelope(scaled(-1, 0, QUANTITY), 16), envelope(scaled(120, 1, DECIMAL), 18),
        envelope(scaled(1, 29, QUANTITY), 16), envelope(scaled(1, 0, DECIMAL), 16),
        envelope(frame(b"\x01\0\0\0\0"), 17), envelope(b"x" * 109, 17),
        envelope(b"x" * 110, 16), envelope(b"short", 18),
        envelope(frame(b"\x02\0\0\0\x01"), 17),
        envelope(frame(b"\x01\0\0\0\0X"), 17),
        envelope(frame(b"\x01\0\0\0\x01X"), 17),
    ]
    # Decode precedence matters when more than one field is wrong. Hold the
    # surrounding digest valid while varying each header byte and combining
    # impossible lengths, signed mantissas, scale bytes and trailing data.
    for tag, schema in ((17, SCHEMA), (16, QUANTITY), (18, DECIMAL)):
        tails = (b"", b"\0", b"\1", b"\xff", b"\x1d", b"\0\0", b"\x80\0", b"\x80\xff",
                 b"\xff\x1d", bytes(3), b"\xff\xff\0", b"\1\0\x1d", bytes(64))
        for count in (0, 1, 2, 64, 65, 65536):
            for tail in tails:
                wire = frame(struct.pack("<I", count) + tail, schema)
                yield row(WRAP, envelope(wire, tag))
        for at in range(40):
            wire = bytearray(frame(bytes(4 + (tag != 17)), schema))
            wire[at] ^= 1
            yield row(WRAP, envelope(wire, tag))
    for value in values + invalid:
        wrapped = envelope(value, 9)
        for ptr in (BASE, 0x100000):
            yield row(WRAP, value, pointer=ptr)
            yield row(UNWRAP, wrapped, value[1], pointer=ptr)
        for expected in (0, 2, 65536 + value[1]):
            yield row(UNWRAP, wrapped, expected)
    for inner in (b"", b"short", envelope(b"x", 12), integer(1) + b"x", integer(1)[:-1] + b"\0"):
        yield row(UNWRAP, envelope(inner, 9))
    for op in (WRAP, UNWRAP, NAME):
        data = {WRAP: integer(7), UNWRAP: envelope(integer(7), 9), NAME: envelope(name(b"ko"), 9)}[op]
        yield row(op, data, reserve=65536)
        yield row(op, data, reserve=65536, heap=320)
        yield row(op, data[:-1] + bytes([data[-1] ^ 1]))
        yield row(op, envelope(b"wrong type", 6))
        # Include the instruction cost, the reservation threshold and the following HALT.
        quote = 16 + len(data) - (0 if op == WRAP else 39) + (65536 if op == NAME else 0)
        for gas in (0, 4, 5, quote + 4, quote + 5, quote + 6, quote + 10):
            yield row(op, data, gas=gas)
    # A declared input beyond the quotation limit fails before the large body is read.
    yield row(NAME, envelope(b"", 9, size=32769), reserve=65536)
    for length in (127, 128, 254, 255, 256):
        yield row(NAME, envelope(name(b"x" * length), 9))
    for payload in (name("e\u0301".encode()), name("é".encode()), name(b""), name(b"hello"), name("東京".encode()), name(b"@"),
                    name(b"bad name"), name(b"\xff"), name(b"abc", bytes(16)), b"x"):
        yield row(NAME, envelope(payload, 9))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--ivm-rlib", type=Path, required=True)
    parser.add_argument("--native-only", action="store_true")
    args = parser.parse_args()
    k = args.kamotsu.resolve()
    lib = args.ivm_rlib.resolve(strict=True)
    rows = list(cases())
    with tempfile.TemporaryDirectory(prefix="pointer-codecs-") as tmp:
        oracle = Path(tmp) / "oracle"
        native = [f"-Lnative={d}" for d in (lib.parent.parent / "build").glob("*/out")]
        subprocess.run(["rustc", "--edition=2024", "-L", f"dependency={lib.parent}", *native,
                        "--extern", f"ivm={lib}", HERE / "reference.rs", "-o", oracle], check=True)
        subprocess.run([k, "--package", HERE, "build"], check=True)
        images = {op: subprocess.check_output([oracle, str(op)], input=integer(-1))
                  for op in (NAME, WRAP, UNWRAP)}
        commands = [("native", [HERE / "target/debug/int_operand_cases"])]
        if not args.native_only:
            commands.append(("interpreter", [k, "--package", HERE, "run"]))
        for label, cmd in commands:
            statuses = set()
            for start in range(0, len(rows), 12):
                group = rows[start:start+12]
                expected = runtime_rows([oracle], group, images)
                got = runtime_rows(cmd, group, images)
                for i, (rust, makoto) in enumerate(zip(expected, got, strict=True)):
                    assert rust == makoto, (label, start+i, group[i], rust, makoto)
                    statuses.add(int(rust.split()[0]))
            assert {0, 1, 2, 3, 4, 206, 209, 210, 211} <= statuses, statuses
            print(f"{len(rows)} Rust pointer results, fault codes, gas and original bytes matched {label}.")


if __name__ == "__main__":
    main()
