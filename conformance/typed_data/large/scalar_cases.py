"""One guest word under the canonical EntrypointValueTypeV1 wire descriptor."""
import importlib.util
from pathlib import Path
import struct
import sys

from json_codec_cases import compact, tlv
from numeric_getter_cases import name_frame

NUMERIC = Path(__file__).resolve().parents[2] / 'numeric'
sys.path.insert(0, str(NUMERIC))
numeric_spec = importlib.util.spec_from_file_location('numeric_cases', NUMERIC / 'compare.py')
numeric = importlib.util.module_from_spec(numeric_spec)
sys.modules[numeric_spec.name] = numeric
numeric_spec.loader.exec_module(numeric)
SCHEMA = bytes.fromhex('e2dd09d87565ab3ce3fdea1968812ed3')
HEAP = 0x100000
INPUT = 0x200000
SCALL = 0x62010053


def field(value):
    return compact(len(value)) + value


def frame(body):
    raw = numeric.pointers.frame(body)
    return raw[:6] + SCHEMA + raw[22:39] + b'\x02' + body


def schema(nodes):
    tape = struct.pack('<Q', len(nodes)) + b''.join(field(n) for n in nodes)
    return frame(field(tape))


def leaf(kind):
    return struct.pack('<IBI', 5, 4, kind)


def row(desc, word, operand=b'', *, table=None, words=1, gas=3_000_000,
        cursor=128, syscall=SCALL, envelope=None):
    head = envelope if envelope is not None else tlv(9, desc)
    table_offset = max(128, (len(head) + 7) & ~7)
    heap = head.ljust(table_offset, b'\0') + struct.pack('<Q', word) + operand
    pointer = HEAP + table_offset if table is None else table
    return (syscall | words << 32, gas, len(heap), pointer, cursor), heap, bytes(128)


def fixtures():
    bool_schema = schema([leaf(3)])
    arg = HEAP + 136
    for kind, pointer_type in ((0, 17), (1, 18), (2, 16)):
        desc = schema([leaf(kind)])
        for mantissa in (0, 1, -1, 12345, 2**64 + 1, -(2**511), 2**511 - 1):
            if kind == 2 and mantissa < 0:
                continue
            for scale in ((0,) if kind == 0 or mantissa == 0 else (0, 1, 28)):
                data = numeric.envelope(pointer_type, mantissa, scale)
                yield row(desc, arg, data)
        yield row(desc, arg, tlv(pointer_type, b'malformed'))
    for word in (0, 1, 2, 2**64 - 1):
        yield row(bool_schema, word)
    for table, words in ((HEAP + 129, 1), (HEAP + 240, 1), (0, 1), (2**64 - 1, 1),
                         (INPUT, 1), (HEAP + 128, 0), (HEAP + 128, 2)):
        yield row(bool_schema, 1, table=table, words=words)
    for kind, pointer_type in ((4, 6), (6, 3)):
        desc = schema([leaf(kind)])
        for payload in (b'', b'a', '漢字'.encode(), b'\xff', name_frame(b'name'), name_frame(b'a#b')):
            yield row(desc, arg, tlv(pointer_type, payload))
        yield row(desc, arg, tlv(4, b''))
        good = bytearray(tlv(pointer_type, b'x' if kind == 4 else name_frame(b'x')))
        good[-1] ^= 1
        yield row(desc, arg, good)
        for pointer in (0, 0x210000, 0x20fffb, 2**64 - 1):
            yield row(desc, pointer)
    for kind in (5, 7, 8, 9, 10, 11, 12, 13, 14):
        yield row(schema([leaf(kind)]), 0)
    unit = struct.pack('<I', 6)
    some = struct.pack('<I', 2)
    either = struct.pack('<I', 3)
    pair = struct.pack('<IBH', 1, 2, 2)
    vector = struct.pack('<IBBB', 4, 2, 1, 64)
    for nodes in ([], [unit], [some], [some, unit], [either, unit, leaf(0)],
                  [pair, unit, unit], [vector, unit], [unit, unit], [vector],
                  [struct.pack('<IBH', 1, 2, 1)], [struct.pack('<IBBB', 4, 2, 1, 65), unit]):
        yield row(schema(nodes), 0)
    corrupt = bytearray(bool_schema)
    corrupt[-1] ^= 1
    for desc in (corrupt, bool_schema[:-1], b'', b'wrong'):
        yield row(desc, 1)
    for bad in (tlv(6, bool_schema), b'\xe0\x00' + bytes(48)):
        for gas in (4, 5, 6, 36, 37, 38, 3000000):
            yield row(bool_schema, 1, envelope=bad, gas=gas)
    checked = bytearray(tlv(9, bool_schema))
    checked[-1] ^= 1
    yield row(bool_schema, 1, envelope=checked)
    for kind, word, operand in ((3, 1, b''), (4, arg, tlv(6, b'text'))):
        desc = schema([leaf(kind)])
        base = 5 + 32 + len(desc)
        visit = base + 32 + 32 + len(desc)
        for stage in (5, base, base + 32, visit, visit + len(operand), visit + len(operand) + 4):
            for delta in (-1, 0, 1):
                yield row(desc, word, operand, gas=stage + delta)
    for n in (127, 128, 1024, 32768, 65497, 65536, 256000, 1048395, 1048396, 1048397):
        yield row(schema([leaf(4)]), arg, tlv(6, b'a' * n))
    yield from descriptor_boundaries()


def descriptor_boundaries():
    unit = struct.pack('<I', 6)
    option = struct.pack('<I', 2)
    for depth in (127, 128, 255, 256, 257):
        yield row(schema([option] * (depth - 1) + [unit]), 0)
    for length in (32767, 32768, 32769, 65535, 65536, 65537):
        for remaining in (-1, 0, 1):
            # Over-limit headers fail before the schema-length charge.
            quote = 32 if length > 65536 else 32 + length
            yield row(bytes(length), 1, gas=5 + quote + remaining)
