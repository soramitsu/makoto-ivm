"""Compare owned scalar tables, typed records, text, reservations and publication."""
import argparse
import hashlib
from dataclasses import replace
from pathlib import Path
import subprocess
import tempfile

from compare import BASE, HERE, Row, envelope, frame, integer, runtime_rows
from decimals import decimal
from json_values import account, compact, framed, name
from quantities import quantity

ENCODE, TEXT = 0x10050, 0x10053
DECODE = 0x10026
BUILD = 0x1004e
HEAP = 0x100000


def schema(tag):
    body = bytes.fromhex('120100000000000000090500000004') + tag.to_bytes(4, 'little')
    data = bytearray(frame(body, bytes.fromhex('e2dd09d87565ab3ce3fdea1968812ed3')))
    data[39] = 2
    return bytes(data)


def sample(op, tag, word=1, value=b'', gas=5000, ptr=HEAP, count=1):
    data = word.to_bytes(8, 'little') + envelope(schema(tag), 9) + value
    return Row(op, gas, (BASE + 8, ptr, count, 0, 0), data, len(data), 640)


def compact_frame(body, schema_id):
    data = bytearray(frame(body, bytes.fromhex(schema_id)))
    data[39] = 2
    return bytes(data)


def arguments(count):
    fields = count.to_bytes(8, 'little')
    atoms = count.to_bytes(8, 'little')
    for i in range(count):
        field = compact(compact(f'b{i}'.encode())) + compact(schema(3)[40:])
        fields += compact(field)
        atoms += compact(bytes([1, 0, 0, 0, 1, i % 2]))
    types = compact_frame(compact(fields), 'c87966a4103ad5d1ce81ead2de65b1ed')
    domain = b'KOTODAMA_ENTRYPOINT_ARGUMENT_SCHEMA_V1\0'
    digest = bytearray(hashlib.blake2b(domain + types, digest_size=32).digest())
    digest[-1] |= 1
    record = compact_frame(compact(bytes(digest)) + compact(atoms),
                           '87eabd05a0dae4719e421ca815f34449')
    return record, types


def argument_cases():
    for count in (0, 1, 2, 4, 6):
        record, types = arguments(count)
        quote = 32 + len(types) + 2 * len(record) + 7 * (len(record) // 39) + 65536 + 1048576
        first, second = envelope(record, 9), envelope(types, 9)
        memory = first + second
        for base in (BASE, HEAP):
            row = Row(DECODE, 2_000_000, (base, base + len(first), 0, 0, 0),
                      memory, len(memory), 640)
            yield row
            for gas in (0, 4, 5, quote + 4, quote + 5, quote + 6):
                yield replace(row, gas=gas)
            if len(memory) <= 320:
                yield replace(row, heap=320)
            for part in [envelope(record, 6), envelope(record[:-1] + b'!', 9),
                         first[:-1] + bytes([first[-1] ^ 1])]:
                yield replace(row, memory=part + second)
            yield replace(row, memory=first + envelope(types, 6))
            yield replace(row, memory=first + envelope(types[:-1] + b'!', 9))
            yield replace(row, memory=memory[:-1] + bytes([memory[-1] ^ 1]))
            other, _ = arguments(2 if count == 1 else 1)
            first_other = envelope(other, 9)
            yield replace(row, memory=first_other + second, reserve=len(first_other + second),
                          regs=(base, base + len(first_other), 0, 0, 0))


def leaf(tag):
    return (2).to_bytes(4, 'little') + compact(
        bytes.fromhex('08000000000000004b535631010005') + bytes([tag]))


def object_node(*keys):
    names = len(keys).to_bytes(8, 'little') + b''.join(compact(compact(k)) for k in keys)
    return bytes(4) + compact(names)


def array_node(count):
    return (1).to_bytes(4, 'little') + compact(count.to_bytes(2, 'little'))


def construction(nodes, words, extra=b'', base=BASE):
    body = len(nodes).to_bytes(8, 'little') + b''.join(compact(n) for n in nodes)
    shape = compact_frame(compact(body), 'c292689cd08bfc9bd2670c2f36362974')
    table = b''.join(w.to_bytes(8, 'little') for w in words)
    data = table + envelope(shape, 9) + extra
    return Row(BUILD, 5000, (base + len(table), base, len(words), 0, 0),
               data, len(data), 640)


def construction_cases():
    flag = leaf(3)
    for base in (BASE, HEAP):
        # A framed Json spends one decode level on the wrapper. The
        # 32nd enclosing array would produce a pointer JSON_ENCODE rejects.
        for wrappers in (30, 31, 32, 33):
            yield construction([array_node(1)] * wrappers + [flag], [1], base=base)
        # 31 wrappers publish 720 and 904 byte envelopes. One more
        # wrapper must trap before publishing anything.
        for wrappers in (31, 32):
            for width, bonus in ((15, 13), (21, 11)):
                nodes = [object_node(b'k' * (width + bonus))]
                nodes.extend([object_node(b'k' * width)] * (wrappers - 1))
                nested = construction(nodes + [flag], [1], base=base)
                yield replace(nested, heap=4096)
        row = construction([flag], [1], base=base)
        for gas in (0, 4, 5, 6, 19, 20, 21, 22, 36, 37, 38, *range(148, 161), 5000):
            yield replace(row, gas=gas)
            yield replace(row, gas=gas, memory=row.memory[:8] + envelope(b'bad', 6))
        yield replace(row, memory=row.memory[:8]+envelope(b"bad",9))
        yield replace(row, regs=(base + 8, base + 1, 1, 0, 0))
        yield replace(row, regs=(base + 8, base, 0, 0, 0))
        yield replace(row, memory=row.memory[:-1] + bytes([row.memory[-1] ^ 1]))
        for nodes, words in [
            ([flag], [2]), ([object_node()], []), ([array_node(0)], []),
            ([object_node(b'b', b'a'), flag, flag], [1, 0]),
            ([object_node(b'a', b'a'), flag, flag], [0, 1]),
            ([array_node(2), flag], [1]), ([flag, flag], [1, 1]),
            ([object_node(b'z', b'\x01', '猫'.encode()), array_node(2), flag,
              object_node(), flag, array_node(0)], [1, 0]),
            ([], []),
        ]:
            yield construction(nodes, words, base=base)
        for tag, extra in [
            (0, envelope(integer(-51))), (1, decimal(17, 1)), (2, quantity(13, 1)),
            (4, envelope(b'\x00\x08\n"\\', 6)), (12, name(b'alice')),
            (4, envelope(b'\xff', 6)), (4, envelope(b'wrong', 9)),
        ]:
            nodes = [object_node(b'z', b'a'), leaf(tag), flag]
            ptr = base + len(construction(nodes, [0, 1]).memory)
            row = construction(nodes, [ptr, 1], extra, base)
            yield row
            yield replace(row, memory=row.memory[:-1] + bytes([row.memory[-1] ^ 1]))


def cases():
    yield from construction_cases()
    yield from argument_cases()
    for op in (TEXT, ENCODE):
        for word in (0, 1, 2, 2**64 - 1):
            yield sample(op, 3, word)
        for ptr in (0, BASE, HEAP + 1, HEAP + 312, HEAP + 320):
            yield sample(op, 3, ptr=ptr)
        for count in (0, 2, 2**64 - 1):
            yield sample(op, 3, count=count)
        for tag, data in [
            (0, envelope(integer(-11))),
            (0, envelope(integer(2**511 - 1))),
            (0, envelope(integer(-(2**511)))),
            (1, decimal(-111, 2)),
            (1, decimal(1, 28)),
            (1, decimal(0)),
            (2, quantity(13, 1)),
            (2, quantity(0)),
            (4, envelope(b'hi', 6)),
            (4, envelope(b'', 6)),
            (4, envelope('猫'.encode(), 6)),
            (4, envelope(b'a' * 180, 6)),
            (6, name(b'alice')),
            (6, name('猫'.encode())),
        ]:
            # 8 table bytes and the schema envelope precede the selected pointer.
            for ptr in (BASE + 106, HEAP + 106):
                row = sample(op, tag, ptr, data)
                yield row
                yield replace(row, reserve=65536)
                heap = 320 if len(row.memory) <= 320 else 352
                yield replace(row, reserve=65536, heap=heap)
                yield replace(row, memory=row.memory[:-1] + bytes([row.memory[-1] ^ 1]))
            yield sample(op, tag, BASE + 106, envelope(b'oops', 9))
        for tag, data in [
            (4, envelope(b'\xff', 6)),
            (0, envelope(b'', 17)),
            (6, name(b' ')),
            (1, decimal(10, 1)),
            (2, quantity(-1)),
        ]:
            yield sample(op, tag, BASE + 106, data)
        for kind, tag, value in [
            (5, 4, framed(b'{"a":true}')), (7, 1, account()[7:-32]),
            (13, 6, b'\x00\xff'), (13, 6, b''),
            (5, 4, framed(b'{')), (7, 1, b''),
        ]:
            row = sample(op, kind, BASE + 106, envelope(value, tag))
            for budget in (5, 36, 37, 95, 96, 128, 218, 5000):
                yield replace(row, gas=budget)
            yield replace(row, memory=row.memory[:106] + envelope(value, 9))
        row = sample(op, 3)
        for malformed in [
            envelope(b'', 9), envelope(schema(255), 9), envelope(schema(3)[:-1], 9),
            envelope(schema(3), 9)[:-1] + b'!', envelope(b'', 9, size=65537),
        ]:
            yield replace(row, memory=row.memory[:8] + malformed)
        if op == TEXT:
            yield sample(op, 5)
        # Wrong operand kind costs 32 before the first header read. Its charge
        # must fit even when SYSTEM leaves just one unit of the caller's gas.
        wrong = row.memory[:8] + envelope(schema(3), 6)
        for gas in (5, 6, 20, 21, 36, 37, 38, 200):
            yield replace(row, memory=wrong, gas=gas)
        # Schema (91), table (123), leaf (214), pointer (255), publication.
        for row, capture, length in [
            (sample(op, 3), 214, 4 if op == TEXT else 89),
            (sample(op, 4, BASE + 106, envelope(b'hi', 6)), 255, 2 if op == TEXT else 137),
        ]:
            for gas in (0, 1, 4, 5):
                yield replace(row, gas=gas)
            for cost in sorted({32, 91, 123, 214, capture, capture + length}):
                for delta in (-1, 0, 1):
                    yield replace(row, gas=5 + cost + delta)


# Canonical framed AccountId with a two-member multisig controller (threshold 3,
# Ed25519 seeds 21 and 22 at weights 2 and 1), produced by Rust iroha_data_model.
MULTISIG = bytes.fromhex(
    '4e525430000060e81473aed0a1276f1c5776d0f69c3800b3000000000000004222c24029f062f6'
    '0201000000ad010101020300a60102000000000000004e4a210000000000000001000151011c01'
    '3401a101a201cb0152011d01f1016b01b2014601b801de018e0179019701ce0123015c017e0176'
    '01b2012a013d0175010301a20148011901dd018a0201004e4a2100000000000000010001d50142'
    '010701da01190149017701dc01f4016a01db01fe01c201bc012e017501b5012d015a018a014201'
    '18014f01ed01fd01c00100012401f001e301e801da020200')


def check_controllers(oracle, driver, images):
    """Rust records a multisig AccountId leaf. Makoto keeps it outside the profile."""
    for op in (ENCODE, TEXT):
        for ptr in (BASE + 106, HEAP + 106):
            row = sample(op, 7, ptr, envelope(MULTISIG, 1))
            rust = runtime_rows([oracle], [row], images)[0].split()
            local = runtime_rows([driver], [row], images)[0].split()
            if op == TEXT:
                # AccountId has no text spelling. Both trap DecodeError at schema decode.
                assert rust == local and int(rust[0]) != 0, (rust[:6], local[:6])
                continue
            assert int(rust[0]) == 0, rust[:6]
            # UnsupportedController: PC, gas and registers stay at the call.
            assert list(map(int, local[:6])) == [301, 108, row.gas, 0, *row.regs[:2]], local[:6]
    print('4 multisig AccountId controls pinned the local refusal and Rust acceptance or trap.')


def compare_rows(oracle, driver):
    images = {op: subprocess.check_output([oracle, str(op)], input=integer(-1))
              for op in (TEXT, ENCODE, DECODE, BUILD)}
    rows = list(cases())
    for i in range(0, len(rows), 24):
        group = rows[i:i + 24]
        expected = runtime_rows([oracle], group, images)
        actual = runtime_rows([driver], group, images)
        for j, (a, b) in enumerate(zip(expected, actual, strict=True)):
            assert a == b, (i + j, group[j], a[:120], b[:120])
    check_controllers(oracle, driver, images)
    print(f'{len(rows)} Rust scalar table results, faults, gas and memory matched checked native.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kamotsu', type=Path, required=True)
    parser.add_argument('--ivm-rlib', type=Path, required=True)
    args = parser.parse_args()
    lib = args.ivm_rlib.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / 'oracle'
        native = [f'-Lnative={d}' for d in (lib.parent.parent / 'build').glob('*/out')]
        subprocess.run(['rustc', '--edition=2024', '-L', f'dependency={lib.parent}', *native,
                        '--extern', f'ivm={lib}', HERE / 'reference.rs', '-o', oracle], check=True)
        subprocess.run([args.kamotsu, '--package', HERE, 'build'], check=True)
        compare_rows(oracle, HERE / 'target/debug/int_operand_cases')
