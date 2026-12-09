"""Compare canonical JSON transport, construction, execution faults and charged gas."""
import argparse
import math
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from compare import BASE, HERE, Row, envelope, frame, integer, runtime_rows

ENCODE, DECODE, OBJECT = 0x57, 0x58, 0x81
SCHEMA = bytes.fromhex("db404a728cd8c93f7e44a888133f6719")


def compact(data):
    n = len(data)
    prefix = bytearray()
    while n >= 128:
        prefix.append(128 | (n & 127))
        n >>= 7
    return bytes(prefix) + bytes([n]) + data


def framed(text):
    data = bytearray(frame(compact(compact(text)), SCHEMA))
    data[39] = 2
    return bytes(data)


def documents():
    yield from [
        b'', b'null', b'true', b'false', b'False', b' null', b'null ', b'[]', b'{}',
        b'{"a":1,"b":[null,false,{"x":2}]}', b'{"a":1, "b":2}', b'{"a":1,"a":1}',
        b'{"z":1,"a":2}', b'{"":0,"a":1}', b'{"a":1,}', b'[1,]', b'{]', b'[',
        br'{"\n":0," ":1}', br'{" ":0,"\n":1}', br'"\u001f"', br'"\u001F"',
        br'"\u0061"', br'"\/"', br'"\b\f\n\r\t\\"', br'"\ud800"', b'"\xff"',
        '"é😀"'.encode(), b'"' + b'a'*127 + b'"', b'0', b'-0', b'1.', b'01',
        b'-9223372036854775808', b'-9223372036854775809', str(2**128-1).encode(),
        str(2**128).encode(), b'0.0', b'-0.0', b'0.00', b'1.0', b'1e+0', b'1E0',
        b'1e-05', b'0.00001', b'1e-6', b'1e+16', b'1e16', b'1e+309', b'1e-325',
        b'5e-324', b'4e-324', b'1e-323', b'2.2250738585072014e-308',
        b'1.7976931348623157e+308', b'1.7976931348623158e+308',
    ]
    for depth in (31, 32, 33):
        for child in (b'', b'1'):
            yield b'['*depth + child + b']'*depth
    rng = random.Random(41)
    for _ in range(128):
        value = struct.unpack('<d', rng.randbytes(8))[0]
        if math.isfinite(value):
            yield repr(value).encode()
            yield format(value, '.17g').encode()


FIELDS = (0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x80, 0x82, 0x83, 0x10160, 0x10161, 0x10162, 0x10166, 0x10167)


def name(text):
    data = bytearray(frame(compact(text), bytes.fromhex('b73a6bf4d29e5b67bc7360d7dc5ea5b9')))
    data[39] = 2
    return envelope(bytes(data), 3)


ACCOUNT = 'sorauﾛ1NkﾍﾒRAﾌﾎzLsﾉaPg53ﾊﾐp6SﾏﾅﾏcgNJsﾇzkjﾃUｽAﾗMUUXV1'


def account():
    key = bytes.fromhex('0b513ad9b4924015ca0902ed079044d3ac5dbec2306f06948c10da8eb6e39f2d')
    public = (33).to_bytes(8, 'little') + b''.join(bytes([1, b]) for b in b'\0' + key)
    data = bytearray(frame(bytes(4) + compact(public),
                           bytes.fromhex('60e81473aed0a1276f1c5776d0f69c38')))
    data[39] = 2
    return envelope(bytes(data), 1)


def account_updates():
    from dataclasses import replace
    target = account()
    key = name(b'b')
    for text in (b'{}', b'[]', b'{"b":null}', b'{"a":0,"c":2}'):
        doc = envelope(framed(text), 4)
        memory = doc + key + target
        row = Row(0x83, 2000000, (BASE, BASE + len(doc), BASE + len(doc) + len(key), 0, 0),
                  memory, len(memory), 640)
        yield row
        yield replace(row, reserve=65536)
        yield replace(row, memory=memory[:-1] + bytes([memory[-1] ^ 1]))
        yield replace(row, regs=(BASE, BASE + len(doc), BASE, 0, 0))
        quote = 16 + len(memory) - 3 * 39 + 65536
        for gas in (4, 5, quote + 4, quote + 5, quote + 6):
            yield replace(row, gas=gas)


def members():
    for op in FIELDS:
        if op == 0x83:
            yield from account_updates()
            continue
        def call(text, key=b'b', word=0, gas=2000000, heap=640, reserve=None,
                 bad_key=False, bad_value=False, location=BASE):
            doc = envelope(framed(text), 9 if bad_value else 4)
            k = envelope(b'bad', 9) if bad_key else name(key)
            data = doc + k
            return Row(op, gas, (location, location+len(doc), word, 0, 0),
                       data, len(data) if reserve is None else reserve, heap)
        for text in [b'{}', b'[]', b'null', b'{"a":1,"c":2}', b'{"b":null}',
                     b'{"b":false}', b'{"b":true}', b'{"b":"0x"}', b'{"b":"0xa5ff"}',
                     b'{"b":"0xAf"}', b'{"b":"0x1"}', b'{"b":""}', b'{"b":"a b"}',
                     br'{"b":"a\n\u0000"}', b'{"b":{"x":[1,2]},"d":0}',
                     br'{"a":[{"b":"x,y"}],"b":"right"}', b'{"z":0,"a":1}']:
            yield call(text)
        for key in (b'a', b'b', b'c', b'd', b'zz', b'', b'a b', b'"', b'\\'):
            yield call(b'{"b":false,"d":"0x12"}', key)
        if op == 0x79:
            yield call(br'{"b":[-0.0,1e+20,"\u001f",{"x":1.0}]}')
            yield call(b'{"b":"'+b'a'*128+b'"}')
        if op == 0x82:
            for word in (0, (1<<63)-1, 1<<63, (1<<64)-1):
                yield call(b'{}', word=word)
        if 0x10160 <= op <= 0x10162:
            for n in ['', '0', '-0', '00', '+1', '1', '-1', '1.0', '0.01', '-5.25',
                      '1e2', '1.', '.2', '0.'+'0'*27+'1', '0.'+'0'*28+'1',
                      str(2**511-1), str(2**511), str(-2**511), str(-2**511-1)]:
                yield call(('{"b":"'+n+'"}').encode())
        valid = b'{"b":true}' if op == 0x10167 else b'{"b":"0x7a"}'
        if 0x10160 <= op <= 0x10162:
            valid = b'{"b":"17"}'
        if op == 0x7b:
            valid = ('{"b":"' + ACCOUNT + '"}').encode()
            yield call(valid)
            yield call(valid.replace(b'sora', b'test'))
        if op == 0x7c:
            valid = b'{"b":"fox$birds.red"}'
            for identifier in [
                'fox$birds.red', 'fox$birds', 'fox$birds.universal', 'fox$Birds.red',
                'fox$$birds.red', 'fox$birds..red', 'fox$birds.red.extra', 'fox$.red',
                '$birds.red', 'fox$birds.', 'fox$birds.-red', 'fox$birds.red-',
                'fox$ab--x.red', 'fox$a_b.1-2', 'fox$例え.red', '猫$birds.red',
                'é$birds.red', 'é$birds.red', 'fox@night$birds.red',
                *('n'*n+'$birds.red' for n in (126,127,128,255,256)),
                *('n'*255+'$'+'d'*n+'.'+'s'*63 for n in (60,61,63,64)),
            ]:
                yield call(('{"b":"'+identifier+'"}').encode(), reserve=65536)
        if op == 0x80:
            valid = b'{"b":"6pEP9RjNoZ7beWkT3pLfKoM1dyfi"}'
            yield call(valid)
            yield call(b'{"b":"6pEP9RjNoZ7beWkT3pLfKoM1dyfj"}')
            yield call(b'{"b":"7jaUwtjho8A6LeqoJkME4XNCWHvr"}')
        yield call(valid, bad_key=True)
        yield call(valid, bad_value=True)
        yield call(valid, location=0x100000)
        yield call(valid, reserve=65536)
        yield call(valid, reserve=65536, heap=320)
        yield call(valid, heap=320)
        quote = 16 + (1048537 if op == 0x79 else 65536) + len(framed(valid)) + len(name(b'b'))-39 + (8 if op==0x82 else 16)
        for gas in (0, 4, 5, quote+4, quote+5, quote+6):
            yield call(valid, gas=gas)


def boundaries():
    # The key occupies INPUT. HEAP holds the complete JSON envelope,
    # including the 39-byte pointer overhead at the 1 MiB boundary.
    key = name(b'b')
    for op, limit, output_limit in ((0x10167, 32768, 65536), (0x79, 1048537, 1048537)):
        for length in (limit - 1, limit, limit + 1):
            if length > 1048537:
                # HEAP is exactly 1 MiB. Prepare must reject the oversized
                # declaration while it can still read the seven-byte header.
                value = envelope(b'', 4, size=length)
            else:
                head = b'{"b":true,"z":"'
                tail = b'"}'
                pad = length - len(framed(head + tail))
                while len(framed(head + b'x' * pad + tail)) > length:
                    pad -= 1
                wire = framed(head + b'x' * pad + tail)
                assert len(wire) == length
                value = envelope(wire, 4)
            quote = 16 + length + len(key) - 39 + output_limit + 16
            for gas in (5 + quote - 1, 5 + quote, 5 + quote + 1, 5 + quote + 4):
                yield Row(op, gas, (0x100000, BASE, 0, 0, 0), key + value, len(key), 1048576)


def idna_cases():
    key = name(b'b')
    for label, stock, local in [(b'xn--bcher-kva', 0, 300), (b'xn--a', 4, 300),
                                        (b'xn--invalid-', 4, 4), (b'xn--caf-dma', 0, 300)]:
        doc = envelope(framed(b'{"b":"token$' + label + b'.universal"}'), 4)
        yield Row(0x7c, 100000, (BASE, BASE + len(doc), 0, 0, 0),
                  doc + key, len(doc + key), 640), stock, local


def check_idna(oracle, driver, images):
    for row, rust_status, local_status in idna_cases():
        rust = runtime_rows([oracle], [row], images)[0].split()
        local = runtime_rows([driver], [row], images)[0].split()
        assert int(rust[0]) == rust_status, rust[:6]
        if local_status == 300:
            assert list(map(int, local[:6])) == [300, 108, row.gas, 0, *row.regs[:2]], local[:6]
        else:
            assert rust == local
    print('4 NFT IDNA controls pinned the local refusal and Rust acceptance or trap.')



def cases():
    yield from members()
    yield from boundaries()
    def row(op, data, ptr=BASE, gas=100000, reserve=None, heap=640):
        return Row(op, gas, (ptr, 19, 0, 0, 0), data,
                   len(data) if reserve is None else reserve, heap)

    for op, tag in ((ENCODE, 4), (DECODE, 9), (OBJECT, 4)):
        valid = envelope(framed(b'{}'), tag)
        for ptr in (BASE, 0x100000, 0, BASE+1):
            yield row(op, valid, ptr)
        yield row(op, valid, reserve=65536)
        yield row(op, valid, reserve=65536, heap=320)
        quote = 16 + 65536 + (0 if op == OBJECT else len(valid)-39)
        for gas in (0, 4, 5, quote+4, quote+5, quote+6):
            yield row(op, valid, gas=gas)
        if op == OBJECT:
            continue
        for text in documents():
            yield row(op, envelope(framed(text), tag))
        yield row(op, envelope(framed(b'null'), 6))
        yield row(op, valid[:-1]+bytes([valid[-1]^1]))
        yield row(op, envelope(b'', tag, size=32769))
        for index in (0, 6, 22, 23, 31, 39):
            malformed = bytearray(framed(b'false'))
            malformed[index] ^= 1
            yield row(op, envelope(malformed, tag))


def main():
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
        check(oracle)


def check(oracle):
    images = {op: subprocess.check_output([oracle, str(op)], input=integer(-1))
              for op in (ENCODE, DECODE, OBJECT, *FIELDS)}
    rows = list(cases())
    statuses = set()
    for start in range(0, len(rows), 24):
        group = rows[start:start+24]
        expected = runtime_rows([oracle], group, images)
        got = runtime_rows([HERE / 'target/debug/int_operand_cases'], group, images)
        for i, (rust, makoto) in enumerate(zip(expected, got, strict=True)):
            assert rust == makoto, (start+i, group[i], rust[:150], makoto[:150])
            statuses.add(int(rust.split()[0]))
    check_idna(oracle, HERE / "target/debug/int_operand_cases", images)
    assert {0, 1, 2, 3, 4} <= statuses
    print(f'{len(rows)} Rust JSON results, fault codes, gas and original bytes matched native.')


if __name__ == '__main__':
    main()
