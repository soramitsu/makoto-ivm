"""Canonical JSON codec cases for both baseline instruction encodings."""
import hashlib
import random
import struct

SCHEMA = bytes.fromhex("db404a728cd8c93f7e44a888133f6719")
INPUT = 0x200000


def compact(n):
    out = bytearray()
    while n >= 128:
        out.append(n % 128 + 128)
        n >>= 7
    return bytes(out) + bytes([n])


def framed(text, *, dirty=None):
    field = compact(len(text)) + text
    body = compact(len(field)) + field
    crc = (1 << 64) - 1
    for b in body:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xC96C5795D7870F42 if crc & 1 else 0)
    frame = bytearray(b'NRT0\0\0' + SCHEMA + b'\0' +
                      struct.pack('<QQB', len(body), crc ^ ((1 << 64) - 1), 2) + body)
    if dirty is not None:
        frame[dirty] ^= 1
    return bytes(frame)


def tlv(kind, data):
    digest = bytearray(hashlib.blake2b(data, digest_size=32).digest())
    digest[-1] |= 1
    return struct.pack('>HBI', kind, 1, len(data)) + data + digest


def texts():
    yield from [
        b'null', b'true', b'false', b'{}', b'[]', b'""', b'1', b'0', b'-0',
        b'0.0', b'-0.0', b'1.0', b'0.10', b'0.1', b'1e0', b'1E+0', b'1e-8', b'1e+16',
        b'18446744073709551616', b'340282366920938463463374607431768211455',
        b'340282366920938463463374607431768211456', b'-9223372036854775808',
        b'-9223372036854775809', b'1e+999', b'01', b'1.', b'-', b'1.0000000000000001',
        b'1.0000000000000002', b'1.0000000000000003', b'5e-324', b'4e-324', b'1e-323',
        b'1.7976931348623157e+308', b'1.7976931348623158e+308', b'2.2250738585072014e-308',
        b'0.00001', b'0.000001', b'1e-5', b'1e-6', b'1000000000000000.0', b'1e+15',
        b'10000000000000000.0', '["🙂","é"]'.encode(), br'"\ud83d\ude00"', b'"\xff"',
        br'"\n\t\r\b\f\\\""', br'"\u0000"', br'"\u001F"', br'"\u001f"', br'"\u000a"',
        br'"\/"', br'{"\n":null,"a":true}', br'{"a":null,"\n":true}',
        b'{"b":1,"a":2}', b'{"a":1,"a":2}', b'{"a":true,"b":{"v":"x"}}',
        b'[0,]', b'{"a":2,}', b'[null,false,{},[]]', b'{"a":1, "b":2}', b' null', b'true ',
        b'{}[]', b'{"":2,"a":true}', b'[[}', b'{"a" 1}', b'['*32+b'null'+b']'*32,
        b'['*33+b'null'+b']'*33, b'['*33+b']'*33, b'['*34+b']'*34,
        b'"'+b'a'*126+b'"', b'null\x00',
    ]
    rng = random.Random(0xB164)
    for _ in range(75):
        bits = rng.randrange(1, 0x7ff0000000000000)
        value = struct.unpack('>d', bits.to_bytes(8,'big'))[0]
        # Python and Norito both choose a shortest binary64 spelling; thresholds
        # and exponent padding can differ, so let Rust classify every token.
        text = repr(value).replace('e-0', 'e-').replace('e+0', 'e+')
        yield text.encode()
        digits, sep, exponent = text.partition('e')
        yield (digits+'1'+sep+exponent).encode()


def cases():
    for opcode in (0x60000000, 0x62000000):
        for op, kind in ((0x57,4),(0x58,9)):
            def row(payload=b'', *, pointer=INPUT+96, gas=100000, cursor=0, heap=0):
                memory=bytearray(b'\xa5'*384)
                memory[96:96+len(payload)]=payload
                assert len(memory)==384
                return opcode|op,gas,pointer,0xdec0de,cursor,heap,bytes(memory)
            for token in texts():
                yield row(tlv(kind,framed(token)))
            body=framed(b'{"a":1}')
            good=tlv(kind,body)
            quote = 16+65536+len(body)
            for gas in [4,5,6,quote+4,quote+5,quote+6,quote+7,100000]:
                yield row(good,gas=gas)
                yield row(tlv(kind,framed(b'01')),gas=gas)
            for cursor,heap in [(64,0),(96,0),(97,0),(160,0),(65536,0),(65536,384)]:
                yield row(good,cursor=cursor,heap=heap)
            for pointer in [0,0x100000,0x20fffd,0x210000,2**64-1]:
                yield row(good,pointer=pointer)
            for gas in (65556,65557,65558):
                yield row(pointer=0,gas=gas)
            yield row(tlv(6,body))
            yield row(good[:-1]+bytes([good[-1]^1]))
            for offset in [3,5,6,22,23,31,39,40,41]:
                yield row(tlv(kind,framed(b'null',dirty=offset)))
