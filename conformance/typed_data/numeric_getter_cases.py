"""Exact-number getter fields exercise the full signed512 domain and significant scale."""
import struct

from json_codec_cases import INPUT, compact, framed, tlv

NAME = bytes.fromhex('b73a6bf4d29e5b67bc7360d7dc5ea5b9')


def name_frame(name):
    # A Name frame carries one compact UTF-8 string, without Json's outer field.
    body = compact(len(name)) + name
    crc = (1 << 64) - 1
    for b in body:
        crc ^= b
        for _ in range(8):
            crc = crc >> 1 ^ (0xC96C5795D7870F42 if crc & 1 else 0)
    return b'NRT0\0\0'+NAME+b'\0'+struct.pack('<QQB',len(body),crc ^ ((1<<64)-1),2)+body


def cases():
    lower, upper = -(1 << 511), (1 << 511) - 1
    key = tlv(3,name_frame(b'n'))
    values = (
        b'null', b'1', b'true', b'[]', b'{}', b'""', b'"0"', b'"00"', b'"1"', b'"-1"',
        b'"-0"', b'"+1"', b'"-.1"', b'"0.01"', b'"-0.01"', b'"1."', b'"1.0"', b'"1.01"',
        b'"0.1e0"', b'".1"', b'"-0.0"', b'"1.0000000000000000000000000001"',
        b'"0.00000000000000000000000000001"', b'"18446744073709551615"',
        b'"'+b'9'*154+b'"', b'"'+b'1'*155+b'"',
        *[(b'"'+str(n).encode()+b'"') for n in (lower-1,lower,lower+1,upper-1,upper,upper+1)],
    )
    for op in [0x010160,0x010161,0x010162]:
        # These extended IDs occur only in SYSTEM. SCALL control vectors for
        # the small opcode alias belong to the generic instruction matrix.
        instruction=0x62000000 | op
        def row(token,gas=100000,heap=128, cursor=0):
            frame=framed(token)
            root=tlv(4,frame)
            memory=bytearray(b'\xa5'*384)
            memory[:len(root)]=root
            memory[288:288+len(key)]=key
            return instruction,gas,INPUT,INPUT+288,cursor,heap,bytes(memory)
        for value in values:
            yield row(b'{"n":'+value+b'}')
        for size in (0,8,15,16,17):
            yield row(b'{"n":"1"}',heap=size)
            yield row(b'{}',heap=size)
        payload=b'{"n":"-0.1"}'
        quote=16+len(framed(payload))+len(key)-39+65536+16
        for gas in (4,5,6,quote+4,quote+5,quote+6):
            yield row(payload,gas)
        for cursor,heap in [(8,128),(65536,0),(65536,96),(65536,128)]:
            yield row(b'{"n":"1"}',cursor=cursor,heap=heap)
