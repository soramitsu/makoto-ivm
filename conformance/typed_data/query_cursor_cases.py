"""QueryRequest continuation encoding and CoreHost failure ordering."""
from order_trade_cases import json_payload, row
from numeric_getter_cases import name_frame


def cases():
    name = 'QueryRequest'

    def request(**fields):
        return {'kind': 'Continue', 'content': {'query': '', 'cursor': 1, **fields}}

    for opcode in (0x60000000, 0x62000000):
        for key in ('', 'a', '非', '\0\b\n"\\', 'a' * 64):
            for budget in ({}, {'gas_budget': None}, {'gas_budget': 0}, {'gas_budget': 2**64 - 1}):
                yield row(opcode, 0x59, name, json_payload(request(query=key, **budget)))
        for value in (2**63, 2**64 - 1, 0, -1, 2**64, 1.0, True, None, '1'):
            yield row(opcode, 0x59, name, json_payload(request(cursor=value)))
        for value in (-1, True, [], '1', 2**64):
            yield row(opcode, 0x59, name, json_payload(request(gas_budget=value)))
        for document in (request(noise=7), {**request(), 'unexpected': {}},
                         request(query=None), request(query=3), {}, [], 'Continue',
                         {'kind': 'Continue'}, {'kind': 'Continue', 'content': {}},
                         {'kind': 'unknown', 'content': {}},
                         {'kind': 'Continue', 'content': {'query': 'abc'}},
                         {'kind': 'Continue', 'content': {'cursor': True}}):
            yield row(opcode, 0x59, name, json_payload(document))
        payload = json_payload(request(query='opaque', gas_budget=65))
        quote = 65568 + len(payload) + len(name_frame(name.encode()))
        for gas in (4, 5, 6, quote + 4, quote + 5, quote + 6):
            yield row(opcode, 0x59, name, payload, gas=gas)
        for ptr in (0, 0x210000, 0x20fffd, 2**64-1):
            yield row(opcode, 0x59, name, payload, ptr1=ptr)
            yield row(opcode, 0x59, name, payload, ptr2=ptr)
        for cursor, heap in ((0, 0), (8, 0), (248, 16), (65536, 0), (65536, 80), (65536, 160)):
            yield row(opcode, 0x59, name, payload, cursor=cursor, heap=heap)


def registry_decode_cases():
    """Structurally valid and invalid wires share the pinned query registry's refusal."""
    from pathlib import Path
    import struct
    from json_codec_cases import tlv

    def corrupted_body(frame, alignment, change):
        start = 48 if alignment == 16 else 40
        body = change(frame[start:])
        crc = 2**64-1
        for byte in body:
            crc ^= byte
            for _ in range(8):
                crc = (crc >> 1) ^ (0xc96c5795d7870f42 if crc & 1 else 0)
        return frame[:23] + struct.pack('<QQ', len(body), crc ^ (2**64-1)) + frame[39:start] + body

    seeds = Path(__file__).with_name('query_registry.tsv').read_text().splitlines()
    for opcode in (0x60000000, 0x62000000):
        for entry in seeds:
            name, _, hex_frame = entry.split('\t')
            good = bytes.fromhex(hex_frame)
            alignment = 16 if name == 'QueryResponse' else 8
            make = lambda wire, **kwargs: row(opcode, 0x5a, name, wire, **kwargs)
            yield make(good)
            for mutate in (lambda b: b[:4] + bytes([0xff])+b[5:],
                           lambda b: bytes([0xfe])+b[1:],
                           lambda b: b+b'\x00', lambda b: b[:-1],
                           lambda b: b[:5]+bytes([0xff])*len(b[5:])):
                yield make(corrupted_body(good, alignment, mutate))
            for wire in (b'',b'NRT0',good[:-1],good[:6]+bytes(16)+good[22:]):
                yield make(wire)
            quote = 65568 + len(name_frame(name.encode())) + len(good)
            for gas in (4,5,6,quote+4,quote+5,quote+6):
                yield make(good,gas=gas)
            for ptr in (0,0x20fffd,0x210000,2**64-1):
                yield make(good,ptr1=ptr)
                yield make(good,ptr2=ptr)
            for cursor,heap in ((0,0),(8,128),(65536,0),(65536,384)):
                yield make(good,cursor=cursor,heap=heap)
            for where in (-1,2):
                sample=list(make(good))
                mem=bytearray(sample[-1])
                mem[where if where>=0 else len(tlv(9,good))-1]^=0xff
                yield (*sample[:-1],bytes(mem))
