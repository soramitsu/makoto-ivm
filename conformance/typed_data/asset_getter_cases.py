"""Canonical Base58/UUIDv4 asset definitions and active Option<T> allocation."""
from json_codec_cases import INPUT,framed,tlv
from numeric_getter_cases import name_frame

GOOD = b'7jaUwtjho8A4e9VxyrpYq92Nqpfz'


def cases():
    for opcode in (0x60000000,0x62000000):
        def row(value,gas=100000,*,absent=False,r10=INPUT,r11=INPUT+256,heap=128,cursor=0):
            json=tlv(4,framed(b'{}' if absent else b'{"n":'+value+b'}'))
            k=tlv(3,name_frame(b'n'))
            mem=bytearray(b'\xa5'*384)
            mem[:len(json)]=json
            mem[256:256+len(k)]=k
            return opcode|0x80,gas,r10,r11,cursor,heap,bytes(mem)
        for literal in (GOOD,b'',b'1'+GOOD,GOOD+b'1',GOOD[:-1]+b'y',b'0'+GOOD[1:],
                        b'BJSDuCXAoTK9bbUpVDCTMbzJKW1r', b'7jaUwtjhnidQWg9dFRnRMfiq91Yi',
                        b'7jaUwtjho8A6LeqoJkME4XNCWHvr',b'asset#demo',b'123',b'1'*40):
            yield row(b'"'+literal+b'"')
        for value in (b'null',b'[]',b'{}',b'123',b'true',b'false'):
            yield row(value)
        literal=b'"'+GOOD+b'"'
        cost=32+65536+len(framed(b'{"n":'+literal+b'}'))+len(name_frame(b'n'))
        for gas in (4,5,6,cost+4,cost+5,cost+6):
            yield row(literal,gas)
        for ptr in [0,0x20fffd,0x210000,0xffffffffffffffff]:
            yield row(literal,r10=ptr)
            yield row(literal,r11=ptr)
        for cursor,heap in [(0,0),(40,8),(192,16),(65536,0),(65536,111),(65536,112),(65536,127),(65536,128)]:
            yield row(literal,cursor=cursor,heap=heap)
            yield row(literal,absent=True,cursor=cursor,heap=heap)
