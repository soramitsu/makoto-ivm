"""Sorted JSON object insertions and replacements, with signed register fixtures."""
from json_codec_cases import INPUT, framed, tlv
from numeric_getter_cases import name_frame


def cases():
    for opcode in (0x60000000, 0x62000000):
        def row(obj=b'{}', key=b'a', *, gas=100000, r10=INPUT, r11=INPUT+256, cursor=0,
                heap=0, first=None, second=None, fixture=0):
            src=tlv(4,framed(obj)) if first is None else first
            field=tlv(3,name_frame(key)) if second is None else second
            memory=bytearray(b'\xa5'*384)
            memory[:len(src)]=src
            memory[256:256+len(field)]=field
            assert len(memory)==384
            return opcode|0x82|(fixture<<32),gas,r10,r11,cursor,heap,bytes(memory)

        for field in (b'a',b'b',b'c',b'd',b'z',b'\\',b'"',b'\\b',b'b"', 'é'.encode()):
            for obj in (b'{}', b'{"b":false,"d":[{}]}',br'{"\"":0,"\\":0,"a":0}'):
                yield row(obj,field)
        for val in (b'123',b'null',b'true',b'[]',b'{}',b'[{"n":"x"}]',br'"z\"x"'):
            for fixture in range(6):
                yield row(b'{"a":'+val+b'}',fixture=fixture)
        for obj in (b'[]',b'1',b'null',b'"a"',b'{"z":0,"a":0}',b'{"a":0,}'):
            yield row(obj)
        for key in (b'',b'a b',b'a\xff',b'#',b'@',b'a\nb',b'e\xcc\x81'):
            yield row(key=key)
        for ptr in (0,0x20fffd,0x210000,0xffffffffffffffff):
            yield row(r10=ptr)
            yield row(r11=ptr)
        json=framed(b'{}')
        name=name_frame(b'a')
        for offset in (2,6,23,31,39):
            src=bytearray(json)
            src[offset]^=1
            yield row(first=tlv(4,src))
            key=bytearray(name)
            key[offset]^=1
            yield row(second=tlv(3,key))
        good=tlv(4,json)
        key=tlv(3,name)
        corrupt=good[:-1]+bytes([good[-1]^1])
        yield row(first=tlv(9,json))
        yield row(second=tlv(6,name))
        yield row(first=corrupt)
        yield row(first=corrupt,second=tlv(6,name))
        yield row(second=key[:-1]+bytes([key[-1]^1]))
        quote=16+65536+len(json)+len(name)+8
        for gas in (4,5,6,quote+4,quote+5,quote+6,quote+7):
            yield row(gas=gas)
            yield row(gas=gas,first=corrupt)
        for cursor,heap in ((1,0),(64,0),(257,0),(65536,0),(65536,16),
                            (65536,92),(65536,96),(65536,192)):
            yield row(cursor=cursor,heap=heap)
