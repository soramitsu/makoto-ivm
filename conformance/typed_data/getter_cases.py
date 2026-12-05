"""Getter field types, input errors and active-only Option allocations."""

from json_codec_cases import framed
from schema_cases import name_frame

INPUT = 0x200000
MAX = (1 << 64) - 1


def cases(tlv,crc):
    accepted = {
        0x79: [b'null',b'{}',b'[3,{"a":false}]',b'"text"',b'17'],
        0x7a: [b'"alpha"', '"é"'.encode()],
        0x7d: [b'"0x"', b'"0x010fff"'],
        0x10166: [b'""',b'"abc"',b'"a\\n\\t\\\\\\\"b"','"😺"'.encode()],
        0x10167: [b'true',b'false'],
        0x10160: [b'"13"',b'"-1"'],
        0x10161: [b'"-0.001"',b'"0"'],
        0x10162: [b'"0.001"',b'"0"'],
    }
    wrong = {
        0x79: [],
        0x7a: [b'2',b'"fee@wonderland"',b'"a b"',b'""'],
        0x7d: [b'false',b'"0xA0"',b'"0x1"',b'"abc"'],
        0x10166: [b'true',b'null',b'42'],
        0x10167: [b'"true"',b'null',b'1'],
        0x10160: [b'1',b'"01"'],
        0x10161: [b'-5',b'"-0"'],
        0x10162: [b'"-1"',b'null'],
    }
    for n, values in accepted.items():
        for opcode in ([0x60000000,0x62000000] if n<256 else [0x62000000]):
            instruction=opcode|n
            def row(document, key="n", gas=2000000, r10=INPUT+16, r11=INPUT+256,
                    cursor=0, heap=512, corruption=0):
                j=bytearray(tlv(6 if corruption==1 else 4,framed(document)))
                k=bytearray(tlv(9 if corruption==2 else 3,name_frame(key,crc)))
                if corruption==3:j[-1]^=1
                if corruption==4:k[-1]^=1
                if corruption==5:j=tlv(4,b'bad')
                if corruption==6:k=tlv(3,b'bad')
                mem=bytearray([0xa5]*384)
                mem[16:16+len(j)]=j
                mem[256:256+len(k)]=k
                assert len(mem)==384
                return instruction,gas,r10,r11,cursor,heap,bytes(mem)

            for v in values+wrong[n]:
                yield row(b'{"n":'+v+b'}')
            sample=b'{"n":'+values[0]+b'}'
            for text in (b'{}',b'{"f":0,"s":{"n":1}}',b'[]',b'2',b'null',b'{"z":1,"a":2}'):
                yield row(text)
            for heap in (0,8,15,16,17,39,48,56,128):
                yield row(sample,heap=heap,cursor=65536)
                yield row(sample,heap=heap,cursor=0)
                yield row(b'{}',heap=heap)
            for r10,r11 in ((0,INPUT+256),(INPUT+16,0),(0x100000,INPUT+256),(INPUT+16,0x100000),
                            (MAX,INPUT+256),(INPUT+16,0x20fffd),(INPUT+16,0x210000)):
                yield row(sample,r10=r10,r11=r11)
            for v in range(1,7):
                yield row(sample,corruption=v)
            bound=1048537 if n==0x79 else 65536
            quote=5+32+len(framed(sample))+len(name_frame('n',crc))+bound
            for gas in (4,5,6,quote-1,quote,quote+1):
                yield row(sample,gas=gas)
                yield row(sample,gas=gas,corruption=4)
            for cursor in (12,33,64,257):
                yield row(sample,cursor=cursor)
            yield row(b'{"a":0,"n":'+values[0]+b',"x":17}',key='x')
