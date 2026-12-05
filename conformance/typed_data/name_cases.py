"""Name and StatePath codec vectors on the production CoreHost."""
import struct

INPUT=0x200000
SCHEMA=bytes.fromhex("b73a6bf4d29e5b67bc7360d7dc5ea5b9")

def cases(tlv, crc):
    def frame(text):
        n=len(text)
        body= (bytes([n]) if n<128 else bytes([128|(n&127),n>>7]))+text
        return b"NRT0\0\0"+SCHEMA+b"\0"+struct.pack("<QQB",len(body),crc(body),2)+body
    names=["a","井上","\u212b","가","가","각","e\u0301","é","q\u0323\u0307","q\u0307\u0323",
           "Å\u0327","Å\u0301","Į\u0307","\u0344","\u1f71","\uf900","𝅗𝅥","𑄯",
           "a\u200db","a\u061cb","a\u2066b","a@b","a#b","a$b","a b","a/b","a\u2003b",
           "a\0b","\u0085a","Ａ","a"*127,"a"*128,"a"*255,"a"*256,""]
    for op,kind,encodings in [(0x5c,9,[0x60,0x62]),(0x010037,3,[0x62])]:
        for enc in encodings:
            def row(raw,gas=200000,r10=INPUT,cursor=0,heap=0):
                memory=bytearray([0xa5]*384)
                assert len(raw)<=384
                memory[:len(raw)]=raw
                return (enc<<24|op,gas,r10,0xdea1,cursor,heap,bytes(memory))
            for text in names:
                yield row(tlv(kind,frame(text.encode())))
            for text in (b"\0",b"\xff",b"\xc0\x80",b"\xed\xa0\x80"):
                yield row(tlv(kind,frame(text)))
            good=frame("Å".encode())
            blob=tlv(kind,good)
            reserve=16+len(good)+(65536 if op==0x5c else 310)
            for limit in [5,5+reserve, 6+16+2*len(good)]:
                for delta in [-1,0,1]:
                    yield row(blob,limit+delta)
            for rc in (0,7,64,65536):
                for heap in (0,80,88,256):
                    yield row(blob,cursor=rc,heap=heap)
            for p in (0,0x100000,0x20fffa,0x210000,(1<<64)-1):
                yield row(blob,r10=p)
            for gas in (4,5,20,65556,65557,65558,100000):
                yield row(blob,gas,r10=0)
            for offset in (0,4,6,22,23,31,39,40):
                payload=bytearray(good);payload[offset]^=1
                yield row(tlv(kind,payload))
            for i in (1,2,5,-1):
                envelope=bytearray(blob);envelope[i]^=1
                yield row(envelope)
            yield row(tlv(6,good))
            # A syntactically long frame reaches NAME_DECODE's inner validator.
            # STATE_PATH_FROM_NAME caps the input extent before reserving gas.
            for length in (297,298,309,310,311):
                yield row(tlv(kind,bytes(length)))
