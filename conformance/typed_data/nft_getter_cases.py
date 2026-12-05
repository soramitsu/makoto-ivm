"""Canonical NFC NFT names, exact DNS A-labels, and metered Option allocation."""
import json
import random
from json_codec_cases import INPUT, framed, tlv
from numeric_getter_cases import name_frame


def cases():
    def ace(unicode):
        return "xn--" + unicode.encode("punycode").decode()

    labels = ["a", "ordinary", "a-b_c", "1", "0", "_", "a"*63, "a"*64,"-dash","bad-","te--st",
              "ABC", "xn--", "xn--abc-", "xn---abc","xn--a", "xn--_", "xn--bcher-kva", "bücher",
              "x.y", "x/y", "x+y", ""]
    for text in ["é", "가", "冬", "न", "उ", "😀", "ä", "a\u0301", "å", "a\u030a", "a\u0301b",
                 "क्\u200dष", "a\u200d", "न\u200c", "ب\u200cی", "a\u05d0", "ش1", "ش١", "ش١1", "ش1١",
                 "\u0301x", "ν--ξ", "-é", "ö-", "Ḁ", "أ", "3א", "ط\u064b", "a\u200ex", "\ufffd"]:
        labels.append(ace(text))
    rng = random.Random(3492)
    for _ in range(48):
        suffix = ''.join(rng.choices('abcdeghijklmnoz0123456789-',k=rng.randrange(1,14)))
        labels.append('xn--'+suffix)
    for opcode in (0x60000000,0x62000000):
        def row(subject,*,gas=100000,r10=INPUT,r11=INPUT+288,heap=144,cursor=0,
                as_value=False,absent=False,broken=0):
            doc = subject if as_value else b'{}' if absent else json.dumps({"n":subject},ensure_ascii=False,separators=(',',':')).encode()
            src=bytearray(tlv(4,framed(doc)))
            key=bytearray(tlv(3,name_frame(b'n')))
            if broken==1:src[-1]^=1
            if broken==2:key[-1]^=1
            mem=bytearray(b'\xa5'*384)
            assert len(src)<=288 and len(key)<=96
            mem[:len(src)]=src;mem[288:288+len(key)]=key
            return opcode|0x7c,gas,r10,r11,cursor,heap,bytes(mem)
        for label in labels:
            yield row('ticket$'+label+'.universal')
        for subject in ['asset$test', 'asset@demo.universal','asset$demo.x.y','x$test.$b','$d.u',
                        'café$demo.universal','cafe\u0301$demo.universal','a.b$foo.bar','a#b$foo.bar',
                        'a'*127+'$b.c','a'*128+'$b.c','a$'+'b'*63+'.'+'c'*63,
                        'a$demo.'+ace('서울'), 'a$'+ace('서울')+'.'+ace('مكة')]:
            yield row(subject)
        text='asset$demo.universal'
        cost=5+32+65536+len(framed(b'{"n":"asset$demo.universal"}'))+len(name_frame(b'n'))
        for gas in (4,5,6,cost-1,cost,cost+1):
            yield row(text,gas=gas)
            yield row(text,gas=gas,broken=1)
        for cursor,heap in ((0,0),(24,16),(180,144),(65536,0),(65536,80),(65536,112),(65536,128),(65536,256)):
            yield row(text,cursor=cursor,heap=heap)
            yield row(text,cursor=cursor,heap=heap,absent=True)
        for ptr in (0,0x100000,0x20fffd,0x210000,2**64-1):
            yield row(text,r10=ptr)
            yield row(text,r11=ptr)
        for item in (b'{"n":0}', b'{"n":false}', b'{"n":[]}', b'[]'):
            yield row(item,as_value=True)
        yield row(text,broken=2)
