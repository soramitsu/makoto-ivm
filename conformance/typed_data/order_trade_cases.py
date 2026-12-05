"""Scoped schema conversion matrices for the four concrete Order/Trade registry entries."""
import json
import struct
from json_codec_cases import INPUT,compact,framed,tlv
from numeric_getter_cases import name_frame

KINDS={
    'Order':'d175cf92fdb782d9283235adb58a1706',
    'OrderByTime':'1fe214d09d8aa5c44150c105b8113139',
    'TradeV1':'925b8fb2c534c56518deb7928994d5c3',
    'TradeV2':'364f1458b097900e876c0cd8f980d692',
}


def binary(kind,record):
    def string(s):
        raw=s.encode()
        return compact(len(raw))+raw
    def field(b):
        return compact(len(b))+b
    body=field(struct.pack('<q',record['qty']))
    if kind.startswith('Trade'):
        body+=field(struct.pack('<q',record['price']))
    body+=field(string(record['side']))
    if kind=='OrderByTime':
        body+=field(struct.pack('<I',record['tif']))
    if kind=='TradeV2':
        body+=field(string(record['venue']))
    crc=(1<<64)-1
    for octet in body:
        crc^=octet
        for _ in range(8):
            crc=(crc>>1)^(0xc96c5795d7870f42 if crc&1 else 0)
    return b'NRT0\0\0'+bytes.fromhex(KINDS[kind])+b'\0'+struct.pack('<QQB',len(body),crc^((1<<64)-1),2)+body


def json_payload(value):
    return framed(json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode())


def record(kind,qty=1,side='bid'):
    value=dict(qty=qty,side=side)
    if kind.startswith('Trade'): value['price']=73
    if kind=='TradeV2': value['venue']='venue'
    if kind=='OrderByTime': value['tif']=9
    return value


def row(opcode,op,key,src,*,gas=100000,cursor=0,heap=256,ptr1=INPUT+256,ptr2=INPUT):
    k=tlv(3,name_frame(key.encode()))
    val=tlv(4 if op==0x59 else 9,src)
    assert len(k)<=128 and len(val)<=256
    buf=bytearray(b'\xa5'*384)
    buf[:len(val)]=val
    buf[256:256+len(k)]=k
    return opcode|op,gas,ptr1,ptr2,cursor,heap,bytes(buf)


def cases():
    for opcode in [0x60000000,0x62000000]:
        for kind in KINDS:
            ordinary=record(kind)
            for op,make in [(0x59,lambda v:json_payload(v)),(0x5a,lambda v:binary(kind,v))]:
                for qty in (0,-1,(1<<63)-1,-(1<<63)):
                    for side in ('', 'ask','é漢','\\"\0\n\t\b\u001f'):
                        yield row(opcode,op,kind,make(record(kind,qty,side)))
                good=make(ordinary)
                quote=65568+len(name_frame(kind.encode()))+len(good)
                for gas in [4,5,6,quote+4,quote+5,quote+6,100000]:
                    yield row(opcode,op,kind,good,gas=gas)
                for ptr in [0,0x20fffd,0x210000,0xffffffffffffffff]:
                    yield row(opcode,op,kind,good,ptr1=ptr)
                    yield row(opcode,op,kind,good,ptr2=ptr)
                for cursor,heap in [(1,0),(72,0),(248,128),(65536,0),(65536,64),(65536,240)]:
                    yield row(opcode,op,kind,good,cursor=cursor,heap=heap)
                for unknown in ('Trade','OrderV1','Query','not_registered'):
                    yield row(opcode,op,unknown,good)
                for offset in (4,6,23,31,39,40,41):
                    bad=bytearray(good);bad[offset]^=1
                    yield row(opcode,op,kind,bad)
            for bad in ({},False,{'qty':1,'side':'ask','noise':True},{**ordinary,'qty':1.0},
                        {**ordinary,'qty':18446744073709551615},{**ordinary,'side':True},
                        {**ordinary,'side':None},{k:v for k,v in ordinary.items() if k!='qty'}):
                yield row(opcode,0x59,kind,json_payload(bad))
            if kind=='OrderByTime':
                for tif in (0,(1<<32)-1,-1,1<<32,1.0,'4'):
                    yield row(opcode,0x59,kind,json_payload({**ordinary,'tif':tif}))
            if kind.startswith('Trade'):
                for price in ((1<<63)-1,-(1<<63),1<<63,1.0,False,[]):
                    yield row(opcode,0x59,kind,json_payload({**ordinary,'price':price}))
            for other in KINDS:
                yield row(opcode,0x5a,kind,binary(other,record(other)))


def all_cases():
    yield from cases()
    yield from malformed_cases()


def deferred_cases():
    for name, kind in (('QueryRequest', 'Start'), ('QueryResponse', 'Iterable')):
        yield row(0x62000000, 0x59, name, json_payload({'kind': kind, 'content': {}}))


def malformed_cases():
    for opcode in (0x60000000,0x62000000):
        for kind in KINDS:
            base=bytearray(binary(kind,record(kind)))
            body=base[40:]
            # Recompute the CRC for every alteration so that the type reader,
            # nested compact widths and UTF-8 validator see the original fault.
            string_pos=18 if kind.startswith('Trade') else 9
            # Account for the 9-byte qty and optional 9-byte price, each field
            # comprising one declared length plus eight two's-complement bytes.
            assert body[string_pos]==4 and body[string_pos+1]==3
            broken=[body+b'\0',body[:-1],bytes([7])+body[1:],bytes([0x88,0])+body[1:],
                    body[:string_pos]+bytes([5,3])+body[string_pos+2:],
                    body[:string_pos+2]+b'\xff'+body[string_pos+3:],
                    body[:string_pos+1]+bytes([0x83,0])+body[string_pos+2:]]
            for child in broken:
                crc=(1<<64)-1
                for octet in child:
                    crc^=octet
                    for _ in range(8):
                        crc=(crc>>1)^(0xc96c5795d7870f42 if crc&1 else 0)
                header=base[:23]+struct.pack('<QQB',len(child),crc^((1<<64)-1),2)
                yield row(opcode,0x5a,kind,header+child)
