"""Default-registry metadata and compact Name frames."""

import hashlib
import struct

NAME_SCHEMA = hashlib.sha256(b"norito:v1:type-name\0iroha_data_model::name::model::Name").digest()[:16]


def name_frame(text, crc):
    raw = text.encode()
    assert 0 < len(raw) < 128
    body = bytes([len(raw)]) + raw
    return b"NRT0\0\0" + NAME_SCHEMA + b"\0" + struct.pack("<QQB",len(body),crc(body),2) + body


def cases(tlv,crc):
    for opcode in (0x60000000,0x62000000):
        def row(envelope=b"",gas=100000,r10=0x200030,r11=0,cursor=0,heap=512):
            memory=bytearray([0xa5]*384)
            memory[48:48+len(envelope)] = envelope
            return opcode|0x5b,gas,r10,r11,cursor,heap,bytes(memory)

        for name in ("Order","OrderByTime","Trade","TradeV1","TradeV2","QueryRequest","QueryResponse","Unknown","é","trade","."):
            data=name_frame(name,crc)
            envelope=tlv(3,data)
            quote=5+32+65536+len(data)
            for gas in (4,5,6,quote-1,quote,quote+1,100000):
                yield row(envelope,gas)
            for cursor,heap in ((81,512),(65536,0),(65536,512)):
                yield row(envelope,cursor=cursor,heap=heap,r11=2**64-1)
        frame=name_frame("Order",crc)
        for data in (b"",frame[:-1],frame+b"!",bytes(50),frame[:6]+bytes(16)+frame[22:]):
            yield row(tlv(3,data))
        for data in (b"",tlv(6,frame),tlv(3,frame)[:-1]+bytes([66])):
            yield row(data)
        for ptr in (0,0x100000,0x20fffd,0x210000,2**64-1):
            yield row(r10=ptr)
