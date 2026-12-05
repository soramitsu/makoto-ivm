"""Authenticated, deliberately malformed nested operands for every arithmetic dispatch."""
from dataclasses import replace
from hashlib import blake2b
import struct


def invalid_frames(base, n, pointers):
    for i in range(n):
        start = i * 160
        raw = base.data[start:]
        length = int.from_bytes(raw[3:7], "big")
        frame = raw[7:7+length]
        def variant(payload):
            digest = bytearray(blake2b(payload, digest_size=32).digest())
            digest[-1] |= 1
            envelope = raw[:3] + struct.pack(">I", len(payload)) + payload + digest
            data = bytearray(base.data)
            data[start:start+len(envelope)] = envelope
            return replace(base, data=bytes(data))

        # Valid outer digest with an independently broken CRC, wrong frame schema
        # and valid CRC over noncanonical signed magnitude or trailing input.
        yield variant(frame[:31] + bytes([frame[31] ^ 1]) + frame[32:])
        yield variant(frame[:6] + bytes([frame[6] ^ 1]) + frame[7:])
        tail = b"" if raw[:2] == b"\0\x11" else frame[-1:]
        for body in [b"\x02\0\0\0\x01\0" + tail,
                     b"\x41\0\0\0" + bytes(65) + tail,
                     frame[40:] + b"\0"]:
            yield variant(frame[:23] + struct.pack("<QQ",len(body),pointers.crc(body)) + frame[39:40] + body)
