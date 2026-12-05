"""Execute typed codec cases on the pinned Rust IVM and the checked Makoto runner."""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
from importlib.util import module_from_spec, spec_from_file_location
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
INPUT = 0x200000
MEMORY = 384
RUST_HASH = "0517fffa24355c12e49c241bd1bf2838ab0c68c890b901a71e307464b1946168"
int_fixture_spec = spec_from_file_location("int_fixtures", HERE.parent / "int_comparisons/compare.py")
int_cases = module_from_spec(int_fixture_spec)
int_fixture_spec.loader.exec_module(int_cases)


def tlv(kind, payload):
    digest = bytearray(hashlib.blake2b(payload, digest_size=32).digest())
    digest[-1] |= 1
    return struct.pack(">HBI",kind,1,len(payload)) + payload + digest


def fnumber(kind, n=1, scale=0):
    frame = bytearray(int_cases.integer(n)[7:-32])
    if kind != 17:
        frame[6:22] = bytes.fromhex({16:"e4769984c81ce0e8b678f2eb06274ee3",18:"ba2ffed52e4d8ee16f17efefe1828524"}[kind])
        frame.append(scale)
        frame[23:39] = struct.pack("<QQ",len(frame)-40,int_cases.crc(frame[40:]))
    return bytes(frame)


def own_cases():
    for opcode in [0x60000000,0x62000000]:
        def row(op, gas=100000, r10=INPUT+96, r11=0, cursor=0, heap=0, data=b"", offset=96):
            memory=bytearray([0xa5]*MEMORY)
            memory[offset:offset+len(data)]=data
            assert len(memory)==MEMORY
            return(opcode | op,gas,r10,r11,cursor,heap,bytes(memory))

        for gas in [4,5,6,64,65,66,65556,65557,65558,100000]:
            for r10,r11,cursor,heap in [(0,0,0,0),(2**64-1,0xdead,65536,0),(0x210000,1,65536,88)]:
                yield row(0x81,gas,r10,r11,cursor,heap)
        for cursor,heap in [(1,0),(9,0),(65536,80),(65536,87),(65536,89)]:
            yield row(0x81,cursor=cursor,heap=heap)
        for kind in [*range(1,12),*range(13,20)]:
            payload=fnumber(kind,-1 if kind!=16 else 1) if kind in (16,17,18) else b"codec"
            inner=tlv(kind,payload)
            outer=tlv(9,inner)
            for operation,envelope,cost in [(0x5d,inner,len(inner)+16),(0x5e,outer,len(inner)+16)]:
                for gas in [4,5,6,cost+4,cost+5,cost+6,100000]:
                    yield row(operation,gas,r11=kind,data=envelope)
                for cursor,heap in [(64,0),(97,0),(160,0),(65536,384),(65536,0)]:
                    yield row(operation,cursor=cursor,heap=heap,r11=kind,data=envelope)
                yield row(operation,r11=0,data=envelope)
                yield row(operation,r11=65536,data=envelope)
                yield row(operation,r11=12,data=envelope)
                if kind not in (16,17,18):
                    yield row(operation,data=tlv(kind,b"") if operation==0x5d else tlv(9,tlv(kind,b"")))
            # Noncanonical numeric payloads remain opaque for all other kinds.
            if kind in (16,17,18):
                damaged=[b"",bytes(110),fnumber(18 if kind==17 else 17)]
                frame=bytearray(fnumber(kind))
                frame[-1]^=1
                damaged.append(bytes(frame))
                damaged.append(fnumber(kind,0,1) if kind!=17 else int_cases.frame(b"\x01\0\0\0\0"))
                if kind==16: damaged.append(fnumber(kind,-9))
                if kind!=17: damaged.extend([fnumber(kind,42,29),fnumber(kind,100,2)])
                for bad in damaged:
                    yield row(0x5d,data=tlv(kind,bad))
                    yield row(0x5e,data=tlv(9,tlv(kind,bad)),r11=kind)
            for pointer in [0,0x100000,0x20fffd,0x210000,2**64-1]:
                yield row(0x5d,r10=pointer,r11=kind,data=inner)
                yield row(0x5e,r10=pointer,r11=kind,data=outer)
        for op in [0x5d,0x5e]:
            inner=tlv(6,b"xyz")
            outer=tlv(9,inner)
            data=inner if op==0x5d else outer
            for at in [1,2,-1,5]:
                changed=bytearray(data)
                changed[at]^=255
                yield row(op,data=changed)
            for gas in [20,21,22]:
                yield row(op,gas=gas,r10=0,r11=0)
                yield row(op,gas=gas,r10=0,r11=17)
        for modified in [inner[:-1],inner+b"x",bytes([1])+inner[1:],inner[:-1]+bytes([inner[-1]^1])]:
            yield row(0x5e,data=tlv(9,modified))


def all_cases():
    from schema_cases import cases as schema_cases
    from name_cases import cases as name_cases
    from getter_cases import cases as getter_cases
    from numeric_getter_cases import cases as numeric_getter_cases
    from json_codec_cases import cases as json_codec_cases
    from json_set_cases import cases as json_set_cases
    from asset_getter_cases import cases as asset_getter_cases
    from nft_getter_cases import cases as nft_getter_cases
    from order_trade_cases import all_cases as order_trade_cases
    from query_cursor_cases import cases as query_cursor_cases, registry_decode_cases

    yield from own_cases()
    yield from schema_cases(tlv, int_cases.crc)
    yield from name_cases(tlv, int_cases.crc)
    yield from getter_cases(tlv, int_cases.crc)
    yield from numeric_getter_cases()
    yield from json_codec_cases()
    yield from json_set_cases()
    yield from asset_getter_cases()
    yield from nft_getter_cases()
    yield from order_trade_cases()
    yield from query_cursor_cases()
    yield from registry_decode_cases()


def reference(args):
    with args.ivm_rlib.open("rb") as archive:
        if hashlib.file_digest(archive, "sha256").hexdigest() != RUST_HASH:
            raise ValueError("Rust archive differs from the pinned IVM")

    source = HERE / "reference.rs"
    compiler = subprocess.check_output([args.rustc, "-Vv"])
    fingerprint = hashlib.sha256(source.read_bytes() + RUST_HASH.encode() + compiler).hexdigest()
    oracle = args.work / "typed-oracle"
    stamp = args.work / "typed-oracle.sha256"
    if not oracle.exists() or not stamp.exists() or stamp.read_text() != fingerprint:
        subprocess.run([
            args.rustc, "--edition=2024", "-L", f"dependency={args.ivm_rlib.parent.resolve()}",
            "--extern", f"ivm={args.ivm_rlib.resolve()}", source, "-o", oracle,
        ], check=True)
        stamp.write_text(fingerprint)
    return oracle, fingerprint


def reference_lines(oracle, packet, snapshot, count):
    if snapshot.exists():
        lines = snapshot.read_bytes().splitlines()
        if len(lines) == count:
            return lines
    captured = subprocess.check_output([oracle], input=packet)
    lines = captured.splitlines()
    if len(lines) != count:
        raise ValueError(f"Rust returned {len(lines)} rows for a {count}-row packet")
    # Another reader must only see complete snapshots.
    with tempfile.NamedTemporaryFile(dir=snapshot.parent, delete=False) as tmp:
        tmp.write(captured)
    Path(tmp.name).replace(snapshot)
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--ivm-rlib", type=Path, required=True)
    parser.add_argument("--rustc", default="rustc")
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--only", type=lambda value: int(value, 0), action="append")
    parser.add_argument("--native", type=Path, help="Use an existing checked Makoto executable")
    args = parser.parse_args()
    rows = [row for row in all_cases() if not args.only or (row[0] & 0xffffff) in args.only]
    if not rows:
        parser.error("no fixtures selected")
    args.work.mkdir(parents=True, exist_ok=True)
    oracle, fingerprint = reference(args)
    if args.native is None:
        subprocess.run([args.kamotsu, "--package", HERE, "build"], check=True)
    native = args.native or HERE / "target/debug/typed_data_cases"

    counts = Counter()
    outcomes = {}
    cache = args.work / "typed-reference"
    cache.mkdir(exist_ok=True)
    for start in range(0, len(rows), 64):
        batch = rows[start:start + 64]
        packet = b"".join(struct.pack("<6Q", *row[:6]) + row[6] for row in batch)
        key = hashlib.sha256(fingerprint.encode() + packet).hexdigest()
        expected = reference_lines(oracle, packet, cache / f"{key}.txt", len(batch))
        run = subprocess.run([native], input=packet, stdout=subprocess.PIPE)
        actual = run.stdout.splitlines()
        if run.returncode or len(actual) != len(batch):
            raise ValueError(f"native runner exited {run.returncode} after {start + len(actual)} rows")

        for offset, (row, rust, makoto) in enumerate(zip(batch, expected, actual)):
            if rust != makoto:
                left, right = rust.split(), makoto.split()
                for field, (a, b) in enumerate(zip(left, right)):
                    if a != b:
                        raise ValueError(f"row {start + offset} arguments {row[:6]}: field {field}, Rust {a}, Makoto {b}")
                raise ValueError(f"row {start + offset} differs in response length")
            number = row[0] & 0xffffff
            counts[number] += 1
            outcomes.setdefault(number, set()).add(int(rust.split(maxsplit=1)[0]))
        if (start + len(batch)) % 256 == 0:
            print(f"{start + len(batch)} comparisons passed", flush=True)
    for number, count in sorted(counts.items()):
        print(f"0x{number:06x}: {count} checked-native matches on {len(outcomes[number])} outcomes")


if __name__ == "__main__":
    main()
