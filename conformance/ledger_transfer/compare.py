"""Compare both scopes against instructions drained from the pinned production CoreHost."""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ledger_supply", HERE.parent / "ledger_supply/compare.py")
supply = importlib.util.module_from_spec(spec)
spec.loader.exec_module(supply)
typed = supply.typed

ROW = struct.Struct("<11Q896s")
BASE = 0x200000
OFFSETS = (0, 176, 352, 488, 672)
ADDRESSES = tuple(BASE + offset for offset in OFFSETS)
KINDS = (1, 1, 2, 16, 10)
VALUES = ((1, 0), (0, 0), (128, 0), (12345, 2), (1, 28), ((1 << 510) + 1, 0))


def rows(frames, probe=False):
    sender, receiver, definition, ds7, ds0, dsmax = frames
    for opcode in (0x6000002c, 0x6200002c):
        for policy in (0, 1, 2, 4):
            for value, scale in VALUES:
                parts = [sender, receiver, definition, typed.fnumber(16, value, scale), ds7]
                wrapped = [typed.tlv(kind, payload) for kind, payload in zip(KINDS, parts)]

                def row(gas=1000, addrs=ADDRESSES, items=3, limit=4096, times=1, env=wrapped):
                    memory = bytearray([165] * 896)
                    for offset, envelope in zip(OFFSETS, env):
                        memory[offset:offset + len(envelope)] = envelope
                    assert len(memory) == 896
                    return ROW.pack(opcode, gas, *addrs, policy, items, limit, times, memory)

                yield row()
                if probe or (value, scale) != (1, 0):
                    continue
                if policy == 4:
                    yield row(gas=4)
                    yield row(addrs=(0, 0, 0, 0, 0))
                    continue
                for gas in (0, 4, 5, 6, 184, 185, 186, 369, 370, 371):
                    yield row(gas=gas)
                    yield row(gas=gas, times=2)
                yield row(addrs=(*ADDRESSES[:4], 0))
                for dataspace in (ds0, dsmax):
                    yield row(env=[*wrapped[:4], typed.tlv(10, dataspace)])
                for items, limit in ((2, 0), (0, 4096), (1, 4096), (0, 0)):
                    yield row(items=items, limit=limit, times=2)
                if policy in (1, 2):
                    size = 347 if policy == 1 else 358
                    for times in (1, 2):
                        for delta in (-1, 0, 1):
                            yield row(limit=times * size + delta, times=times)
                for index, (kind, payload) in enumerate(zip(KINDS, parts)):
                    for pointer in (0, 0x100000, 0x20fffc, 0x210000, 2**64 - 1):
                        addresses = list(ADDRESSES)
                        addresses[index] = pointer
                        yield row(addrs=addresses)
                    bad_schema = payload[:6] + bytes([payload[6] ^ 1]) + payload[7:]
                    bad_hash = wrapped[index][:-1] + bytes([wrapped[index][-1] ^ 1])
                    for malformed in (typed.tlv(6, payload), bad_hash, typed.tlv(kind, bad_schema)):
                        env = wrapped.copy()
                        env[index] = malformed
                        yield row(env=env)
                # A required late descriptor is quoted before checking gas or decoding any body.
                env = wrapped.copy()
                env[0] = env[0][:-1] + bytes([env[0][-1] ^ 1])
                env[4] = typed.tlv(6, ds7)
                yield row(gas=6, env=env)
                yield row(env=env)
                for invalid in (typed.fnumber(16, -1), typed.fnumber(16, 10, 1), typed.fnumber(16, 1, 29)):
                    yield row(env=[*wrapped[:3], typed.tlv(16, invalid), wrapped[4]])
                # Canonical UUID absent from the authenticated World.
                body = bytearray(definition[40:])
                body[-1] ^= 1
                missing = definition[:31] + struct.pack("<Q", typed.int_cases.crc(body)) + definition[39:40] + body
                yield row(env=[*wrapped[:2], typed.tlv(2, missing), *wrapped[3:]])
                yield row(times=2)


def build(archive, core, rustc, out):
    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != typed.RUST_HASH:
            raise ValueError("Rust IVM archive SHA-256 differs from the pinned reference")
    deps = archive.parent
    command = supply.ledger.rust_command(core, archive)
    command[0] = rustc
    graph = supply.contracts.dependency_graph(archive)
    stamps = deps.parent / ".fingerprint"
    model = graph["iroha_data_model"].stem[3:]
    description = json.loads((stamps / model / "lib-iroha_data_model.json").read_bytes())
    for _, name, _, stamp in description["deps"]:
        if name == "iroha_model_base":
            fingerprint, = (p for p in stamps.glob("*/lib-" + name)
                            if p.read_text().strip() == stamp.to_bytes(8, "little").hex())
            graph[name] = deps / ("lib" + fingerprint.parent.name + ".rlib")
    for name in ("norito", "iroha_model_base"):
        command.extend(("--extern", f"{name}={graph[name]}"))
    subprocess.run([*command, "-C", "strip=debuginfo", HERE / "reference.rs", "-o", out], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iroha", type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--rustc", help="compiler used for the pinned archive (defaults to rustup 1.99.1)")
    parser.add_argument("--built", action="store_true")
    parser.add_argument("--reference-only", action="store_true")
    parser.add_argument("--probe", action="store_true")
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(exist_ok=True, parents=True)
    rust = work / "reference"
    if not args.built:
        deps = args.iroha.resolve() / "target/debug/deps"
        rustc = args.rustc or subprocess.check_output(["rustup", "which", "--toolchain", "1.99.1", "rustc"], text=True).strip()
        build(deps / "libivm-486ec441140ff42c.rlib", deps / "libiroha_core-b7cf867033bf72c7.rlib", rustc, rust)
    samples = list(dict.fromkeys(rows(supply.frames(rust), args.probe)))
    data = b"".join(samples)
    with rust.open("rb") as source:
        stamp = hashlib.file_digest(source, "sha256").digest()
    capture = work / ("rust-" + hashlib.sha256(stamp + data).hexdigest() + ".txt")
    if not capture.is_file():
        results = subprocess.check_output([rust], input=data)
        assert len(results.splitlines()) == len(samples)
        capture.write_bytes(results)
    expected = capture.read_bytes().splitlines()
    assert len(expected) == len(samples)
    print("Rust transfer executions", len(expected), flush=True)
    if args.reference_only:
        return
    if not args.built:
        subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    got = subprocess.run([HERE / "target/debug/ledger_transfer_cases"], input=data, capture_output=True)
    actual = got.stdout.splitlines()
    for index, (want, seen) in enumerate(zip(expected, actual)):
        if want != seen:
            raise ValueError((index, ROW.unpack(samples[index])[:11], want, seen))
    assert got.returncode == 0 and len(actual) == len(expected), (got.returncode, len(actual), got.stderr)
    outcomes = Counter(int(row.split()[0]) for row in expected)
    policies = Counter(ROW.unpack(row)[7] for row in samples)
    print(f"{len(expected)} matched CoreHost outcomes, gas, memory/register invariants and drained instructions.")
    print("Outcomes", sorted(outcomes.items()), "policy contexts", sorted(policies.items()))


if __name__ == "__main__":
    main()
