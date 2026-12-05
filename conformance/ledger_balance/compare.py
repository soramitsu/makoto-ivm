"""Execute GET_ACCOUNT_BALANCE against a real ledger view and compare metered result publication."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
SUPPLY = runpy.run_path(str(HERE.parent / "ledger_supply/compare.py"))
ROW = struct.Struct("<5Q512s")
INPUT = 0x200000
AMOUNTS = [(0, 0)] * 4 + [(1, 0), (128, 0), (12345, 2), (1, 28),
                          (987654321098765432109876543210987654321098765432109876543210987654321, 0)]


def build(ivm, rustc, executable):
    with ivm.open("rb") as source:
        assert hashlib.file_digest(source, "sha256").hexdigest() == SUPPLY["typed"].RUST_HASH
    deps = ivm.parent
    command = SUPPLY["ledger"].rust_command(deps / "libiroha_core-b7cf867033bf72c7.rlib", ivm)
    command[0] = rustc
    graph = SUPPLY["contracts"].dependency_graph(ivm)
    stamps = deps.parent / ".fingerprint"
    record = stamps / graph["iroha_data_model"].stem[3:] / "lib-iroha_data_model.json"
    for _, name, _, stamp in json.loads(record.read_bytes())["deps"]:
        if name == "iroha_model_base":
            fingerprint, = [f for f in stamps.glob("*/lib-" + name)
                            if f.read_text().strip() == stamp.to_bytes(8, "little").hex()]
            graph[name] = deps / ("lib" + fingerprint.parent.name + ".rlib")
    for crate in ("iroha_model_base", "norito"):
        command += ["--extern", f"{crate}={graph[crate]}"]
    subprocess.run([*command, HERE / "reference.rs", "-o", executable], check=True)


def cases(frames, precise=False):
    typed = SUPPLY["typed"]
    for mode, (number, scale) in enumerate(AMOUNTS):
        definition = frames[1 + mode * 2]
        stats = int.from_bytes(frames[2 + mode * 2], "little")
        blobs = [typed.tlv(1, frames[0]), typed.tlv(2, definition)]
        value = typed.fnumber(16, number, scale)
        actual = 1250 + 2 * (stats + len(value))
        supplied = bytes([scale]) + number.to_bytes(64, "little")
        for opcode in (0x600000f9, 0x620000f9):
            def row(gas, args=(INPUT, INPUT + 192), data=blobs):
                mem = data[0].ljust(192, b"\0") + data[1]
                return ROW.pack(opcode, gas, *args, mode, mem.ljust(512, b"\0")), supplied
            if precise:
                if mode>=4:
                    found_charge = actual - 250
                    for gas in (found_charge + 4, found_charge + 5, found_charge + 6):
                        yield row(gas)
                continue
            for gas in sorted({4, 5, 6, 1004, 1005, 1006, 1254, 1255, 1256,
                               actual + 4, actual + 5, actual + 6, 2_000_000}):
                yield row(gas)
            if mode not in (0, 1, 4):
                continue
            for i, blob in enumerate(blobs):
                for bad in (0, 0x100000, INPUT + 65534, INPUT + 65536, 2**64 - 1):
                    args = [INPUT, INPUT + 192]
                    args[i] = bad
                    yield row(2_000_000, args)
                for bad in (typed.tlv(6, blob[7:-32]), typed.tlv(i + 1, b"X"),
                            blob[:-1] + bytes([blob[-1] ^ 1])):
                    data = blobs.copy()
                    data[i] = bad
                    yield row(2_000_000, data=data)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--iroha", type=Path, required=True)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--kamotsu", type=Path, required=True)
    p.add_argument("--rustc", default="rustc")
    p.add_argument("--built", action="store_true", help="use already compiled executables")
    p.add_argument("--capture", action="store_true", help="capture the stock observations only")
    p.add_argument("--precise-boundaries", action="store_true", help="also compare both sides of the present-balance publication cost")
    args = p.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    stock = work / "balance-reference"
    if not args.built:
        build(args.iroha.resolve() / "target/debug/deps/libivm-486ec441140ff42c.rlib", args.rustc, stock)
    rows = list(cases(SUPPLY["frames"](stock),args.precise_boundaries))
    packet = b"".join(original for original, _ in rows)
    with stock.open("rb") as source:
        key = hashlib.sha256(hashlib.file_digest(source, "sha256").digest() + packet).hexdigest()
    cached = work / ("balance-" + key + ".out")
    if not cached.is_file():
        observed = subprocess.check_output([stock], input=packet)
        assert len(observed.splitlines()) == len(rows)
        cached.write_bytes(observed)
    expected = cached.read_bytes().splitlines()
    for mode in (() if args.precise_boundaries else range(9)):
        choice = next(got for (row, _), got in zip(rows, expected)
                      if ROW.unpack(row)[4] == mode and ROW.unpack(row)[1] == 2_000_000)
        print(mode, choice.split()[:7], flush=True)
    if args.capture:
        return
    if not args.built:
        subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    process = subprocess.run([HERE / "target/debug/balance_cases"],
                             input=b"".join(row + extra for row, extra in rows), capture_output=True)
    actual = process.stdout.splitlines()
    for i, (wanted, got) in enumerate(zip(expected, actual)):
        if wanted != got:
            raise ValueError((i, ROW.unpack(rows[i][0])[:5], wanted[:180], got[:180]))
    assert process.returncode == 0 and len(rows) == len(actual) == len(expected), (len(actual), process.stderr)
    print(f"{len(rows)} production ledger balance executions matched.")


if __name__ == "__main__":
    main()
