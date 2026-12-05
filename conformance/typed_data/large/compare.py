"""Compare public typed operations across the entire baseline heap and input."""
import argparse
from collections import Counter
import functools
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from json_codec_cases import framed, tlv
from numeric_getter_cases import name_frame

HEAP = 1 << 20
INPUT = 0x200000


@functools.lru_cache(maxsize=6)
def document(length):
    # Both compact prefixes occupy three bytes above 16 KiB.
    padding = length - len(b'{"f":"ok","p":""}') - 46
    data = framed(b'{"f":"ok","p":"' + b'x' * padding + b'"}')
    assert len(data) == length
    return tlv(4, data)


def fixtures():
    for opcode in (0x60000000, 0x62000000):
        for length in (32767, 32768, 32769, HEAP - 39 - 16, HEAP - 39 - 8, HEAP - 39):
            root = document(length)
            for number in (0x79, 0x7a):
                key = tlv(3, name_frame(b'f')).ljust(128, b'\0')
                yield (opcode | number, 3000000, len(root), INPUT, 128), root, key
            if length in (32769, HEAP - 39 - 16):
                # For a large selected member the result may spill into the live heap.
                for field in (b'p', b'missing'):
                    key = tlv(3, name_frame(field)).ljust(128, b'\0')
                    yield (opcode | 0x79, 3000000, len(root), INPUT, 128), root, key
                k = name_frame(b'f')
                key = tlv(3, k).ljust(128, b'\0')
                quote = 32 + length + len(k) + HEAP - 39 + 5
                for gas in (quote - 1, quote, quote + 1):
                    yield (opcode | 0x79, gas, len(root), INPUT, 128), root, key
                yield (opcode | 0x79, 3000000, len(root), INPUT + 65535, 128), root, key
                corrupt = bytearray(root)
                corrupt[-1] ^= 1
                yield (opcode | 0x79, 3000000, len(root), INPUT, 128), corrupt, key


def reference(args):
    archive = args.ivm_rlib.resolve()
    with archive.open('rb') as file:
        actual = hashlib.file_digest(file, 'sha256').hexdigest()
    pinned = '0517fffa24355c12e49c241bd1bf2838ab0c68c890b901a71e307464b1946168'
    if actual != pinned:
        raise ValueError(f'unexpected Rust IVM archive {actual}')
    oracle = args.work / 'large-oracle'
    source = HERE / 'reference.rs'
    toolchain = subprocess.check_output([args.rustc, '-Vv'])
    fingerprint = hashlib.sha256(source.read_bytes() + archive.name.encode() + toolchain).hexdigest()
    stamp = args.work / 'large-oracle.sha256'
    if not oracle.exists() or not stamp.exists() or stamp.read_text() != fingerprint:
        subprocess.run([
            args.rustc, '--edition=2024', '-L', f'dependency={archive.parent}',
            '--extern', f'ivm={archive}', source, '-o', oracle,
        ], check=True)
        stamp.write_text(fingerprint)
    return oracle


def build_native(args):
    package = args.work / 'large-native'
    package.mkdir(exist_ok=True)
    shutil.copytree(HERE / 'src', package / 'src', dirs_exist_ok=True)
    # Kamotsu accepts only relative dependency paths.
    library = os.path.relpath(HERE.parents[2], package.resolve())
    manifest = (HERE / 'Kamotsu.toml').read_text().replace('../../..', library)
    (package / 'Kamotsu.toml').write_text(manifest)
    subprocess.run([args.kamotsu, '--package', package, 'build'], check=True)
    return package / 'target/debug/large_json_getter'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--ivm-rlib', type=Path, required=True)
    parser.add_argument('--rustc', required=True)
    parser.add_argument('--kamotsu', required=True)
    parser.add_argument('--suite', choices=['getters', 'scalar', 'descriptors'], default='getters')
    parser.add_argument('--native', type=Path, help='Use an existing checked native runner')
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    oracle = reference(args)
    runner = args.native or build_native(args)
    cases = fixtures
    if args.suite == 'scalar':
        from scalar_cases import fixtures as cases
        assert subprocess.check_output([oracle, "--legacy"]).strip() == b"83"
    if args.suite == 'descriptors':
        from descriptor_cases import fixtures as cases
    counts = Counter()
    with tempfile.NamedTemporaryFile(dir=args.work) as exchange:
        for index, (registers, heap, public_input) in enumerate(cases()):
            packet = struct.pack('<5Q', *registers) + heap + public_input
            expected = subprocess.check_output([oracle], input=packet)
            if len(expected) != 64 + HEAP + 65536:
                raise ValueError(f'row {index} truncated Rust response')
            exchange.seek(0)
            exchange.write(packet)
            exchange.write(expected)
            exchange.truncate()
            exchange.flush()
            proc = subprocess.run([runner, exchange.name], capture_output=True)
            state = struct.unpack_from('<8Q', expected)
            if proc.returncode:
                raise ValueError((index, registers, proc.returncode, proc.stdout, proc.stderr, state))
            number = registers[0] & (0xffffff if registers[0] >> 24 & 255 == 0x62 else 255)
            counts[(number, state[0])] += 1
    print(sum(counts.values()), 'matched', sorted(counts.items()))


if __name__ == '__main__':
    main()
