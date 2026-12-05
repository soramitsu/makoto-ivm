"""Compare full stock Int constructor executions and every staged-gas boundary on both Makoto backends."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
MASK = (1 << 64) - 1


def cases():
    rows = set()
    for op in range(2):
        for width in range(8):
            half = 128 << (8 * width)
            for value in (0, 1, -1, half - 1, half, half + 1, -half + 1, -half, -half - 1):
                rows.add((op, value & MASK, 1000, 0, 112))
        for value in (0, 127, 128, 1 << 63, MASK):
            for reserved, heap in ((5, 112), (65536, 112), (65536, 0)):
                rows.add((op, value, 1000, reserved, heap))
            v = value - (1 << 64) if op == 0 and value >> 63 else value
            length = next(n for n in range(10) if (v == 0 and n == 0) or (n > 0 and -(1 << (8*n-1)) <= v < 1 << (8*n-1)))
            funded = 5 + 384 + 4 + (8 if abs(v).bit_length() == 64 else 4) + 39 + 3 * (44 + length)
            for gas in (0, 4, 5, 388, 389, 392, 393, 396, 397, 400, 401, funded-1, funded, funded+1):
                rows.add((op, value, gas, 0, 112))
    return sorted(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ivm-rlib', type=Path, required=True)
    parser.add_argument('--kamotsu', type=Path, required=True)
    args = parser.parse_args()
    dep = args.ivm_rlib.resolve(strict=True)
    kamotsu = args.kamotsu.resolve(strict=True)
    rows = cases()
    with tempfile.TemporaryDirectory() as temp:
        oracle = Path(temp) / 'int_reference'
        subprocess.run(['rustc', '--edition=2024', '-L', f'dependency={dep.parent}', '--extern', f'ivm={dep}', HERE/'reference.rs', '-o', oracle], check=True)
        subprocess.run([kamotsu, '--package', HERE, 'build'], check=True)
        for backend, cmd in [('checked-native', [HERE/'target/debug/int_word_cases']), ('interpreter', [kamotsu, '--package', HERE, 'run'])]:
            for start in range(0, len(rows), 20):
                group = rows[start:start+20]
                inputs = struct.pack('<Q', len(group)) + b''.join(struct.pack('<5Q', *row) for row in group)
                stock = subprocess.check_output([oracle], input=inputs).splitlines()
                actual = subprocess.run(cmd, input=inputs, capture_output=True)
                if actual.returncode:
                    raise ValueError((backend, start, actual.stderr[-1500:]))
                got = actual.stdout.splitlines()
                if stock != got:
                    i = next((i for i, pair in enumerate(zip(stock, got)) if pair[0] != pair[1]), min(len(stock), len(got)))
                    raise ValueError((backend, group[i], stock[i:i+1], got[i:i+1]))
            print(f'{len(rows)} stock IVM Int constructor executions matched {backend}.', flush=True)

if __name__ == '__main__':
    main()
