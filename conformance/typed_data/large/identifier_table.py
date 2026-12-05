"""Generate the Rust standard library's public identifier scalar classes."""
import argparse
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rustc', required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    binary = args.work / 'identifier-properties'
    subprocess.run([args.rustc, '--edition=2024', '-O', HERE/'identifier_unicode.rs',
                    '-o', binary], check=True)
    rows = subprocess.check_output([binary], text=True).splitlines()
    data = '\n'.join('    ' + value + ',' for value in rows)
    args.output.write_text(f'''// Generated from pinned Rust char properties. Each transition packs codepoint << 2 and
// class (0 other, 1 numeric, 2 alphabetic). ASCII uses the identifier grammar directly.
const TRANSITIONS: [u32; {len(rows)}] = [
{data}
];

pub fn class(code: u32) -> u32 {{
    let mut lo = 0usize;
    let mut hi = TRANSITIONS.len();
    while lo < hi
        decreases hi - lo
    {{
        let mid = lo + (hi - lo) / 2;
        if TRANSITIONS[mid] >> 2 <= code {{
            lo = mid + 1;
        }} else {{
            hi = mid;
        }}
    }}
    if lo == 0 {{ 0u32 }} else {{ TRANSITIONS[lo - 1] & 3 }}
}}
''')
    print(f'{len(rows)} Unicode property transitions')

if __name__ == '__main__':
    main()
