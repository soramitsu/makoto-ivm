"""Render the property ranges emitted by idna_properties.rs as a Makoto module."""
from pathlib import Path
import sys


def main(source, destination):
    entries = [int(word) for word in source.read_text().split()]
    starts = [entry >> 16 for entry in entries]
    if not starts or starts[0] != 0 or starts != sorted(set(starts)) or starts[-1] > 0x10ffff:
        raise ValueError("invalid Unicode range boundaries")
    values = "".join(f"    {entry},\n" for entry in entries)
    destination.write_text(
        "// UTS #46 properties of canonical A-labels from ICU4X 2.4.0. See LICENSE-UNICODE.\n"
        "// Regenerate using conformance/typed_data/idna_properties.rs and idna_tables.py.\n"
        f"const RANGES: [u64; {len(entries)}] = [\n{values}];"
        + LOOKUP
    )


LOOKUP = '''

pub fn properties(code: u32) -> u16 {
    let data = RANGES;
    let mut lo: usize = 0;
    let mut hi = data.len();
    while lo < hi
        decreases hi - lo
    {
        let mid = lo + (hi - lo) / 2;
        if data[mid] >> 16 <= code as u64 {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo == 0 { 0u16 } else { (data[lo - 1] & 65535) as u16 }
}
'''


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
