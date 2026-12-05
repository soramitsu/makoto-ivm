"""Render the numeric Unicode 18.0 NFC tables emitted by unicode.rs."""
from pathlib import Path
import sys

records = [line.split() for line in Path(sys.argv[1]).read_text().splitlines()]
out = Path(sys.argv[2])
classes = {int(row[1]): int(row[2]) for row in records if row[0] == "C"}
excluded = {int(row[1]) for row in records if row[0] == "X"}
transitions = []
prop = ccc = 0
for code in range(0x110000):
    ccc = classes.get(code, ccc)
    val = ccc | (256 if code in excluded else 0)
    if val != prop:
        transitions.append((code << 9) | val)
        prop = val
decomp, scalars = [], []
for row in records:
    if row[0] == "D":
        code, *components = map(int, row[1:])
        decomp.append((code << 14) | (len(scalars) << 2) | (len(components)-1))
        scalars.extend(components)
assert len(scalars) < 4096
pairs = sorted((int(r[1]) << 42) | (int(r[2]) << 21) | int(r[3]) for r in records if r[0] == "P")
with out.open("w") as f:
    f.write("// Unicode 18.0 normalization properties from ICU4X 2.4.0. See LICENSE-UNICODE.\n")
    f.write("// Reproduce with conformance/name/unicode.rs and tables.py.\n")
    for name,values,ty in [("PROPERTIES",transitions,"u32"),("DECOMP",decomp,"u64"),("SCALARS",scalars,"u32"),("PAIRS",pairs,"u64")]:
        f.write(f"const {name}: [{ty}; {len(values)}] = [\n")
        for n in values:f.write(f"    {n},\n")
        f.write("];\n\n")
    for name,table,ty,shift in [("properties","PROPERTIES","u32",9),("decomp","DECOMP","u64",14),("pair","PAIRS","u64",21)]:
        f.write(f"pub fn {name}(key: {ty}) -> u32 {{\n    let data = {table};\n")
        f.write(f"""    let mut lo: usize = 0;
    let mut hi = data.len();
    while lo < hi
        decreases hi - lo
    {{
        let mid = lo + (hi - lo) / 2;
        if (data[mid] >> {shift}) <= key {{
            lo = mid + 1;
        }} else {{
            hi = mid;
        }}
    }}
    if lo == 0 {{
        return 0;
    }}
    let entry = data[lo - 1];
""")
        if name != "properties":f.write(f"    if (entry >> {shift}) != key {{\n        return 0;\n    }}\n")
        f.write(f"    (entry & {(1<<shift)-1}) as u32\n}}\n\n")
    f.write("pub fn scalar(index: usize) -> u32 {\n    let data = SCALARS;\n    data[index]\n}\n")
