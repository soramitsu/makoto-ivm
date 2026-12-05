"""Differential execution of exact numeric syscall families against the pinned Rust archive."""
import argparse
from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import subprocess

from scaled_cases import populate
from frame_cases import invalid_frames

HERE = Path(__file__).resolve().parent
prior = importlib.util.spec_from_file_location("int_pointers", HERE.parent / "int_comparisons/compare.py")
pointers = importlib.util.module_from_spec(prior)
prior.loader.exec_module(pointers)
INPUT, HEAP = pointers.INPUT, pointers.HEAP
GAS = 10_000_000
SCHEMAS = {17: pointers.SCHEMA, 16: bytes.fromhex("e4769984c81ce0e8b678f2eb06274ee3"),
           18: bytes.fromhex("ba2ffed52e4d8ee16f17efefe1828524")}
OPS = (*range(4, 10), *range(0x10, 0x1b), *range(0x20, 0x31), *range(0x40, 0x51))


def envelope(kind, mantissa, scale):
    integer = pointers.integer(mantissa)
    if kind == 17:
        return integer
    body = integer[47:-32] + bytes([scale])
    inner = pointers.frame(body)
    inner = inner[:6] + SCHEMAS[kind] + inner[22:]
    return struct.pack(">H", kind) + pointers.envelope(inner)[2:]


@dataclass(frozen=True)
class Case:
    op: int
    gas: int
    args: tuple
    data: bytes
    reserve: int = 640
    heap: int = 832
    allocated: int = 0

    def packet(self):
        return struct.pack("<11Q", self.op, self.gas, *self.args, self.reserve, self.heap,
                           self.allocated) + self.data

    def register(self, i, val):
        return replace(self, args=self.args[:i] + (val,) + self.args[i+1:])


def make(op, operands, args):
    data = bytearray(640)
    for i, operand in enumerate(operands):
        encoded = operand if isinstance(operand, bytes) else envelope(*operand)
        assert len(encoded) <= 160 and i < 4
        data[160*i:160*i+len(encoded)] = encoded
    return Case(op, GAS, tuple(args), bytes(data))


def representative(op):
    kinds = [17] if op in (4, 0x10, 0x14, 0x15, 0x20, 0x40) else (
        [17,17] if op < 0x20 else [18] if op in (0x21,0x2d,0x2e,0x2f,0x41) else
        [16] if op == 0x42 else [18,18,17] if op == 0x26 else
        [18,18,18,17] if op == 0x30 else [16,18,18,17] if op == 0x50 else
        [16,18,17] if op == 0x47 else [16,16,17] if op == 0x49 else
        [16,18] if op in (0x45,0x46) else [18,18] if op < 0x40 else [16,16])
    vals = [(kind, (49, 2, 2, 1)[i], 0 if kind == 17 or op == 0x2d else 1)
            for i, kind in enumerate(kinds)]
    args = [0]*6
    for i in range(len(kinds)):
        args[i] = INPUT + 160*i
    return make(op, vals, args), len(kinds)


def cases(ops):
    all_cases = {}
    boundaries = []
    for op in ops:
        ok, n = representative(op)
        boundaries.append(ok)
        rows = [ok, replace(ok, reserve=65536), replace(ok, reserve=65536, heap=0)]
        rows.extend(invalid_frames(ok,n,pointers))
        for i in range(n):
            for invalid in (0, HEAP, 0x210000, 0x20fff9, (1<<64)-1):
                rows.append(replace(ok.register(i,invalid), reserve=65536))
            rows.append(replace(ok.register(i,HEAP+i*160), allocated=640))
            for idx in [1, 2, 6, 7, 48]:
                raw=bytearray(ok.data)
                raw[160*i+idx]^=0x80
                rows.append(replace(ok,data=bytes(raw)))
        for i in range(1,6):
            rows.append(ok.register(i,0xffffffffffffffff))
        if op < 0x20:
            minimum,maximum=-(1<<511),(1<<511)-1
            for a,b in [(minimum,-1),(minimum,minimum),(maximum,maximum),(0,0),
                        (0,1),(-1,0),(maximum,1),(-7,3),(7,-3),(-7,-3),
                        ((1<<510)+12345,(1<<313)+49),(-((1<<511)-3),(1<<64)-1)]:
                for mode in (0,1):
                    args=list(ok.args);args[4]=mode
                    rows.append(make(op,[(17,a,0),(17,b,0)],args))
        for r in rows: all_cases[r]=None
    def add(op, operands, args):
        if op in ops: all_cases[make(op, operands, args)]=None
    populate(add)
    return all_cases, boundaries


def observe(bin_path, rows):
    payload = struct.pack("<Q",len(rows))+b"".join(row.packet() for row in rows)
    run = subprocess.run([bin_path],input=payload,capture_output=True)
    if run.returncode:
        raise RuntimeError(f"{bin_path} exit {run.returncode}, after {len(run.stdout.splitlines())} cases: {run.stderr.decode()}")
    lines=run.stdout.splitlines()
    assert len(lines)==len(rows), (len(lines),len(rows))
    return lines


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ivm-rlib",required=True,type=Path)
    parser.add_argument("--kamotsu",required=True,type=Path)
    parser.add_argument("--work",required=True,type=Path)
    parser.add_argument("--rustc",default="rustc")
    parser.add_argument("--built",action="store_true",help="reuse binaries previously built with these inputs")
    parser.add_argument("--ops",nargs="*",type=lambda x:int(x,0))
    args=parser.parse_args()
    dep=args.ivm_rlib.resolve(strict=True)
    if sha256(dep.read_bytes()).hexdigest() != "0517fffa24355c12e49c241bd1bf2838ab0c68c890b901a71e307464b1946168":
        raise ValueError("unexpected Rust archive fingerprint")
    args.work.mkdir(exist_ok=True,parents=True)
    oracle=args.work.resolve()/"stock-numeric"
    native=HERE/"target/debug/numeric_cases"
    if not args.built:
        subprocess.run([args.rustc,"--edition=2024","-L",f"dependency={dep.parent}","--extern",
                        f"ivm={dep}",HERE/"reference.rs","-o",oracle],check=True)
        subprocess.run([args.kamotsu.resolve(),"--package",HERE,"build"],check=True)
    cache = args.work / "numeric-reference"
    cache.mkdir(exist_ok=True)
    oracle_digest = sha256(oracle.read_bytes()).digest()
    def reference(batch):
        packet = b"".join(row.packet() for row in batch)
        key = sha256(oracle_digest + packet).hexdigest()
        capture = cache / (key + ".txt")
        if capture.exists():
            return capture.read_bytes().splitlines()
        lines = observe(oracle, batch)
        capture.write_bytes(b"\n".join(lines) + b"\n")
        return lines

    rows, frontier=cases(args.ops or OPS)
    # Walk backwards from the successful execution. One gas short returns the
    # unchanged balance of the unaffordable step, revealing the preceding debit.
    # This discovers repeated arithmetic and normalization steps as well as HALT.
    stages=Counter()
    while frontier:
        next_frontier=[]
        for row,line in zip(frontier,reference(frontier)):
            status,remaining=map(int,line.split()[:2])
            if row.gas==GAS and status!=0: raise ValueError(("expected success",row.op,status))
            paid=row.gas-remaining
            if paid:
                stages[row.op]+=1
                for gas in (paid-1,paid,paid+1):rows[replace(row,gas=gas)]=None
                next_frontier.append(replace(row,gas=paid-1))
        frontier=next_frontier
    groups=list(rows)
    counts=Counter()
    mismatches=Counter()
    for start in range(0,len(groups),96):
        batch=groups[start:start+96]
        expected=reference(batch)
        actual=observe(native,batch)
        if start % 960 == 0: print(f"Compared through {start+len(batch)}/{len(groups)}",flush=True)
        for index,(row,want,got) in enumerate(zip(batch,expected,actual)):
            if want==got: counts[row.op]+=1;continue
            mismatches[row.op]+=1
            if mismatches[row.op]<=2:
                n=start+index
                (args.work/f"mismatch-{n}.bin").write_bytes(struct.pack("<Q",1)+row.packet())
                print(f"mismatch {n}: op {row.op:#04x}, gas {row.gas}, args {row.args}\nRust {want[:250]}\nMakoto {got[:250]}",flush=True)
    for op in sorted(stages): print(f"0x{0x10100+op:06X}  matched {counts[op]}  mismatched {mismatches[op]}  gas boundaries {stages[op]}")
    print(f"{sum(counts.values())}/{len(groups)} Rust executions matched checked-native",flush=True)
    if mismatches: raise SystemExit(1)


if __name__=="__main__":
    main()
