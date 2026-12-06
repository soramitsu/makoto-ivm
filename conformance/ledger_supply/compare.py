"""Compare queued supply instructions with the pinned production CoreHost."""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import struct
import subprocess
import json

HERE = Path(__file__).resolve().parent
def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

ledger = module("depth", HERE.parent / "ledger_depth/compare.py")
oracle_archives = module("rust_oracle", HERE.parent / "rust_oracle.py")
typed = module("typed", HERE.parent / "typed_data/compare.py")
contracts = module("contracts", HERE.parent / "compare_contracts.py")
ROW = struct.Struct("<8Q512s")
BASE = 0x200000
BUDGET = 2_000_000

def frames(oracle):
    buf = subprocess.check_output([oracle, "--frames"])
    result = []
    while buf:
        n, = struct.unpack_from("<I", buf)
        result.append(buf[4:4+n])
        buf = buf[4+n:]
    return result

def rows(account, asset):
    def memory(f1, f2, f3):
        data = bytearray([165]*512)
        for at, f in zip((0,192,320), (f1,f2,f3)):
            data[at:at+len(f)] = f
        return bytes(data)
    for op in (0x60000000, 0x62000000):
        for n in (0x22,0x23):
            for x,scale in [(0,0),(1,0),(128,0),(12345,2),(1,28),(2**510+1,0)]:
                operands = [typed.tlv(1,account), typed.tlv(2,asset), typed.tlv(16,typed.fnumber(16,x,scale))]
                ram = memory(*operands)
                def row(gas=BUDGET, addrs=(BASE,BASE+192,BASE+320), items=4, size=4096, calls=1, data=ram):
                    return ROW.pack(op|n,gas,*addrs,items,size,calls,data)
                quote = 4096+4*(65536+32768)+64*sum(len(f)-39 for f in operands)
                for gas in (4,5,6,quote+4,quote+5,quote+6,BUDGET):
                    yield row(gas=gas)
                yield row(calls=2)
                if (x, scale) != (1,0): continue
                for items,size in [(0,0),(1,0),(0,4096),(1,4096),(1,262),(1,263),(1,264),(2,525),(2,526),(2,527)]:
                    for times in (1,2): yield row(items=items,size=size,calls=times)
                for i,f in enumerate(operands):
                    for ptr in (0,0x100000,0x20fffd,0x210000,2**64-1):
                        addrs = [BASE,BASE+192,BASE+320]
                        addrs[i] = ptr
                        yield row(addrs=addrs)
                    for bad in (typed.tlv(6,f[7:-32]), f[:-1]+bytes([f[-1]^1]), typed.tlv(i+1 if i<2 else 16,b'x'),
                                typed.tlv((1,2,16)[i], f[7:30]+bytes([f[30]^1])+f[31:-32])):
                        variants = operands.copy()
                        variants[i] = bad
                        yield row(data=memory(*variants))
                for amount in [typed.fnumber(16,-1),typed.fnumber(16,10,1),typed.fnumber(16,1,29)]:
                    yield row(data=memory(*operands[:2],typed.tlv(16,amount)))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rust-deps",type=Path,required=True,help="deps directory of the Rust oracle build")
    p.add_argument("--kamotsu",type=Path,required=True)
    p.add_argument("--work",type=Path,required=True)
    p.add_argument("--rustc",default="rustc")
    p.add_argument("--reference-only",action="store_true")
    p.add_argument("--built",action="store_true",help="use the existing checked Makoto executable")
    args=p.parse_args()
    deps=args.rust_deps.resolve(strict=True)
    ivm=oracle_archives.archive(deps,"ivm")
    print(oracle_archives.describe(ivm),flush=True)
    oracle=args.work.resolve()/"supply-reference"
    oracle.parent.mkdir(parents=True,exist_ok=True)
    cmd=ledger.rust_command(oracle_archives.archive(deps,"iroha_core"),ivm)
    cmd[0]=args.rustc
    norito=contracts.dependency_graph(ivm)["norito"]
    # Reuse the linker product only if its source, command and selected archives still match.
    link_args = [*cmd, "--extern", f"norito={norito}", HERE/"reference.rs", "-o", oracle]
    stamp = hashlib.sha256((HERE/"reference.rs").read_bytes() +
                           repr(list(map(str,link_args))).encode()).hexdigest()
    index = oracle.with_suffix(".json")
    def digest(path):
        with path.open("rb") as f:
            return hashlib.file_digest(f,"sha256").hexdigest()
    if not (index.is_file() and oracle.is_file() and
            json.loads(index.read_text()) == [stamp,digest(oracle)]):
        subprocess.run(link_args,check=True)
        index.write_text(json.dumps([stamp,digest(oracle)]))
    cases=list(rows(*frames(oracle)))
    packet=b"".join(cases)
    # Content-address both programs and bytes; failed or partial captures cannot be replayed.
    key=hashlib.sha256(packet+digest(oracle).encode()).hexdigest()
    cache=oracle.parent/("stock-"+key+".txt")
    if cache.is_file():
        expected=cache.read_bytes().splitlines()
    else:
        captured=subprocess.check_output([oracle],input=packet)
        expected=captured.splitlines()
        assert len(expected)==len(cases)
        cache.write_bytes(captured)
    assert len(cases)==len(expected)
    for kind in (0x22,0x23):
        records = [(row,out) for row,out in zip(cases,expected) if ROW.unpack(row)[0]&255==kind]
        print(hex(kind),len(records),"Rust executions; first success and first budget refusal",
              next(out.split()[:8] for row,out in records if out.startswith(b"0 ")),
              next(out.split()[:8] for row,out in records if out.startswith(b"5 ")),flush=True)
    if args.reference_only: return
    if not args.built:
        subprocess.run([args.kamotsu.resolve(),"--package",HERE,"build"],check=True)
    got=subprocess.run([HERE/"target/debug/ledger_supply_cases"],input=b"".join(cases),capture_output=True)
    actual=got.stdout.splitlines()
    for i,(row,want,seen) in enumerate(zip(cases,expected,actual)):
        if want!=seen: raise ValueError((i, ROW.unpack(row)[:8],want,seen))
    assert got.returncode==0 and len(actual)==len(cases)==len(expected),(len(actual),len(cases),got.stderr[-400:])
    print(f"{len(cases)} complete Rust CoreHost executions matched.")
if __name__=="__main__":
    main()
