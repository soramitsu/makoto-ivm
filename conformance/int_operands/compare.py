"""Compare CoreHost, DefaultHost and the checked/interpreted Makoto ABI v1 integer calls."""
import argparse
from dataclasses import dataclass
import hashlib
import random
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
BASE = 0x200000
SCHEMA = bytes.fromhex("07c039457363b9e1d36bbd31d93dec4a")
MASK = (1 << 64) - 1


def crc64(data):
    result = MASK
    for byte in data:
        result ^= byte
        for _ in range(8):
            result = (result >> 1) ^ (0xC96C5795D7870F42 if result & 1 else 0)
    return result ^ MASK


def signed(n):
    if n == 0:
        return b""
    width = (n.bit_length() + 8) // 8
    data = n.to_bytes(width, "little", signed=True)
    while len(data) > 1 and int.from_bytes(data[:-1], "little", signed=True) == n:
        data = data[:-1]
    return data


def frame(body, schema=SCHEMA):
    return b"NRT0\0\0" + schema + b"\0" + struct.pack("<QQB", len(body), crc64(body), 0) + body


def envelope(payload, kind=17, version=1, size=None):
    digest = bytearray(hashlib.blake2b(payload, digest_size=32).digest())
    digest[-1] |= 1
    return struct.pack(">HBI", kind, version, len(payload) if size is None else size) + payload + digest


def integer(n):
    data = signed(n)
    return envelope(frame(struct.pack("<I", len(data)) + data))


@dataclass(frozen=True)
class Row:
    number: int
    gas: int
    regs: tuple
    memory: bytes
    reserve: int
    heap: int

    def encode(self, image):
        return struct.pack("<10Q", self.number, self.gas, *self.regs, len(self.memory), self.reserve, self.heap) + self.memory + struct.pack("<Q",len(image)) + image


def input_fees(value):
    size = 44 + len(signed(value))
    return [7, size, size + 32, 4 * ((size + 7) // 8), 4 * ((size - 40 + 7) // 8)]


def cases():
    rows = []
    def add(op, left, right=None, *, gas=10_000, mode=0, reserved=0, p=BASE, q=None, raw=False, reserve=None, heap=640):
        a = left if raw else integer(left)
        b = b"" if right is None else (right if raw else integer(right))
        memory = a.ljust(160, b"\0") + b if b else a
        rows.append(Row(0x10100 + op, gas, (p, q if q is not None else (BASE+160 if b else 0), reserved, 0, mode), memory, len(memory) if reserve is None else reserve, heap))
    values = [0, -1, 1, 127, -128, 128, -129, -(1<<63)-1, -(1<<63), (1<<63)-1, 1<<63,
              MASK, MASK+1, (1<<511)-1, -(1<<511), (1<<503)-1, -(1<<503)]
    for op in (2,3):
        for n in values:
            for mode in (0,1):
                add(op, n, mode=mode)
    pairs = [(0,0),(0,1),(1,-1),(-1,1),(-129,-128),(-128,-129),(MASK,MASK+1),
             (1<<63,1<<63),(-(1<<511),(1<<511)-1),(-(1<<511),-(1<<511)+1)]
    for i in range(1,8):
        a=1<<(i*64)
        pairs.extend([(a-1,a),(-a,-a-1)])
    for op in range(10,16):
        for a,b in pairs:
            add(op,a,b,mode=197,reserved=42)
    for op in (2,3):
        for mode,reserved in ((2,0),(1,1),(2,1)):
            add(op,0,mode=mode,reserved=reserved)
    good=integer(0)
    body=struct.pack("<I",1)+b"\x01"
    normal=frame(body)
    checksum=bytearray(normal);checksum[31]^=1
    bad_digest=bytearray(good);bad_digest[-2]^=1
    examples=[envelope(normal,kind=0xffff),envelope(normal,kind=6),envelope(normal,version=2),
              envelope(normal,size=109),bytes(bad_digest),envelope(b""),envelope(bytes(checksum)),
              envelope(frame(body,b"z"*16)),envelope(frame(b"\0")),envelope(frame(struct.pack("<I",65))),
              envelope(frame(struct.pack("<I",1)+b"\0")),envelope(frame(struct.pack("<I",2)+b"\x01\x00")),
              envelope(frame(struct.pack("<I",2)+b"\xff\xff")),envelope(frame(struct.pack("<I",0)+b"x"))]
    for invalid in examples:
        add(2,invalid,raw=True)
        add(10,good,invalid,raw=True)
    for address in (0, BASE-1, BASE+65536-6, (1<<64)-1):
        add(2,good,p=address,raw=True)
    for op in (2,10):
        n=(1<<120)+4
        size=44+len(signed(n))
        costs=[384,7,size,size+32,4*((size+7)//8),4*((size-40+7)//8)]
        if op==10:costs+=costs[1:]
        costs.extend((8,1))
        boundary=5
        for stage in [0,*costs]:
            boundary+=stage
            for gas in [boundary-1,boundary]:
                add(op,n,n if op==10 else None,gas=gas)
    for op in (2,3):
        for p in (24,25,0x100000):
            add(op,5,p=p)
    for op in range(10,16):
        for p,q in [(24,BASE+160),(0x100000,0x100000+160),(24,24)]:
            add(op,-4,3,p=p,q=q)
    tail=bytes(313)+integer(0)[:7]
    add(2,tail,p=0x100000+313,raw=True)
    lo, hi = -(1<<511), (1<<511)-1
    for op in (4, 5, 6):
        binary = op != 4
        for a in values:
            for b in ((0, -1, 1, hi, lo) if binary else (None,)):
                for mode in (0, 1):
                    add(op, a, b, mode=mode)
        if binary:
            for limb in range(1, 8):
                edge = 1 << (64 * limb)
                for a, b in [(edge-1, 1), (-edge, -1), (-edge+1, edge), (edge-1, edge)]:
                    add(op, a, b)
        for a, b in [(1, -3), (0, 0), (hi, 1), (lo, 1)]:
            add(op, a, b if binary else None, reserve=65536)
            add(op, a, b if binary else None, reserve=65536, heap=320)
        for mode, reserved in [(2,0),(1,1),(2,1)]:
            add(op, 1, -1 if binary else None, mode=mode, reserved=reserved)
        for invalid in examples:
            add(op, good if binary else invalid, invalid if binary else None, raw=True, mode=1)
        for p in (24, 0x100000):
            add(op, 7, -9 if binary else None, p=p, q=24 if binary else 0)
        a, b = (1<<126), -9
        n = {4: -a, 5: a+b, 6: a-b}[op]
        costs = [384, *input_fees(a)]
        if binary:
            costs += input_fees(b)
        costs += [4*(3*2+2), 4*((abs(n).bit_length()+1+63)//64), 39+3*(44+len(signed(n))), 1]
        boundary=5
        for stage in [0,*costs]:
            boundary+=stage
            for gas in [boundary-1, boundary]:
                add(op, a, b if binary else None, gas=gas)
    random_words = random.Random(731)
    for op in (7, 8, 9):
        for a, b in [(0,0), (1,0), (0,-1), (lo,-1), (lo,1), (hi,lo), (lo,lo), (hi,hi),
                     (-11,3),(11,-3),(-11,-3),(1<<255,1<<256), (-(1<<255),1<<256),
                     (1<<510,-2), (-(1<<510),-2)]:
            for mode in (0, 1):
                add(op, a, b, mode=mode)
        for bits in range(1, 512, 16):
            a = random_words.getrandbits(bits)
            b = random_words.getrandbits(random_words.randrange(1,512))
            add(op, a if bits%3 else -a, b if bits%5 else -b)
        for bits in range(8,512,64):
            a=1<<(bits-1)
            for b in (a-1, a, a+1):
                add(op,(b+19)*31,b)
        add(op,3,0,mode=2,reserved=1)
        add(op,3,0,mode=2)
        add(op,7,3,p=24,q=0x100000+160)
        for invalid in examples:
            add(op,good,invalid,raw=True)
        add(op,11,3,reserve=65536)
        add(op,-11,3,reserve=65536,heap=320)
        for a,b in [(1<<124,1<<68),(-13,3)]:
            lhs=max(1,(abs(a).bit_length()+63)//64)
            rhs=max(1,(abs(b).bit_length()+63)//64)
            q=max(1,lhs-rhs+1)
            work=lhs*rhs+2*(lhs+rhs) if op==7 else 2*lhs+rhs+2*rhs*q+2*(q+min(lhs,rhs))
            trunc_q = (abs(a)//abs(b)) * (-1 if (a<0) != (b<0) else 1)
            result = {7:a*b, 8:trunc_q, 9:a-trunc_q*b}[op]
            costs=[384,*input_fees(a),*input_fees(b),4*work,4*max(1,(abs(result).bit_length()+64)//64),39+3*(44+len(signed(result))),1]
            boundary=5
            for stage in [0,*costs]:
                boundary+=stage
                for gas in [boundary-1,boundary]:
                    add(op,a,b,gas=gas)
    for op in (16,17,18,19):
        binary = op != 16
        for a in (0, 1, -1, lo, lo+1, hi, hi-1, 1<<255, -(1<<255), 1<<510):
            for b in ((lo,hi,0,1,-1,1<<256) if binary else (None,)):
                add(op,a,b,mode=255,reserved=42)
        for invalid in examples:
            add(op,good if binary else invalid,invalid if binary else None,raw=True)
        add(op, -11, 3 if binary else None, reserve=65536)
        add(op, -11, 3 if binary else None, reserve=65536, heap=320)
        add(op, 9, -3 if binary else None, p=24, q=0x100000+160 if binary else 7)
        for a,b in [(lo,-1),(hi,hi),(7,-3),(1<<63,1<<64),(0,0)]:
            lhs=max(1,(abs(a).bit_length()+63)//64)
            rhs=max(1,(abs(b).bit_length()+63)//64) if binary else lhs
            exact={16:-a,17:a+b,18:a-b,19:a*b}[op]
            source=max(1,(abs(exact).bit_length()+64)//64)
            wrapped=((exact-lo)%(1<<512))+lo
            arithmetic=lhs*rhs+lhs+rhs if op==19 else 2*max(lhs,rhs)+1
            stages=[384,*input_fees(a)]
            if binary:
                stages.extend(input_fees(b))
            stages += [4*arithmetic, 4*(source+24+min(source,8)), 4*max(1,(abs(wrapped).bit_length()+64)//64), 39+3*(44+len(signed(wrapped))), 1]
            remaining=5
            for fee in [0,*stages]:
                remaining+=fee
                for gas in [remaining-1,remaining]:
                    add(op,a,b if binary else None,gas=gas,mode=196,reserved=119)
    for op in range(20,27):
        unary = op in (20,21)
        for a in (0,1,-1,2,-9,lo,lo+1,hi,1<<255,(1<<253)-1):
            for b in ((None,) if unary else (-1,0,1,3,hi,lo)):
                add(op, a, b, gas=1_000_000, mode=0)
                add(op, a, b, gas=1_000_000, mode=1)
        for invalid in examples:
            add(op, invalid if unary else good, None if unary else invalid, raw=True)
        for a,b in [(13,-3),(-13,3),(0,0),(lo,-1)]:
            # Exact observations are generated from the integer helper definitions.
            def limbs(value):
                return max(1, (abs(value).bit_length()+63)//64)
            def divide(x,y):
                q=min(max(1,limbs(x)-limbs(y)+1),limbs(x))
                units.append(2*limbs(x)+limbs(y)+2*limbs(y)*q)
                return (abs(x)//abs(y))*(-1 if (x<0)!=(y<0) else 1)
            units=[limbs(a)]
            if not unary: units.append(limbs(b))
            result=None
            if op==20 and a>=0:
                if a==0:
                    units.append(1)
                    result=0
                else:
                    estimate=1<<((a.bit_length()+1)//2)
                    units.append(limbs(estimate))
                    while True:
                        d=divide(a,estimate)
                        units.append(max(limbs(d),limbs(estimate)))
                        next_estimate=divide(estimate+d,2)
                        units.append(max(limbs(estimate),limbs(next_estimate)))
                        if next_estimate>=estimate:break
                        estimate=next_estimate
                    result=estimate
            if op==21:
                units.append(limbs(a))
                result=abs(a)
            if op in (22,23):
                result=(min if op==22 else max)(a,b)
                units.extend((max(limbs(a),limbs(b)),limbs(result)))
            if op==24 and b!=0:
                result=divide(a,b)
                if a-result*b and (a<0)==(b<0):
                    units.append(limbs(result))
                    result+=1
            if op==25:
                left,right=abs(a),abs(b)
                units.extend((limbs(left),limbs(right)))
                while right:
                    quo=divide(left,right)
                    left,right=right,left-quo*right
                result=left
            if op==26:
                units.append(max(limbs(a),limbs(b)))
                result=divide(a+b,2)
            if result is not None:
                units.append(limbs(result))
            prefix=5+384+sum(input_fees(a))
            if not unary:prefix+=sum(input_fees(b))
            for unit in units:
                prefix+=4*unit
                for gas in (prefix-1,prefix):
                    add(op,a,None if unary else b,gas=gas,mode=1)
        for mode,reserved in ((2,0),(1,3)):
            add(op,0,None if unary else 1,mode=mode,reserved=reserved)
        add(op,11,None if unary else 3,reserve=65536)
        add(op,11,None if unary else 3,reserve=65536,heap=320)
    add(20,(1<<250)**2-1,gas=1_000_000)
    add(20,(1<<250)**2,gas=1_000_000)
    add(20,(1<<250)**2+1,gas=1_000_000)
    fib, prior=1,1
    for _ in range(90):
        fib,prior=fib+prior,fib
    add(25,fib,prior,gas=1_000_000)
    return rows


def runtime_rows(command, group, images):
    data = struct.pack("<Q", len(group)) + b"".join(row.encode(images[row.number]) for row in group)
    process = subprocess.run(command, input=data, capture_output=True)
    if process.returncode == 0:
        return process.stdout.splitlines()
    if len(group) > 1 and b"more than 10000000 execution steps" in process.stderr:
        middle = len(group) // 2
        return runtime_rows(command, group[:middle], images) + runtime_rows(command, group[middle:], images)
    raise RuntimeError(f"{command} failed on {len(group)} rows: {process.stderr.decode()}")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu",required=True,type=Path)
    parser.add_argument("--ivm-rlib",required=True,type=Path)
    parser.add_argument("--native-only",action="store_true")
    args=parser.parse_args()
    k=args.kamotsu.resolve();lib=args.ivm_rlib.resolve(strict=True)
    rows=cases()
    with tempfile.TemporaryDirectory(prefix="integer-operands-") as tmp:
        oracle=Path(tmp)/"oracle"
        subprocess.run(["rustc","--edition=2024","-L",f"dependency={lib.parent}","--extern",f"ivm={lib}",HERE/"reference.rs","-o",oracle],check=True)
        subprocess.run([k,"--package",HERE,"build"],check=True)
        images={op:subprocess.check_output([oracle,str(op)],input=integer(-1)) for op in set(r.number for r in rows)}
        commands=[("checked native",[HERE/"target/debug/int_operand_cases"])]
        if not args.native_only:
            commands.append(("interpreter",[k,"--package",HERE,"run"]))
        for backend,cmd in commands:
            statuses={}
            for start in range(0,len(rows),32):
                group=rows[start:start+32]
                data=struct.pack("<Q",len(group))+b"".join(row.encode(images[row.number]) for row in group)
                expected=subprocess.check_output([oracle],input=data).splitlines()
                got=runtime_rows(cmd,group,images)
                for i,(a,b) in enumerate(zip(expected,got,strict=True)):
                    if a!=b:
                        row=group[i]
                        raise ValueError((backend,start+i,hex(row.number),row.gas,row.regs,a,b))
                    tag=a.split()[0]
                    statuses[tag]=statuses.get(tag,0)+1
            assert all(str(code).encode() in statuses for code in (0,1,2,10,11,12,13,14,15,16,18,101,103,107,111,112,113,201,202,204,205,206,207,208,209,210,211)),statuses
            print(f"{len(rows)} original CoreHost/DefaultHost register, gas, phase, allocation, result-byte and refusal decisions matched {backend}.",flush=True)
if __name__=="__main__":
    main()
