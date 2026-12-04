//! Observe hash instructions through the production public baseline IVM, including complete memory effects.
use ivm::{IVM, IvmProfileId, Memory, Perm, ProgramMetadata, VMError, VmTrap};
use std::io::{self, Write};
const H: u64 = Memory::HEAP_START;
const I: u64 = Memory::INPUT_START;
const O: u64 = Memory::OUTPUT_START;
fn case(
    out: &mut impl Write,
    op: u8,
    rd: u8,
    rs: u8,
    rt: u8,
    src: u64,
    second: u64,
    dest: u64,
    mode: u8,
    vl: u8,
    gas: u64,
    twice: bool,
) -> io::Result<()> {
    let mut vm = IVM::new(100);
    let mut image = ProgramMetadata {
        mode,
        ..ProgramMetadata::default()
    }
    .encode_for_profile(IvmProfileId::BASELINE_ABI_V1, vl);
    let code = u32::from_be_bytes([op, rd, rs, rt]).to_le_bytes();
    image.extend(code);
    if twice {
        image.extend(code);
    }
    image.extend(0x4900_0000u32.to_le_bytes());
    for _ in 0..52 {
        image.extend(0x4900_0000u32.to_le_bytes());
    }
    vm.load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
        .unwrap();
    vm.memory.set_heap_limit(512).unwrap();
    let ini: Vec<_> = (0..512).map(|n| (n * 113 + 7) as u8).collect();
    vm.memory.store_bytes(H, &ini).unwrap();
    vm.preload_input(0, &ini[..256]).unwrap();
    for i in 1..256 {
        vm.set_register(i, 0xaabb_ccdd_a011_0301u64.wrapping_mul(i as u64));
    }
    vm.set_register(rd as usize, dest);
    vm.set_register(rs as usize, src);
    vm.set_register(rt as usize, second);
    let initial_reg: Vec<_> = (0..256).map(|r| vm.register(r)).collect();
    vm.set_gas_limit(gas);
    let (status, addr) = match vm.run() {
        Ok(()) => (0, 0),
        Err(VMError::Trap(VmTrap::OutOfGas)) => (1, 0),
        Err(VMError::Trap(VmTrap::RegisterOutOfBounds)) => (2, 0),
        Err(VMError::Trap(VmTrap::VectorExtensionDisabled)) => (3, 0),
        Err(VMError::Trap(VmTrap::PrivacyViolation)) => (4, 0),
        Err(VMError::Trap(VmTrap::MemoryAccessViolation { addr, perm })) => {
            (if perm == Perm::READ { 5 } else { 6 }, u64::from(addr))
        }
        other => panic!("{op:x} {rd} {src:x} {dest:x}: {other:?}"),
    };
    for n in [
        image.len() as u64,
        gas,
        status,
        addr,
        vm.remaining_gas(),
        vm.pc(),
        vm.get_cycle_count(),
        vm.output_used_len(),
    ] {
        out.write_all(&n.to_le_bytes())?;
    }
    out.write_all(&image)?;
    for n in initial_reg
        .into_iter()
        .chain((0..256).map(|r| vm.register(r)))
    {
        out.write_all(&n.to_le_bytes())?;
    }
    for (a, n) in [(H, 512), (I, 256), (O, 256)] {
        let mut d = vec![0; n];
        vm.memory.load_bytes(a, &mut d).unwrap();
        out.write_all(&d)?;
    }
    Ok(())
}
fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    let mut n = 0;
    let mut run = |op, rd, rs, rt, a, b, d, mode, vl, gas, twice| {
        n += 1;
        case(&mut out, op, rd, rs, rt, a, b, d, mode, vl, gas, twice)
    };
    for op in [0x80, 0x81, 0x86] {
        for a in [
            0,
            1,
            H,
            H + 1,
            H + 63,
            H + 448,
            H + 449,
            H + 512,
            I,
            I + 1,
            O,
            O + 32768 - 32,
            H - 1,
            u64::MAX,
        ] {
            run(op, 6, 10, 11, a, H + 129, H + 300, 2, 4, 1000, false)?;
        }
        for gas in [0, 39, 40, 41, 49, 50, 51] {
            run(op, 2, 10, 11, H, H, H, 2, 4, gas, false)?;
        }
    }
    for (a, b, d) in [
        (H, H, H),
        (H + 3, H + 127, H + 19),
        (I + 1, H + 3, O + 2),
        (H, H, I),
        (H, H, 0),
        (H, H, u64::MAX),
        (H, H, H + 313),
        (H, H, O + 32700),
        (H, u64::MAX, H),
        (H, I + 65500, H),
    ] {
        run(0x81, 2, 10, 11, a, b, d, 0, 0, 1000, false)?;
    }
    run(0x81, 2, 10, 11, H, H, O + 2, 0, 0, 1000, true)?;
    for len in [0, 1, 2, 3, 4, 7, 8, 64] {
        for rd in [0, 2, 27, 54, 255] {
            run(0x80, rd, 10, 11, H, H, H, 2, len, 200, false)?;
        }
    }
    for op in [0x80, 0x86] {
        for rd in [0, 1, 10, 11, 254, 255] {
            for a in [H + 127, u64::MAX] {
                run(op, rd, 10, 12, a, H, H, 0, 0, 1000, false)?;
            }
        }
    }
    eprintln!("{n} ordinary Rust IVM runs");
    Ok(())
}
