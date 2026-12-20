//! Generate instruction-fetch, operand and value observations from the linked Rust IVM.
use ivm::{
    IVM, IvmProfileId, Memory, ProgramMetadata, encoding::wide,
    execution_packets::public_scalar_operands,
};
use std::io::{self, Write};

fn emit(out: &mut impl Write, fields: &[u64]) -> io::Result<()> {
    for field in fields {
        out.write_all(&field.to_le_bytes())?;
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    let mut mem = Memory::new();
    let code = [0xa5, 0x5a, 0xfe, 0xff, 0x34, 0x12, 0x01, 0x00];
    let mut count = 0;
    for length in 1..=8 {
        mem.load_code(&code[..length]).unwrap();
        for pc in [0, 1, 3, 4, 5, 8, 0x1_0000_0004, u64::MAX] {
            let (valid, value, addr) = match ivm::decode(&mem, pc) {
                Ok(word) => (1, u64::from(word), 0),
                Err(ivm::VMError::Trap(ivm::error::VmTrap::MemoryAccessViolation {
                    addr, ..
                })) => (0, 0, u64::from(addr)),
                other => panic!("unexpected fetch {other:?}"),
            };
            emit(&mut out, &[0, length as u64, pc, valid, value, addr])?;
            count += 1;
        }
    }
    for op in 0..=255u32 {
        for payload in [0, 0x00ff_ffff, 0x00ab_1e00] {
            let word = (op << 24) | payload;
            let (ok, left, right) = match public_scalar_operands(word) {
                Some((a, b)) => (1, a as u64, b.map_or(32, |i| i as u64)),
                None => (0, 0, 32),
            };
            emit(&mut out, &[1, word.into(), ok, left, right])?;
            count += 1;
        }
    }
    for opcode in 0..=255u32 {
        let word = (opcode << 24) | 0x00ab_cdef;
        for lanes in [0, 1, 2, 3, 8, usize::MAX] {
            #[cfg(legacy_baseline)]
            let baseline = ivm::gas::baseline::cost_of_with_vector_len(word, lanes);
            let c10 = ivm::gas::cost_of(word);
            #[cfg(not(legacy_baseline))]
            emit(
                &mut out,
                &[4, word.into(), lanes as u64, c10.unwrap_or(u64::MAX)],
            )?;
            #[cfg(legacy_baseline)]
            emit(
                &mut out,
                &[
                    3,
                    word.into(),
                    lanes as u64,
                    baseline.unwrap_or(u64::MAX),
                    c10.unwrap_or(u64::MAX),
                ],
            )?;
            count += 1;
        }
    }
    let mut vm = IVM::new(u64::MAX);
    let mut values = vec![
        (0, 0),
        (1, 63),
        (1, 64),
        (u64::MAX, 1),
        (u64::MAX, u64::MAX),
        (1 << 63, u64::MAX),
        (u64::MAX, 1 << 63),
    ];
    let mut z = 0x9437126aeb393822u64;
    for _ in 0..5 {
        let a = z;
        z = z.wrapping_mul(6364136223846793005).wrapping_add(1);
        values.push((a, z));
    }
    for op in 0..=255u32 {
        let opbyte = op as u8;
        let Some((_, right)) = public_scalar_operands(op << 24) else {
            continue;
        };
        for (i, &(a, b)) in values.iter().enumerate() {
            let dest = [3, 1, 0, 2][i % 4];
            let src = if i == 2 { 0 } else { 1 };
            let word = if right.is_some() {
                wide::encode_rr(opbyte, dest, src, 2)
            } else if matches!(opbyte, 0x20..=0x23) {
                wide::encode_ri(opbyte, dest, src, [-8192, -1, 0, 8191][i % 4])
            } else if matches!(opbyte, 0x25 | 0x26) {
                wide::encode_ri(opbyte, dest, src, [0, 1, 31, 63][i % 4])
            } else {
                wide::encode_rr(opbyte, dest, src, 0)
            };
            let header = ProgramMetadata {
                abi_version: 1,
                max_cycles: 0,
                ..ProgramMetadata::default()
            };
            let mut image = header.encode();
            image.extend(word.to_le_bytes());
            image.extend(wide::encode_halt().to_le_bytes());
            vm.load_program_for_profile(&image, IvmProfileId::C10_ABI_V1)
                .unwrap();
            vm.set_register(1, a);
            vm.set_register(2, b);
            vm.set_register(3, 0x2555);
            vm.run().unwrap();
            emit(
                &mut out,
                &[
                    2,
                    word.into(),
                    a,
                    b,
                    vm.register(0),
                    vm.register(1),
                    vm.register(2),
                    vm.register(3),
                ],
            )?;
            count += 1;
        }
    }
    out.flush()?;
    eprintln!(
        "{count} Rust IVM instruction fetches, source shapes, gas samples and scalar executions"
    );
    Ok(())
}
