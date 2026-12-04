//! Emit complete public register-vector executions observed from the ordinary Rust IVM.
use ivm::{IVM, IvmProfileId, ProgramMetadata, VMError, VmTrap};
use std::io::{self, Write};

fn w(op: u8, d: u8, a: u8, b: u8) -> u32 {
    u32::from_be_bytes([op, d, a, b])
}

fn initial(seed: u64, reg: usize) -> u64 {
    if reg == 0 {
        return 0;
    }
    let mixed = (reg as u64)
        .wrapping_mul(0x9e3779b97f4a7c15)
        .wrapping_add(seed);
    mixed ^ (mixed >> 29) ^ 0xa560a5600000ffff
}
struct Corpus<W> {
    out: W,
    vm: IVM,
    n: u64,
}
impl<W: Write> Corpus<W> {
    fn emit(
        &mut self,
        enabled: bool,
        vl: u8,
        gas: u64,
        limit: u64,
        program: &[u32],
    ) -> io::Result<()> {
        self.n += 1;
        let seed = self.n.wrapping_mul(0x23456789abcdef07);
        let metadata = ProgramMetadata {
            mode: if enabled { 2 } else { 0 },
            max_cycles: limit,
            ..ProgramMetadata::default()
        };
        let mut image = metadata.encode_for_profile(IvmProfileId::BASELINE_ABI_V1, vl);
        for word in program.iter().copied().chain([0x49000000]) {
            image.extend_from_slice(&word.to_le_bytes());
        }
        self.vm
            .load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
            .unwrap();
        for reg in 0..256 {
            self.vm.set_register(reg, initial(seed, reg));
        }
        self.vm.set_gas_limit(gas);
        self.vm.set_max_cycles(limit);
        let (status, reported_length) = match self.vm.run() {
            Ok(()) => (0, 0),
            Err(VMError::Trap(VmTrap::VectorExtensionDisabled)) => (1, 0),
            Err(VMError::Trap(VmTrap::RegisterOutOfBounds)) => (2, 0),
            Err(VMError::Trap(VmTrap::InvalidVectorLength { vector_length })) => {
                (3, vector_length as u64)
            }
            Err(VMError::Trap(VmTrap::OutOfGas)) => (4, 0),
            Err(VMError::Trap(VmTrap::ExceededMaxCycles)) => (5, 0),
            other => panic!("unexpected VM result {other:?} for {program:x?}"),
        };
        let observed = [
            status,
            reported_length,
            self.vm.pc(),
            self.vm.get_cycle_count(),
            self.vm.remaining_gas(),
            self.vm.vector_length() as u64,
        ];
        for number in [image.len() as u64, gas, seed] {
            self.out.write_all(&number.to_le_bytes())?;
        }
        self.out.write_all(&image)?;
        for number in observed
            .into_iter()
            .chain((0..256).map(|i| self.vm.register(i)))
        {
            self.out.write_all(&number.to_le_bytes())?;
        }
        Ok(())
    }
}
fn main() -> io::Result<()> {
    let mut c = Corpus {
        out: io::stdout().lock(),
        vm: IVM::new(100_000),
        n: 0,
    };
    for op in 0x70..=0x75 {
        for vl in [0, 1, 2, 3, 4, 5, 6, 8, 16, 32, 64] {
            c.emit(true, vl, 1000, 0, &[w(op, 0, 1, 2)])?;
        }
        for &(d, a, b) in &[
            (1, 1, 1),
            (2, 1, 2),
            (0, 55, 0),
            (55, 0, 1),
            (56, 0, 1),
            (1, 56, 1),
            (1, 0, 56),
            (255, 255, 255),
        ] {
            c.emit(true, 4, 1000, 0, &[w(op, d, a, b)])?;
        }
        for enabled in [false, true] {
            for gas in [0, 1, 32] {
                c.emit(enabled, 4, gas, 0, &[w(op, 255, 255, 255)])?;
            }
        }
    }
    for imm in [0, 1, 2, 31, 32, 33, 64, 65, 128, 255] {
        c.emit(true, 4, 512, 0, &[w(0x76, 255, 172, imm), w(0x70, 0, 1, 2)])?;
    }
    c.emit(true, 3, 128, 0, &[w(0x71, 255, 255, 255)])?;
    c.emit(false, 4, 0, 0, &[w(0x76, 0, 0, 255)])?;
    c.emit(false, 4, 1, 0, &[w(0x76, 0, 0, 255)])?;
    for enabled in [false, true] {
        for limit in [0, 1, 2] {
            c.emit(
                enabled,
                0,
                0,
                limit,
                &[w(0x77, 255, 255, 255), w(0x78, 3, 2, 1)],
            )?;
        }
    }
    for op in [0x84, 0x85] {
        for &(d, a, b) in &[
            (2, 10, 20),
            (10, 10, 20),
            (11, 10, 12),
            (11, 12, 10),
            (2, 2, 2),
            (254, 253, 252),
            (0, 0, 1),
            (1, 0, 1),
            (2, 255, 1),
            (255, 0, 0),
            (1, 1, 255),
        ] {
            c.emit(true, 64, 64, 0, &[w(op, d, a, b)])?;
        }
        for enabled in [false, true] {
            for gas in [0, 29, 30] {
                c.emit(enabled, 1, gas, 0, &[w(op, 255, 255, 255)])?;
            }
        }
    }
    // Decode must invert this actual public encryption round with its unmodified key.
    c.emit(true, 0, 60, 0, &[w(0x84, 10, 10, 20), w(0x85, 10, 10, 20)])?;
    for shift in [0, 1, 31, 32, 63, 128, 255] {
        c.emit(true, 5, 10, 0, &[w(0x75, 0, 1, shift)])?;
    }
    eprintln!("{}", c.n);
    Ok(())
}
