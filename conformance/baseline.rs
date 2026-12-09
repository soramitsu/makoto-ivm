//! Observe the standalone public baseline ABI v1 executor of the independently linked Rust IVM.
use ivm::{IVM, IvmProfileId, ProgramMetadata, VMError, VmTrap};
use std::io::{self, Write};

const HALT: u32 = 0x4900_0000;

fn word(op: u8, dest: u8, left: u8, right: u8) -> u32 {
    u32::from_be_bytes([op, dest, left, right])
}

struct Oracle<W> {
    vm: IVM,
    output: W,
    cases: usize,
}

impl<W: Write> Oracle<W> {
    fn observe(&mut self, code: &[u32], inputs: [u64; 3], gas: u64, cycles: u64) -> io::Result<()> {
        let mut image =
            ProgramMetadata::default().encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
        for instruction in code {
            image.extend(instruction.to_le_bytes());
        }
        self.vm
            .load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
            .unwrap();
        self.vm.set_gas_limit(gas);
        self.vm.set_max_cycles(cycles);
        self.vm.set_register(247, 0);
        self.vm.set_register(255, 0);
        for (reg, value) in [1, 2, 201].into_iter().zip(inputs) {
            self.vm.set_register(reg, value);
        }
        let result = self.vm.run();
        let status = match result {
            Ok(()) => 0,
            Err(VMError::Trap(VmTrap::MissingHalt)) => 2,
            Err(VMError::Trap(VmTrap::ExceededMaxCycles)) => 3,
            Err(VMError::Trap(VmTrap::OutOfGas)) => 4,
            Err(VMError::Trap(VmTrap::MemoryAccessViolation { .. })) => 5,
            Err(VMError::Trap(VmTrap::InvalidOpcode(_))) => 6,
            Err(VMError::Trap(VmTrap::AssertionFailed)) => 7,
            Err(VMError::Trap(VmTrap::UnknownSyscall(_))) => 9,
            other => panic!("unexpected actual baseline outcome {other:?} for {code:x?}"),
        };
        let mut fields = vec![code.len() as u64, gas, cycles];
        fields.extend(inputs);
        fields.extend(code.iter().map(|&w| u64::from(w)));
        fields.extend([
            status,
            self.vm.pc(),
            self.vm.remaining_gas(),
            self.vm.get_cycle_count(),
        ]);
        fields.extend([0, 1, 2, 201, 247, 255].map(|i| self.vm.register(i)));
        for number in fields {
            self.output.write_all(&number.to_le_bytes())?;
        }
        self.cases += 1;
        Ok(())
    }
}

fn main() -> io::Result<()> {
    let mut o = Oracle {
        vm: IVM::new(100),
        output: io::stdout().lock(),
        cases: 0,
    };
    let edges = [
        (0, 0),
        (1, 3),
        (u64::MAX, 1),
        (7, u64::MAX - 2),
        (1 << 63, u64::MAX),
        (1 << 63, 0),
        (1 << 63, 1 << 63),
        (u64::MAX - 2, u64::MAX - 1),
        (1 << 62, 2),
        (0x514e5c97fbc9a999, 0x3217ec981734be03),
    ];
    for op in 1..=42 {
        for (i, &(a, b)) in edges.iter().enumerate() {
            let rd = [247, 1, 2, 0, 201, 255][i % 6];
            let last = if (32..=38).contains(&op) {
                [128, 255, 0, 1, 63, 127][i % 6]
            } else {
                2
            };
            o.observe(&[word(op, rd, 1, last), HALT], [a, b, 0xeffe], 10000, 0)?;
        }
    }
    for op in 0x40..=0x45 {
        for &(a, b) in &edges {
            o.observe(
                &[word(op, 1, 2, 2), word(0x20, 201, 201, 1), HALT],
                [a, b, 7],
                100,
                0,
            )?;
        }
    }
    for input in 0..=8 {
        o.observe(
            &[
                word(32, 201, 201, 1),
                word(0x42, 201, 1, 255),
                word(0x61, 247, 0, 0),
                HALT,
            ],
            [input, 0, 0],
            100,
            0,
        )?;
    }
    for target in [4u64, 7, 8, 11, 12, 16, 20] {
        for op in [0x46, 0x47, 0x48, 0x4a] {
            let jump = match op {
                0x46 => word(op, 247, 0, 2),
                0x47 => word(op, 1, 0, 0),
                0x48 => word(op, 1, 1, 0),
                _ => word(op, 0, 0, 2),
            };
            o.observe(&[jump, word(32, 201, 201, 1), HALT], [target, 1, 5], 20, 15)?;
        }
    }
    // A standalone JALS takes a signed 24-bit displacement and writes r1. Rust's
    // protected contract tables are active only for an admitted deployed entry.
    for offset in [-8_388_608i32, -2, -1, 0, 1, 2, 3, 8_388_607] {
        let call = 0x4b00_0000 | (offset as u32 & 0x00ff_ffff);
        for gas in [0, 1, 2, 3, 8, 100] {
            for limit in [1, 2, 5] {
                o.observe(&[call, HALT, word(0x48, 0, 1, 0)], [31, 9, 7], gas, limit)?;
            }
        }
    }
    // A backward call from a nonzero PC overwrites the incoming link.
    o.observe(
        &[word(0x4a, 0, 0, 2), HALT, 0x4bff_ffff],
        [91, 9, 7],
        100,
        8,
    )?;
    // Cycle exhaustion, missing HALT, unsigned register targets and arithmetic trap precedence.
    for gas in [0, 1, 2, 3, 5, 9, 32] {
        for limit in [1, 2, 3] {
            o.observe(
                &[word(41, 201, 1, 2), word(42, 247, 201, 1), HALT],
                [31, 6, 0],
                gas,
                limit,
            )?;
            o.observe(
                &[word(32, 1, 1, 1), word(0x4a, 255, 255, 255), HALT],
                [0, 0, 0],
                gas,
                limit,
            )?;
            o.observe(&[word(20, 201, 1, 2), HALT], [3, 0, 0], gas, limit)?;
        }
    }
    // A conditional branch landing on the cycle limit: the bound stops the
    // fetch of the branch itself, of the instruction after a fall-through
    // and of the target of a taken branch, forward and backward.
    for op in 0x40..=0x45 {
        for (a, b) in [(1u64, 1u64), (1, 2), (u64::MAX, 0)] {
            for limit in [1, 2, 3, 4] {
                for gas in [1, 2, 100] {
                    o.observe(
                        &[word(32, 201, 201, 1), word(op, 1, 2, 2), word(32, 201, 201, 1), HALT],
                        [a, b, 0],
                        gas,
                        limit,
                    )?;
                }
                // Backward: a taken branch loops to the first word.
                o.observe(&[word(32, 201, 201, 1), word(op, 1, 2, 0xff), HALT], [a, b, 0], 100, limit)?;
            }
        }
    }
    for code in [
        vec![word(32, 201, 1, 1)],
        vec![word(0x46, 1, 255, 255), HALT],
    ] {
        o.observe(&code, [1, 0, 0], 20, 10)?;
    }
    o.output.flush()?;
    eprintln!("{}", o.cases);
    Ok(())
}
