//! Execute standalone baseline loads and stores through the selected stock Rust IVM.
use ivm::{IVM, IvmProfileId, Memory, Perm, ProgramMetadata, VMError, VmTrap};
use std::io::{self, Write};

const HALT: u32 = 0x4900_0000;
const LOW: u64 = 0x89ab_cdef_0123_4567;
const HIGH: u64 = 0xfedc_ba98_7654_3210;
const HEAP: u64 = Memory::HEAP_START;
const INPUT: u64 = Memory::INPUT_START;
const OUTPUT: u64 = Memory::OUTPUT_START;
const STACK: u64 = Memory::STACK_START;
fn w(op: u8, d: u8, s: u8, t: u8) -> u32 {
    u32::from_be_bytes([op, d, s, t])
}

struct Oracle<W> {
    out: W,
    cases: usize,
}
impl<W: Write> Oracle<W> {
    fn observe(
        &mut self,
        code: &[u32],
        base: u64,
        vector: bool,
        gas: u64,
        limit: u64,
        heap: u64,
        initial_gas: u64,
    ) -> io::Result<()> {
        let mut vm = IVM::new(initial_gas);
        let metadata = ProgramMetadata {
            mode: if vector { 2 } else { 0 },
            ..ProgramMetadata::default()
        };
        let mut image = metadata.encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
        for &word in code {
            image.extend(word.to_le_bytes());
        }
        vm.load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
            .unwrap();
        vm.memory.set_heap_limit(heap).unwrap();
        vm.preload_input(0, &[0xa5; 16]).unwrap();
        vm.preload_input(Memory::INPUT_SIZE - 8, &[0x3c; 8])
            .unwrap();
        for (reg, value) in [
            (1, base),
            (2, LOW),
            (201, HIGH),
            (247, 0xaabbccdd),
            (255, 0xbabecafe),
        ] {
            vm.set_register(reg, value);
        }
        vm.set_gas_limit(gas);
        vm.set_max_cycles(limit);
        let (status, address) = match vm.run() {
            Ok(()) => (0, 0),
            Err(VMError::Trap(VmTrap::ExceededMaxCycles)) => (3, 0),
            Err(VMError::Trap(VmTrap::OutOfGas)) => (4, 0),
            Err(VMError::Trap(VmTrap::PrivacyViolation)) => (15, 0),
            Err(VMError::Trap(VmTrap::VectorExtensionDisabled)) => (11, 0),
            Err(VMError::Trap(VmTrap::MisalignedAccess { addr })) => (12, u64::from(addr)),
            Err(VMError::Trap(VmTrap::MemoryAccessViolation { addr, perm }))
                if perm == Perm::READ =>
            {
                (13, u64::from(addr))
            }
            Err(VMError::Trap(VmTrap::MemoryAccessViolation { addr, perm }))
                if perm == Perm::WRITE =>
            {
                (14, u64::from(addr))
            }
            other => panic!("unexpected stock outcome {other:?} for {code:x?}"),
        };
        let mut fields = vec![
            code.len() as u64,
            base,
            u64::from(vector),
            gas,
            limit,
            heap,
            initial_gas,
        ];
        fields.extend(code.iter().copied().map(u64::from));
        fields.extend([
            status,
            address,
            vm.pc(),
            vm.remaining_gas(),
            vm.get_cycle_count(),
            vm.output_used_len(),
        ]);
        fields.extend([0, 1, 2, 31, 201, 247, 255].map(|i| vm.register(i)));
        let aligned = base & !7;
        for addr in [
            0,
            HEAP,
            HEAP + 8,
            INPUT,
            OUTPUT,
            OUTPUT + 8,
            OUTPUT + 16,
            OUTPUT + 24,
            STACK,
            aligned,
            aligned.wrapping_add(8),
        ] {
            match vm.memory.load_u64(addr) {
                Ok(value) => fields.extend([1, value]),
                Err(_) => fields.extend([0, 0]),
            }
        }
        for f in fields {
            self.out.write_all(&f.to_le_bytes())?;
        }
        self.cases += 1;
        Ok(())
    }
}
fn main() -> io::Result<()> {
    let mut o = Oracle {
        out: io::stdout().lock(),
        cases: 0,
    };
    let top = STACK + 65536;
    for address in [
        0,
        7,
        8,
        16,
        HEAP - 8,
        HEAP,
        HEAP + 16,
        HEAP + 56,
        HEAP + 64,
        INPUT - 8,
        INPUT,
        INPUT + 65528,
        OUTPUT,
        OUTPUT + 32760,
        OUTPUT + 32768,
        STACK - 16,
        STACK,
        top - 16,
        top - 8,
        top,
        0x10030_0000_u64,
        u64::MAX - 15,
        u64::MAX - 7,
        u64::MAX,
    ] {
        for (op, d, s, t) in [
            (48, 247, 1, 0),
            (49, 1, 2, 0),
            (50, 247, 1, 255),
            (51, 1, 2, 201),
        ] {
            o.observe(
                &[w(op, d, s, t), HALT, HALT, HALT],
                address,
                true,
                100,
                0,
                64,
                100,
            )?;
        }
    }
    for addr in [HEAP, HEAP + 1, u64::MAX] {
        for op in 48..=51 {
            for gas in [0, 2, 3, 4, 5, 6] {
                let (d, s, t) = match op {
                    48 => (247, 1, 0),
                    49 => (1, 2, 0),
                    50 => (247, 1, 255),
                    _ => (1, 2, 201),
                };
                o.observe(&[w(op, d, s, t), HALT], addr, false, gas, 0, 64, 100)?;
            }
        }
    }
    for (base, offset) in [
        (HEAP + 128, 128),
        (HEAP - 127, 127),
        (u64::MAX, 1),
        (u64::MAX - 7, 8),
        (0, 248),
    ] {
        o.observe(&[w(48, 247, 1, offset), HALT], base, false, 100, 0, 64, 100)?;
        o.observe(&[w(49, 1, 2, offset), HALT], base, false, 100, 0, 64, 100)?;
    }
    // Successful store/load, overlapping destinations, r0, and indivisible cross-end writes.
    for addr in [HEAP, OUTPUT + 16, STACK, INPUT] {
        for (lo, hi) in [(247, 255), (1, 1), (0, 201), (2, 0)] {
            o.observe(
                &[w(51, 1, 2, 201), w(50, lo, 1, hi), HALT],
                addr,
                true,
                100,
                0,
                64,
                100,
            )?;
        }
    }
    for op in [49, 51] {
        let put = w(op, 1, 2, if op == 49 { 0 } else { 201 });
        for gas in [3, 5, 6, 8, 10, 20] {
            o.observe(
                &[put, w(32, 1, 1, 248), w(49, 1, 201, 0), HALT],
                OUTPUT + 16,
                true,
                gas,
                0,
                64,
                100,
            )?;
        }
        o.observe(&[put, w(48, 247, 1, 0), HALT], HEAP, true, 100, 1, 64, 100)?;
    }
    for h in [0, 7, 8, 15, 16, 63] {
        o.observe(&[w(51, 1, 2, 201), HALT], HEAP, true, 100, 0, h, 100)?;
    }
    for (capacity, initial_gas, address) in [
        (1048576, 100, INPUT - 16),
        (64, 20003, STACK + 80000 - 16),
        (64, 1048576, STACK + 4194304 - 16),
        (64, u64::MAX, STACK + 4194304),
    ] {
        o.observe(
            &[w(51, 1, 2, 201), w(50, 247, 1, 255), HALT],
            address,
            true,
            100,
            0,
            capacity,
            initial_gas,
        )?;
    }
    o.out.flush()?;
    eprintln!("{}", o.cases);
    Ok(())
}
