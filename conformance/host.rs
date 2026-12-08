//! Capture ordinary baseline DefaultHost gas, allocation, and independently published output.
use ivm::host::DefaultHost;
use ivm::{IVM, IvmProfileId, Memory, ProgramMetadata, VMError, VmTrap};
use std::io::{self, Write};
const HALT: u32 = 0x4900_0000;
fn w(op: u8, d: u8, s: u8, t: u8) -> u32 {
    u32::from_be_bytes([op, d, s, t])
}

fn typed_call(word: u32) -> bool {
    matches!(word >> 24, 0x60 | 0x62) && matches!(word & 0xffffff, 0x77 | 0xe0)
}
fn preload_envelopes(vm: &mut IVM, variant: u64) {
    let mut envelope =
        ivm::pointer_abi::encode_tlv(ivm::pointer_abi::PointerType::Blob, b"Makoto").unwrap();
    match variant {
        1 => envelope[44] ^= 1,
        2 => envelope[1] = 12,
        3 => envelope[2] = 0,
        4 => envelope[3] = 0xff,
        _ => {}
    }
    vm.preload_input(3, &envelope).unwrap();
    vm.preload_input(Memory::INPUT_SIZE - 7, &envelope[..7])
        .unwrap();
    vm.store_bytes(Memory::HEAP_START, &envelope).unwrap();
}
struct Cases<W> {
    out: W,
    total: usize,
}
impl<W: Write> Cases<W> {
    fn run(
        &mut self,
        code: &[u32],
        arg: u64,
        base: u64,
        gas: u64,
        active: u64,
        ceiling: u64,
        cycles: u64,
    ) -> io::Result<()> {
        let mut vm = IVM::new(100);
        let mut artifact =
            ProgramMetadata::default().encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
        for op in code {
            artifact.extend(op.to_le_bytes());
        }
        vm.memory.set_heap_max_limit(ceiling).unwrap();
        vm.memory.set_heap_limit(active).unwrap();
        for (r, value) in [
            (1, base),
            (2, 0x8a10f080231104cdu64),
            (10, arg),
            (11, 0x1234_abcd_9876_4321),
            (201, 0x71b4c390d5fe01a9),
        ] {
            vm.set_register(r, value);
        }
        vm.set_gas_limit(gas);
        let execution = vm
            .load_program_for_profile(&artifact, IvmProfileId::BASELINE_ABI_V1)
            .and_then(|()| {
                if code.iter().any(|&op| typed_call(op)) {
                    preload_envelopes(&mut vm, base);
                }
                vm.set_max_cycles(cycles);
                vm.run()
            });
        let stop = match execution {
            Err(VMError::Trap(VmTrap::NoritoInvalid)) => 20,
            Err(VMError::Trap(VmTrap::GenericSyscallNotAllowed { .. })) => 17,
            Err(VMError::Trap(VmTrap::UnknownSyscall(_))) => 9,
            Ok(()) => 0,
            Err(VMError::Trap(VmTrap::OutOfGas)) => 4,
            Err(VMError::Trap(VmTrap::AssertionFailed)) => 21,
            Err(VMError::Trap(VmTrap::OutOfMemory)) => 10,
            Err(VMError::Trap(VmTrap::ExceededMaxCycles)) => 3,
            Err(VMError::Trap(VmTrap::MemoryAccessViolation { .. })) => 14,
            other => panic!("unexpected baseline host result {other:?} {code:x?}"),
        };
        let published = vm
            .host_mut_any()
            .unwrap()
            .downcast_mut::<DefaultHost>()
            .unwrap()
            .take_output();
        let allocated = vm.alloc_heap(0).unwrap() - Memory::HEAP_START;
        let mut fields = vec![code.len() as u64, arg, base, gas, active, ceiling, cycles];
        fields.extend(code.iter().map(|&x| u64::from(x)));
        fields.extend([
            stop,
            vm.pc(),
            vm.remaining_gas(),
            vm.get_cycle_count(),
            vm.register(1),
            vm.register(10),
            vm.register(11),
            vm.register(247),
            allocated,
            vm.memory.heap_limit(),
            vm.output_used_len(),
            published.len() as u64,
        ]);
        for value in fields {
            self.out.write_all(&value.to_le_bytes())?;
        }
        self.out.write_all(vm.read_output_used())?;
        self.out.write_all(&published)?;
        self.total += 1;
        Ok(())
    }
}
fn main() -> io::Result<()> {
    let mut c = Cases {
        out: io::stdout().lock(),
        total: 0,
    };
    let out = Memory::OUTPUT_START;
    // The following ADDI would change r247 if a terminal call fell through.
    for opcode in [0x60, 0x62] {
        for number in [1, 2] {
            for gas in [0, 4, 5, 20, 21, 22, 100] {
                for arg in [0, u64::MAX] {
                    c.run(
                        &[w(opcode, 0, 0, number), w(0x20, 247, 0, 9), HALT],
                        arg,
                        out,
                        gas,
                        0,
                        64,
                        0,
                    )?;
                }
            }
        }
    }
    // A standalone VM starts with zero-valued block sysvars. Preserve a
    // nonzero input in r10 so charging and failure can be distinguished.
    for call in [0x6000_00a8, 0x6200_00a8, 0x6201_0021, 0x6201_0022] {
        for gas in [0, 1, 5, 6, 20, 21, 22, 23, 24, 64] {
            c.run(&[call, HALT], u64::MAX, out, gas, 0, 64, 0)?;
        }
    }
    for op in [0x60, 0x62] {
        let alloc = w(op, 0, 0, 0xf0);
        let grow = w(op, 0, 0, 0xf5);
        let commit = w(op, 0, 0, 0xfe);
        for size in [
            0,
            1,
            7,
            8,
            9,
            63,
            64,
            65,
            4095,
            4096,
            4097,
            u64::MAX - 7,
            u64::MAX,
        ] {
            for gas in [0, 5, 6, 7, 21, 37, 1000, u64::MAX] {
                c.run(&[alloc, HALT], size, out, gas, 64, 96, 0)?;
                c.run(&[grow, HALT], size, out, gas, 64, 8192, 0)?;
            }
        }
        for size in [0, 1, 8, 9, 16, 24, 31, 32, 33] {
            c.run(
                &[alloc, w(1, 247, 10, 0), w(32, 10, 0, 9), alloc, HALT],
                size,
                out,
                100,
                32,
                64,
                0,
            )?;
            c.run(
                &[
                    grow,
                    w(32, 10, 0, 24),
                    alloc,
                    w(49, 10, 2, 16),
                    w(48, 247, 10, 16),
                    HALT,
                ],
                size,
                out,
                100,
                16,
                48,
                0,
            )?;
        }
        for gas in [
            0, 4, 5, 20, 21, 24, 40, 44, 45, 47, 48, 51, 52, 53, 70, 90, 1000,
        ] {
            c.run(&[commit, HALT], u64::MAX, out, gas, 0, 64, 0)?;
            c.run(
                &[w(49, 1, 2, 16), commit, HALT],
                u64::MAX,
                out,
                gas,
                0,
                64,
                0,
            )?;
            c.run(
                &[w(49, 1, 2, 0), commit, w(49, 1, 201, 8), commit, HALT],
                7,
                out,
                gas,
                0,
                64,
                0,
            )?;
        }
        c.run(
            &[w(49, 1, 2, 0), commit, w(49, 1, 201, 0), HALT],
            0,
            out,
            100,
            16,
            64,
            0,
        )?;
        for max in [1, 2, 3] {
            c.run(&[w(49, 1, 2, 16), commit, HALT], 0, out, 1000, 16, 64, max)?;
        }
        c.run(
            &[w(49, 1, 2, 0), commit, HALT],
            0,
            out + Memory::OUTPUT_SIZE - 8,
            65536,
            0,
            64,
            0,
        )?;
    }
    for op in [0x60, 0x62] {
        for call in [w(op, 0, 0, 0x77), w(op, 0, 0, 0xe0)] {
            for ptr in [
                0,
                1,
                Memory::HEAP_START,
                Memory::INPUT_START + 3,
                Memory::INPUT_START + Memory::INPUT_SIZE - 7,
                Memory::OUTPUT_START,
                Memory::STACK_START,
                u64::MAX,
            ] {
                for gas in [4, 5, 20, 21, 26, 27, 65, 66, 100] {
                    c.run(&[call, HALT], ptr, 0, gas, 64, 64, 0)?;
                }
            }
            for variant in 1..=4 {
                for gas in [5, 26, 27, 65, 66, 100] {
                    c.run(
                        &[call, HALT],
                        Memory::INPUT_START + 3,
                        variant,
                        gas,
                        64,
                        64,
                        0,
                    )?;
                }
            }
            for allocation in [0, 40, 41, 45, 48, 64] {
                c.run(
                    &[w(op, 0, 0, 0xf0), call, HALT],
                    allocation,
                    0,
                    100,
                    64,
                    64,
                    0,
                )?;
            }
        }
    }
    for forbidden in [0x60000050, 0x62000036, 0x62010031, 0x600000f2, 0x62ff_ffff] {
        // Both reachable and unreachable forbidden calls are rejected during artifact
        // preparation, before any earlier store or host publication can be installed.
        for separator in [w(0x20, 1, 1, 0), HALT] {
            c.run(
                &[
                    w(49, 1, 2, 0),
                    w(0x60, 0, 0, 0xfe),
                    separator,
                    forbidden,
                    HALT,
                ],
                8,
                out,
                100,
                16,
                32,
                0,
            )?;
        }
    }
    c.out.flush()?;
    eprintln!("{}", c.total);
    Ok(())
}
