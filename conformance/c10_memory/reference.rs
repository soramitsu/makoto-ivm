//! Record public C10 memory observations with the pinned stock Rust interpreter.
use ivm::{IVM, IvmProfileId, Memory, Perm, ProgramMetadata, VMError, VmTrap, encoding::wide};
use std::io::{self, Write};

const HEAP: u64 = Memory::HEAP_START;
const INPUT: u64 = Memory::INPUT_START;
const OUTPUT: u64 = Memory::OUTPUT_START;
const STACK: u64 = Memory::STACK_START;

fn load(dest: u8, base: u8, offset: i16) -> u32 {
    wide::encode_load(0x30, dest, base, offset)
}

fn store(base: u8, value: u8, offset: i16) -> u32 {
    wide::encode_store(0x31, base, value, offset)
}

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    let mut count = 0;
    let mut traps = 0;
    let mut run = |code: &[u32], base: u64, heap: u64, initial: u64, gas: u64| -> io::Result<()> {
        let mut image = ProgramMetadata {
            abi_version: 1,
            max_cycles: 0,
            ..ProgramMetadata::default()
        }
        .encode();
        assert_eq!(image.len(), 48);
        for word in code.iter().copied().chain([wide::encode_halt()]) {
            image.extend(word.to_le_bytes());
        }
        let mut vm = IVM::new(initial);
        vm.load_program_for_profile(&image, IvmProfileId::C10_ABI_V1)
            .unwrap();
        vm.memory.set_heap_limit(heap).unwrap();
        vm.preload_input(0, &[0xa5; 8]).unwrap();
        vm.preload_input(Memory::INPUT_SIZE - 8, &[0x3c; 8])
            .unwrap();
        vm.set_register(1, base);
        vm.set_register(2, 0x89ab_cdef_0123_4567);
        vm.set_gas_limit(gas);
        let (status, address) = match vm.run() {
            Ok(()) => (0, 0),
            Err(VMError::Trap(VmTrap::OutOfGas)) => (4, 0),
            Err(VMError::Trap(VmTrap::PrivacyViolation)) => (15, 0),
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
            other => panic!("unexpected result {other:?} for base {base:x}, code {code:x?}"),
        };
        if status != 0 {
            traps += 1;
        }
        for field in [image.len() as u64, base, heap, initial, gas] {
            out.write_all(&field.to_le_bytes())?;
        }
        out.write_all(&image)?;
        for field in [
            status,
            address,
            vm.pc(),
            vm.remaining_gas(),
            vm.get_cycle_count(),
            vm.output_used_len(),
            vm.memory.stack_top(),
        ]
        .into_iter()
        .chain((0..32).map(|index| vm.register(index)))
        {
            out.write_all(&field.to_le_bytes())?;
        }
        for address in [
            HEAP,
            HEAP + 8,
            INPUT,
            OUTPUT,
            OUTPUT + 8,
            OUTPUT + 16,
            OUTPUT + Memory::OUTPUT_SIZE - 8,
            STACK,
            vm.memory.stack_top() - 8,
            base & !7,
        ] {
            let probe = vm.memory.load_u64(address);
            out.write_all(&u64::from(probe.is_ok()).to_le_bytes())?;
            out.write_all(&probe.unwrap_or_default().to_le_bytes())?;
        }
        count += 1;
        Ok(())
    };

    let read = load(3, 1, 0);
    let write = store(1, 2, 0);
    for base in [
        0,
        8,
        HEAP - 8,
        HEAP,
        HEAP + 1,
        HEAP + 8,
        HEAP + 16,
        INPUT - 8,
        INPUT,
        OUTPUT - 8,
        OUTPUT,
        OUTPUT + Memory::OUTPUT_SIZE - 8,
        OUTPUT + Memory::OUTPUT_SIZE,
        STACK - 8,
        STACK,
        STACK + Memory::MIN_STACK_SIZE,
        0x1_0010_0000,
        0x1_0020_0001,
        u64::MAX - 7,
        u64::MAX,
    ] {
        run(&[read], base, 16, 10, 10)?;
        run(&[write, read], base, 16, 10, 10)?;
    }
    for heap in [0, 7, 8, 9, 15, Memory::HEAP_SIZE] {
        run(&[write, load(3, 1, 8)], HEAP, heap, 10, 10)?;
        run(&[write, read], INPUT - 8, heap, 10, 10)?;
    }
    for initial in [0, 16384, 16385, 20003, 1048575, 1048576, u64::MAX] {
        run(&[store(31, 2, -8), load(3, 31, -8)], 0, 8, initial, 6)?;
        run(&[load(31, 31, 0)], 0, 8, initial, 6)?;
    }
    for gas in [0, 2, 3, 5, 6, 7] {
        run(&[write, read], HEAP, 8, 10, gas)?;
        run(&[write], 1, 8, 10, gas)?;
    }
    run(&[store(1, 2, 16), write], OUTPUT, 0, 10, 9)?;
    run(&[write, write], OUTPUT, 0, 10, 9)?;
    run(&[write, store(1, 1, 8), load(1, 1, 8)], OUTPUT, 0, 10, 9)?;
    run(&[write, load(1, 1, 0)], HEAP, 16, 10, 6)?;
    run(&[write, store(1, 0, 0), load(0, 1, 0)], HEAP, 16, 10, 9)?;
    run(&[load(0, 1, 0)], INPUT, 0, 10, 3)?;
    run(&[load(0, 1, 0)], 1, 0, 10, 3)?;
    run(&[load(31, 0, 0)], 1, 0, 10, 3)?;
    run(&[load(30, 0, 8), read, write], HEAP, 8, 10, 9)?;
    run(&[load(3, 1, 1)], u64::MAX, 0, 10, 3)?;
    run(&[store(1, 2, -1)], 0, 0, 10, 3)?;
    for offset in [-8192i16, -1, 1, 8191] {
        let base = HEAP.wrapping_sub_signed(i64::from(offset));
        run(&[store(1, 2, offset), load(3, 1, offset)], base, 8, 10, 6)?;
    }
    out.flush()?;
    eprintln!("{count} C10 memory cases, {traps} traps");
    Ok(())
}
