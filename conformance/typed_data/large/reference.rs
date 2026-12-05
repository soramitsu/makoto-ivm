//! Append observable state for one large typed-getter packet.
use ivm::{CoreHost, IVM, IvmProfileId, Memory, ProgramMetadata, VMError, VmTrap};
use std::io::{self, Read, Write};

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--legacy") {
        let mut image =
            ProgramMetadata::default().encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
        image.extend(0x60010053_u32.to_le_bytes());
        image.extend(0x49000000_u32.to_le_bytes());
        let err = IVM::new(100)
            .load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
            .unwrap_err();
        assert!(matches!(err, VMError::Trap(VmTrap::UnknownSyscall(0x53))));
        println!("83");
        return;
    }
    let mut raw = Vec::new();
    io::stdin().read_to_end(&mut raw).unwrap();
    let [op, gas, heap_used, key, cursor] =
        std::array::from_fn(|i| u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap()));
    let heap = 1 << 20;
    let mut vm = IVM::new(100);
    vm.set_host(CoreHost::new());
    let mut image = ProgramMetadata::default().encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
    image.extend((op as u32).to_le_bytes());
    image.extend(0x49000000_u32.to_le_bytes());
    vm.load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
        .unwrap();
    vm.memory.set_heap_max_limit(heap).unwrap();
    vm.memory.set_heap_limit(heap).unwrap();
    let start = vm.alloc_heap(heap_used).unwrap();
    vm.store_bytes(start, &raw[40..40 + heap_used as usize])
        .unwrap();
    if cursor > 0 {
        vm.alloc_input_tlv(&vec![0; cursor as usize]).unwrap();
    }
    vm.preload_input(0, &raw[40 + heap_used as usize..])
        .unwrap();
    vm.set_register(10, start);
    vm.set_register(11, key);
    vm.set_register(12, op >> 32);
    vm.set_register(1, 0xcafe);
    vm.set_register(222, 0xbabe);
    vm.set_gas_limit(gas);
    let before: [u64; 256] = std::array::from_fn(|i| vm.register(i));
    let status = match vm.run() {
        Ok(()) => 0,
        Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
        Err(VMError::Trap(VmTrap::OutOfMemory)) => 2,
        Err(VMError::Trap(VmTrap::NoritoInvalid)) => 3,
        Err(VMError::Trap(VmTrap::DecodeError)) => 4,
        Err(VMError::Trap(VmTrap::UnknownSyscall(number))) => 10000 + u64::from(number),
        Err(VMError::Deferred(ivm::error::VmDeferral::SyscallGasQuoteExceeded {
            quoted,
            actual,
        })) => {
            assert_eq!(actual, 32);
            100 + quoted
        }
        other => panic!("{other:?}"),
    };
    for (i, v) in before.into_iter().enumerate() {
        if i != 10 && i != 11 {
            assert_eq!(vm.register(i), v);
        }
    }
    let input_cursor = vm.alloc_input_tlv(&[]).unwrap() - Memory::INPUT_START;
    let heap_cursor = vm.alloc_heap(0).unwrap() - Memory::HEAP_START;
    let mut out = io::BufWriter::new(io::stdout().lock());
    for word in [
        status,
        vm.pc(),
        vm.remaining_gas(),
        vm.get_cycle_count(),
        vm.register(10),
        vm.register(11),
        input_cursor,
        heap_cursor,
    ] {
        out.write_all(&word.to_le_bytes()).unwrap();
    }
    assert_eq!(vm.output_used_len(), 0);
    let mut bytes = vec![0; heap as usize];
    vm.load_bytes(Memory::HEAP_START, &mut bytes).unwrap();
    out.write_all(&bytes).unwrap();
    vm.load_bytes(Memory::INPUT_START, &mut bytes[..65536])
        .unwrap();
    out.write_all(&bytes[..65536]).unwrap();
}
