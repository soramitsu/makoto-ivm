//! Compare generic chain ID reads across admission, funding, input and spill boundaries.
use ivm::{IVM, IvmProfileId, Memory, ProgramMetadata, VMError, VmTrap, host::DefaultHost};

fn main() {
    let mut image = ProgramMetadata::default().encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
    for word in [0x62010020u32, 0x49000000] {
        image.extend(word.to_le_bytes());
    }
    let labels: [&[u8]; 4] = [b"", b"x", b"SORA.Dev_0:4", &[b'Z'; 128]];
    for label in labels {
        for (input, heap) in [(0, 192), (5, 192), (65_536, 192), (65_536, 0)] {
            for gas in [0, 16, 23 + label.len() as u64, 24 + label.len() as u64, 200] {
                let mut vm = IVM::new(100);
                let mut host = DefaultHost::new();
                if !label.is_empty() {
                    host.set_chain_id_bytes(label.to_vec());
                }
                vm.set_host(host);
                vm.set_gas_limit(gas);
                vm.memory.set_heap_max_limit(256).unwrap();
                vm.memory.set_heap_limit(heap).unwrap();
                vm.load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
                    .unwrap();
                vm.set_register(10, 0xa9);
                vm.alloc_input_tlv(&vec![0u8; input]).unwrap();
                let status = match vm.run() {
                    Ok(()) => 0,
                    Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
                    Err(VMError::Trap(VmTrap::OutOfMemory)) => 2,
                    other => panic!("{other:?}"),
                };
                let used_heap = vm.alloc_heap(0).unwrap() - Memory::HEAP_START;
                let used_input = vm.alloc_input_tlv(&[]).unwrap() - Memory::INPUT_START;
                print!(
                    "{status} {} {} {} {} {used_heap} {used_input}",
                    vm.pc(),
                    vm.remaining_gas(),
                    vm.get_cycle_count(),
                    vm.register(10)
                );
                for (addr, n) in [
                    (Memory::INPUT_START, 192),
                    (Memory::HEAP_START, heap as usize),
                ] {
                    let mut original = vec![0u8; n];
                    if n > 0 {
                        vm.load_bytes(addr, &mut original).unwrap();
                    }
                    for b in original {
                        print!(" {b}");
                    }
                }
                println!();
            }
        }
    }
}
