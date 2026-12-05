//! Observe actual IVM register, allocation and stage boundaries for the scalar Int constructors.
use ivm::{
    IVM, IvmProfileId, Memory, ProgramMetadata, VMError, VmTrap,
    syscall_metering::SyscallMeteringPhase as Phase,
};
use std::io::{self, Read};
fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut words = bytes
        .chunks_exact(8)
        .map(|w| u64::from_le_bytes(w.try_into().unwrap()));
    let count = words.next().unwrap();
    for _ in 0..count {
        let [op, value, gas, reserved, heap] = std::array::from_fn(|_| words.next().unwrap());
        let number = 0x010100 + u32::try_from(op).unwrap();
        let mut image =
            ProgramMetadata::default().encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
        for word in [0x62000000 | number, 0x49000000] {
            image.extend(word.to_le_bytes());
        }
        let mut vm = IVM::new(100);
        vm.set_gas_limit(gas);
        vm.memory.set_heap_max_limit(256).unwrap();
        vm.memory.set_heap_limit(heap).unwrap();
        vm.load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
            .unwrap();
        vm.set_register(10, value);
        vm.set_register(11, 0x5555);
        vm.alloc_input_tlv(&vec![0; reserved as usize]).unwrap();
        let status = match vm.run() {
            Ok(()) => 0,
            Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
            Err(VMError::Trap(VmTrap::OutOfMemory)) => 2,
            Err(VMError::Trap(VmTrap::SyscallOutOfGas { syscall, phase })) => {
                assert_eq!(syscall, number);
                10 + u64::from(phase)
            }
            other => panic!("{other:?}"),
        };
        let heap_used = vm.alloc_heap(0).unwrap() - Memory::HEAP_START;
        let input_used = vm.alloc_input_tlv(&[]).unwrap() - Memory::INPUT_START;
        print!(
            "{status} {} {} {} {} {} {heap_used} {input_used}",
            vm.pc(),
            vm.remaining_gas(),
            vm.get_cycle_count(),
            vm.register(10),
            vm.register(11)
        );
        if let Some(s) = vm.last_staged_syscall_context() {
            print!(
                " {} {} {} {}",
                s.syscall(),
                s.phase_charge(Phase::Entry),
                s.phase_charge(Phase::Arithmetic),
                s.phase_charge(Phase::OutputSerialization)
            );
        } else {
            print!(" 0 0 0 0");
        }
        for (base, n) in [
            (Memory::INPUT_START, 112),
            (Memory::HEAP_START, heap as usize),
        ] {
            let mut b = vec![0; n];
            if n > 0 {
                vm.load_bytes(base, &mut b).unwrap();
            }
            for x in b {
                print!(" {x}");
            }
        }
        println!();
    }
    assert!(words.next().is_none());
}
