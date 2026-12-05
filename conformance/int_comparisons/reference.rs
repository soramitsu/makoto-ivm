//! Observe the six stock signed Int comparisons, including precise staged gas and pointer errors.
use ivm::{
    IVM, IvmProfileId, ProgramMetadata, VMError, VmTrap,
    syscall_metering::{SyscallCompletion, SyscallMeteringPhase as Phase},
};
use std::io::{self, Read};
fn word(bytes: &mut &[u8]) -> u64 {
    let (value, rest) = bytes.split_at(8);
    *bytes = rest;
    u64::from_le_bytes(value.try_into().unwrap())
}
fn main() {
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf).unwrap();
    let mut inputs = buf.as_slice();
    let count = word(&mut inputs);
    for _ in 0..count {
        let [op, gas, lhs, rhs, heap, r12, r13, mode] = std::array::from_fn(|_| word(&mut inputs));
        let (memory, rest) = inputs.split_at(320);
        inputs = rest;
        let number = 0x010100 + u32::try_from(op).unwrap();
        let mut image =
            ProgramMetadata::default().encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
        for instruction in [0x62000000 | number, 0x49000000] {
            image.extend(instruction.to_le_bytes());
        }
        let mut vm = IVM::new(100);
        vm.set_gas_limit(gas);
        vm.load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
            .unwrap();
        let mut input = vec![0u8; 65536];
        input[..320].copy_from_slice(memory);
        input[65529..].copy_from_slice(&memory[..7]);
        vm.alloc_input_tlv(&input).unwrap();
        assert!(heap <= memory.len() as u64);
        if heap > 0 {
            let start = vm.alloc_heap(heap).unwrap();
            vm.store_bytes(start, &memory[..heap as usize]).unwrap();
        }
        vm.set_register(10, lhs);
        vm.set_register(11, rhs);
        vm.set_register(12, r12);
        vm.set_register(13, r13);
        vm.set_register(14, mode);
        let status = match vm.run() {
            Ok(()) => 0,
            Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
            Err(VMError::Trap(VmTrap::SyscallOutOfGas { syscall, phase })) => {
                assert_eq!(syscall, number);
                10 + u64::from(phase)
            }
            Err(VMError::Trap(VmTrap::PointerAbiFault(f))) => 30 + f.tag(),
            Err(VMError::Trap(VmTrap::NumericFault(f))) => 50 + f.tag(),
            r => panic!("{r:?}"),
        };
        let mut mem = [0u8; 320];
        vm.load_bytes(0x200000, &mut mem).unwrap();
        assert_eq!(&mem, memory);
        if heap > 0 {
            let resident = &mut mem[..heap as usize];
            vm.load_bytes(0x100000, resident).unwrap();
            assert_eq!(resident, &memory[..heap as usize]);
        }
        print!(
            "{status} {} {} {} {} {}",
            vm.pc(),
            vm.remaining_gas(),
            vm.get_cycle_count(),
            vm.register(10),
            vm.register(11)
        );
        if let Some(s) = vm.last_staged_syscall_context() {
            let completion = match s.completion().unwrap() {
                SyscallCompletion::Success => 1,
                SyscallCompletion::RecoverableFailure => 2,
                SyscallCompletion::Trap => 3,
            };
            print!(" {} {completion}", s.syscall());
            for phase in [
                Phase::Entry,
                Phase::PointerHeader,
                Phase::PointerEnvelope,
                Phase::PayloadHash,
                Phase::NoritoDecode,
                Phase::CanonicalValidation,
                Phase::Arithmetic,
            ] {
                print!(" {}", s.phase_charge(phase));
            }
        } else {
            print!(" 0 0 0 0 0 0 0 0 0");
        }
        assert_eq!(
            [vm.register(12), vm.register(13), vm.register(14)],
            [r12, r13, mode]
        );
        println!();
    }
    assert!(inputs.is_empty());
}
