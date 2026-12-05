//! Observe the public state of the pinned IVM, including every completed debit and memory write.
use ivm::{
    IVM, IvmEngine, IvmProfileId, Memory, ProgramMetadata, VMError, VmTrap,
    syscall_metering::{SyscallCompletion, SyscallMeteringPhase},
};
use std::io::{self, Read};

fn run(packet: &[u8]) {
    let mut words = packet[..88]
        .chunks_exact(8)
        .map(|x| u64::from_le_bytes(x.try_into().unwrap()));
    let [op, gas, r10, r11, r12, r13, r14, r15, reserved, heap, used] =
        std::array::from_fn(|_| words.next().unwrap());
    let data = &packet[88..];
    let number = 0x10100 + u32::try_from(op).unwrap();
    let wide = 0x62000000 | number;
    let narrow = 0x60000000 | number;
    let mut image = ProgramMetadata::default().encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
    for instruction in [wide, 0x49000000] {
        image.extend(instruction.to_le_bytes());
    }
    let mut vm = IVM::new(100);
    vm.set_gas_limit(gas);
    vm.memory.set_heap_max_limit(832).unwrap();
    vm.memory.set_heap_limit(heap).unwrap();
    vm.load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
        .unwrap();
    let mut input = vec![0; reserved as usize];
    input[..640].copy_from_slice(data);
    if input.len() == 65536 {
        input[65529..].copy_from_slice(&data[..7]);
    }
    vm.alloc_input_tlv(&input).unwrap();
    if used > 0 {
        let addr = vm.alloc_heap(used).unwrap();
        vm.store_bytes(addr, &data[..used as usize]).unwrap();
    }
    for (i, v) in [r10, r11, r12, r13, r14, r15].into_iter().enumerate() {
        vm.set_register(10 + i, v);
    }
    vm.set_register(247, 0x123456789abcdef);
    let regs: [_; 256] = std::array::from_fn(|i| vm.register(i));
    let memory = |vm: &IVM| {
        let mut bytes = vec![0; 848 + heap as usize];
        vm.load_bytes(Memory::INPUT_START, &mut bytes[..832])
            .unwrap();
        vm.load_bytes(Memory::INPUT_START + 65520, &mut bytes[832..848])
            .unwrap();
        if heap > 0 {
            vm.load_bytes(Memory::HEAP_START, &mut bytes[848..])
                .unwrap();
        }
        bytes
    };
    let before = memory(&vm);
    let status = match vm.run() {
        Ok(()) => 0,
        Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
        Err(VMError::Trap(VmTrap::OutOfMemory)) => 2,
        Err(VMError::Trap(VmTrap::SyscallOutOfGas { syscall, phase })) => {
            assert_eq!(syscall, number);
            10 + u64::from(phase)
        }
        Err(VMError::Trap(VmTrap::PointerAbiFault(f))) => 30 + f.tag(),
        Err(VMError::Trap(VmTrap::NumericFault(f))) => 50 + f.tag(),
        other => panic!("{number:x}: {other:?}"),
    };
    for (i, v) in regs
        .into_iter()
        .enumerate()
        .filter(|(i, _)| ![10, 11].contains(i))
    {
        assert_eq!(vm.register(i), v);
    }
    let input_used = vm.alloc_input_tlv(&[]).unwrap() - Memory::INPUT_START;
    let heap_used = vm.alloc_heap(0).unwrap() - Memory::HEAP_START;
    print!(
        "{status} {} {} {} {} {} {} {} {input_used} {heap_used}",
        vm.remaining_gas(),
        vm.pc(),
        vm.get_cycle_count(),
        vm.register(10),
        vm.register(11),
        IvmEngine::Baseline.syscall_number(narrow).unwrap(),
        IvmEngine::Baseline.syscall_number(wide).unwrap()
    );
    if let Some(s) = vm.last_staged_syscall_context() {
        let completion = match s.completion().unwrap() {
            SyscallCompletion::Success => 1,
            SyscallCompletion::RecoverableFailure => 2,
            SyscallCompletion::Trap => 3,
        };
        print!(" {} {completion}", s.syscall());
        for phase in SyscallMeteringPhase::ALL {
            print!(" {}", s.phase_charge(phase));
        }
    } else {
        print!(" 0 0 0 0 0 0 0 0 0 0 0");
    }
    for (i, (a, b)) in before.into_iter().zip(memory(&vm)).enumerate() {
        if a != b {
            print!(" {i} {b}");
        }
    }
    println!();
}
fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let count = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    assert_eq!(bytes.len(), 8 + count as usize * 728);
    for packet in bytes[8..].chunks_exact(728) {
        run(packet);
    }
}
