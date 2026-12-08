//! Observe the original CoreHost and default-host dispatcher executing the same program.
use ivm::{
    CoreHost, IVM, IvmProfileId, Memory, ProgramMetadata, VMError, VmTrap,
    syscall_metering::{SyscallCompletion, SyscallMeteringPhase as Phase},
};
use std::io::{self, Read, Write};

fn word(input: &mut impl Read) -> u64 {
    let mut raw = [0; 8];
    input.read_exact(&mut raw).unwrap();
    u64::from_le_bytes(raw)
}
fn original(number: u32, literal: &[u8]) -> Vec<u8> {
    ivm::numeric_tlv::decode_int_bytes(literal).unwrap();
    let mut image = ProgramMetadata::default().encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
    let padding = (4 - (24 + literal.len()) % 4) % 4;
    image.extend(b"LTLB");
    for field in [1, padding, literal.len()] {
        image.extend((field as u32).to_le_bytes());
    }
    image.extend(24u64.to_le_bytes());
    image.extend(literal);
    image.resize(image.len() + padding, 0);
    for instruction in [0x62000000 | number, 0x49000000] {
        image.extend(instruction.to_le_bytes());
    }
    image
}
fn run(
    core: bool,
    number: u32,
    gas: u64,
    registers: [u64; 5],
    memory: &[u8],
    image: &[u8],
) -> Vec<u64> {
    let mut vm = IVM::new(100);
    if core {
        vm.set_host(CoreHost::new());
    }
    vm.set_gas_limit(gas);
    vm.load_program_for_profile(image, IvmProfileId::BASELINE_ABI_V1)
        .unwrap();
    vm.alloc_input_tlv(memory).unwrap();
    vm.memory.set_heap_limit(320).unwrap();
    let heap = vm.alloc_heap(320).unwrap();
    vm.memory.store_bytes(heap, memory).unwrap();
    for (r, v) in registers.into_iter().enumerate() {
        vm.set_register(10 + r, v);
    }
    let result = match vm.run() {
        Ok(()) => 0,
        Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
        Err(VMError::Trap(VmTrap::SyscallOutOfGas { syscall, phase })) => {
            assert_eq!(syscall, number);
            10 + phase as u64
        }
        Err(VMError::Trap(VmTrap::NumericFault(f))) => 100 + f.tag(),
        Err(VMError::Trap(VmTrap::PointerAbiFault(f))) => 200 + f.tag(),
        other => panic!("{other:?}"),
    };
    let mut output = vec![
        result,
        vm.pc(),
        vm.remaining_gas(),
        vm.get_cycle_count(),
        vm.register(10),
        vm.register(11),
    ];
    if let Some(s) = vm.last_staged_syscall_context() {
        output.push(match s.completion() {
            Some(SyscallCompletion::Success) => 1,
            Some(SyscallCompletion::RecoverableFailure) => 2,
            Some(SyscallCompletion::Trap) => 3,
            None => 0,
        });
        output.push(u64::from(s.syscall()));
        output.extend(Phase::ALL.map(|p| s.phase_charge(p)));
    } else {
        output.extend([0; 11]);
    }
    let mut read = vec![0; memory.len()];
    vm.load_bytes(Memory::INPUT_START, &mut read).unwrap();
    assert_eq!(read, memory);
    assert_eq!(
        vm.alloc_input_tlv(&[]).unwrap() - Memory::INPUT_START,
        ((memory.len() + 7) & !7) as u64
    );
    output
}
fn main() {
    let mut input = io::stdin().lock();
    if let Some(number) = std::env::args().nth(1) {
        let mut literal = vec![];
        input.read_to_end(&mut literal).unwrap();
        io::stdout()
            .write_all(&original(number.parse().unwrap(), &literal))
            .unwrap();
        return;
    }
    for _ in 0..word(&mut input) {
        let number = word(&mut input) as u32;
        let gas = word(&mut input);
        let registers = std::array::from_fn(|_| word(&mut input));
        let mut bytes = vec![0; word(&mut input) as usize];
        input.read_exact(&mut bytes).unwrap();
        let mut image = vec![0; word(&mut input) as usize];
        input.read_exact(&mut image).unwrap();
        let reference = run(true, number, gas, registers, &bytes, &image);
        assert_eq!(
            reference,
            run(false, number, gas, registers, &bytes, &image)
        );
        println!(
            "{}",
            reference
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
}
