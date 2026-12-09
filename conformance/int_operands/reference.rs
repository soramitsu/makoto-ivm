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
    reserve: usize,
    heap_limit: u64,
) -> Vec<u64> {
    let mut vm = IVM::new(100);
    if core {
        vm.set_host(CoreHost::new());
    }
    vm.set_gas_limit(gas);
    vm.load_program_for_profile(image, IvmProfileId::BASELINE_ABI_V1)
        .unwrap();
    let mut initial = memory.to_vec();
    initial.resize(reserve, 0);
    vm.alloc_input_tlv(&initial).unwrap();
    vm.memory.set_heap_max_limit(heap_limit).unwrap();
    vm.memory.set_heap_limit(heap_limit).unwrap();
    let heap = vm
        .alloc_heap(if memory.len() > 320 { 352 } else { 320 })
        .unwrap();
    vm.memory.store_bytes(heap, memory).unwrap();
    for (r, v) in registers.into_iter().enumerate() {
        vm.set_register(10 + r, v);
    }
    let result = match vm.run() {
        Ok(()) => 0,
        Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
        Err(VMError::Trap(VmTrap::OutOfMemory)) => 2,
        Err(VMError::Trap(VmTrap::NoritoInvalid)) => 3,
        Err(VMError::Trap(VmTrap::DecodeError)) => 4,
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
    vm.load_bytes(heap, &mut read).unwrap();
    assert_eq!(read, memory);
    output.push(vm.alloc_input_tlv(&[]).unwrap() - Memory::INPUT_START);
    output.push(vm.alloc_heap(0).unwrap() - heap);
    let codec = (0x5c..=0x5e).contains(&number);
    if ((0x10104..=0x10109).contains(&number) || (0x10110..=0x1011a).contains(&number))
        && output[6] == 1
        || (codec && vm.register(10) != registers[0] && vm.register(10) != 0)
    {
        let ptr = vm.register(10);
        let mut header = [0; 7];
        vm.load_bytes(ptr, &mut header).unwrap();
        let length = u32::from_be_bytes(header[3..].try_into().unwrap()) as usize;
        assert!(length <= 600);
        let mut encoded = vec![0; 39 + length];
        vm.load_bytes(ptr, &mut encoded).unwrap();
        if !codec {
            ivm::numeric_tlv::decode_int_bytes(&encoded).unwrap();
        }
        output.extend(encoded.into_iter().map(u64::from));
    }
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
        let reserve = word(&mut input) as usize;
        let heap_limit = word(&mut input);
        input.read_exact(&mut bytes).unwrap();
        let mut image = vec![0; word(&mut input) as usize];
        input.read_exact(&mut image).unwrap();
        let reference = run(
            true, number, gas, registers, &bytes, &image, reserve, heap_limit,
        );
        // NAME_DECODE belongs to CoreHost. The generic DefaultHost implements the transport pair.
        if number != 0x5c {
            assert_eq!(
                reference,
                run(
                    false, number, gas, registers, &bytes, &image, reserve, heap_limit
                )
            );
        }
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
