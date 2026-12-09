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
fn json(number: u32) -> bool {
    matches!(
        number,
        0x57 | 0x58 | 0x81 | 0x82 | 0x79 | 0x7a | 0x7b | 0x83 | 0x7c | 0x7d | 0x80 | 0x10160
            ..=0x10162 | 0x10166 | 0x10167 | 0x10050 | 0x10053 | 0x10026 | 0x1004e
    )
}
fn run(
    core: bool,
    number: u32,
    gas: u64,
    registers: [u64; 6],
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
    let split = reserve < memory.len();
    let (input_bytes, memory) = if split {
        memory.split_at(reserve)
    } else {
        (memory, memory)
    };
    let mut initial = input_bytes.to_vec();
    initial.resize(reserve, 0);
    vm.alloc_input_tlv(&initial).unwrap();
    vm.memory.set_heap_max_limit(heap_limit).unwrap();
    vm.memory.set_heap_limit(heap_limit).unwrap();
    let heap = vm
        .alloc_heap(if memory.len() > 640 {
            memory.len().next_multiple_of(8) as u64
        } else if memory.len() > 352 {
            640
        } else if memory.len() > 320 {
            352
        } else {
            320
        })
        .unwrap();
    vm.memory.store_bytes(heap, memory).unwrap();
    for (r, v) in registers.into_iter().enumerate() {
        vm.set_register(10 + r, v);
    }
    let before: [u64; 256] = std::array::from_fn(|r| vm.register(r));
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
    for (i, value) in before.into_iter().enumerate() {
        if i != 10 && i != 11 {
            assert_eq!(vm.register(i), value);
        }
    }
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
    let mut read = vec![0; input_bytes.len()];
    vm.load_bytes(Memory::INPUT_START, &mut read).unwrap();
    assert_eq!(read, input_bytes);
    read.resize(memory.len(), 0);
    vm.load_bytes(heap, &mut read).unwrap();
    assert_eq!(read, memory);
    let input_end = vm.alloc_input_tlv(&[]).unwrap() - Memory::INPUT_START;
    let heap_end = vm.alloc_heap(0).unwrap() - heap;
    output.extend([input_end, heap_end]);
    let codec = json(number) || (0x5c..=0x5e).contains(&number);
    if ((0x10104..=0x10109).contains(&number)
        || (0x10110..=0x1011a).contains(&number)
        || (0x10120..=0x10126).contains(&number)
        || (0x1012d..=0x10130).contains(&number)
        || (0x10140..=0x10149).contains(&number)
        || number == 0x10150)
        && output[6] == 1
        || (codec && !json(number) && vm.register(10) != registers[0] && vm.register(10) != 0)
    {
        let ptr = vm.register(10);
        let mut header = [0; 7];
        vm.load_bytes(ptr, &mut header).unwrap();
        let length = u32::from_be_bytes(header[3..].try_into().unwrap()) as usize;
        assert!(length <= 600);
        let mut encoded = vec![0; 39 + length];
        vm.load_bytes(ptr, &mut encoded).unwrap();
        if (0x10120..=0x10126).contains(&number)
            || matches!(number, 0x10130 | 0x10142 | 0x10148 | 0x10149)
        {
            ivm::numeric_tlv::decode_decimal_bytes(&encoded).unwrap();
        } else if (0x10140..=0x10150).contains(&number) {
            ivm::numeric_tlv::decode_quantity_bytes(&encoded).unwrap();
        } else if !codec {
            ivm::numeric_tlv::decode_int_bytes(&encoded).unwrap();
        }
        output.extend(encoded.into_iter().map(u64::from));
    }
    // Report every nonzero byte in the two mapped regions. All omitted
    // positions are zero. Original aliases and allocation padding are included.
    if json(number) || matches!(number,0x10120..=0x10130 | 0x10140..=0x10150) {
        for (address, length) in [(Memory::INPUT_START, input_end.min(4096)), (heap, heap_end)] {
            let mut region = vec![0; length as usize];
            vm.load_bytes(address, &mut region).unwrap();
            for (i, byte) in region.into_iter().enumerate() {
                let original_len = if address == heap {
                    memory.len()
                } else {
                    input_bytes.len()
                };
                if byte != 0 && (!split || i >= original_len) {
                    output.extend([address + i as u64, u64::from(byte)]);
                }
            }
        }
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
        let mut registers = [0; 6];
        for value in &mut registers[..5] {
            *value = word(&mut input);
        }
        let mut bytes = vec![0; word(&mut input) as usize];
        let reserve = word(&mut input) as usize;
        let heap_limit = word(&mut input);
        if matches!(number,0x10120..=0x10130 | 0x10140..=0x10150) {
            registers[5] = word(&mut input);
        }
        input.read_exact(&mut bytes).unwrap();
        let mut image = vec![0; word(&mut input) as usize];
        input.read_exact(&mut image).unwrap();
        let reference = run(
            true, number, gas, registers, &bytes, &image, reserve, heap_limit,
        );
        // NAME_DECODE belongs to CoreHost. The generic DefaultHost implements the transport pair.
        if number != 0x5c && !json(number) {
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
