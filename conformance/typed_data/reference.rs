//! Run the baseline VM with its codec CoreHost, the handler used by the ledger host.
use ivm::{CoreHost, IVM, IvmEngine, IvmProfileId, Memory, ProgramMetadata, VMError, VmTrap};
use std::io::{self, Read};

fn main() {
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf).unwrap();
    for row in buf.chunks_exact(48 + 384) {
        let [instruction, gas, r10, r11, cursor, heap] =
            std::array::from_fn(|i| u64::from_le_bytes(row[8 * i..8 * i + 8].try_into().unwrap()));
        let mut vm = IVM::new(100);
        vm.set_host(CoreHost::new());
        let mut image =
            ProgramMetadata::default().encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
        for instruction in [instruction as u32, 0x49000000] {
            image.extend(instruction.to_le_bytes());
        }
        vm.load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
            .unwrap();
        vm.memory.set_heap_max_limit(heap).unwrap();
        vm.memory.set_heap_limit(heap).unwrap();
        vm.set_gas_limit(gas);
        if cursor != 0 {
            vm.alloc_input_tlv(&vec![0u8; cursor as usize]).unwrap();
        }
        vm.preload_input(0, &row[48..]).unwrap();
        vm.set_register(10, r10);
        vm.set_register(11, r11);
        let fixture =
            [0xf011, 0, 1, u64::MAX, 1u64 << 63, (1u64 << 63) - 1][(instruction >> 32) as usize];
        let sentinels = [
            (1, 17),
            (12, fixture),
            (13, 0xbaa5),
            (14, 0x1234),
            (15, u64::MAX),
            (201, 0xdef0),
        ];
        for (r, x) in sentinels {
            vm.set_register(r, x);
        }
        let before: [u64; 256] = std::array::from_fn(|i| vm.register(i));
        let number = (instruction as u32) & 0xffffff;
        assert_eq!(
            IvmEngine::Baseline.syscall_number(0x60000000 | number),
            Some(number & 255)
        );
        assert_eq!(
            IvmEngine::Baseline.syscall_number(0x62000000 | number),
            Some(number)
        );
        let status = match vm.run() {
            Ok(()) => 0,
            Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
            Err(VMError::Trap(VmTrap::OutOfMemory)) => 2,
            Err(VMError::Trap(VmTrap::NoritoInvalid)) => 3,
            Err(VMError::Trap(VmTrap::DecodeError)) => 4,
            Err(VMError::Trap(VmTrap::PointerAbiFault(f))) => 10 + f.tag(),
            x => panic!("{x:?}"),
        };
        for (i, x) in before.into_iter().enumerate() {
            if i != 10 && i != 11 {
                assert_eq!(vm.register(i), x);
            }
        }
        print!(
            "{status} {} {} {} {} {}",
            vm.pc(),
            vm.remaining_gas(),
            vm.get_cycle_count(),
            vm.register(10),
            vm.register(11)
        );
        let input_cursor = vm.alloc_input_tlv(&[]).unwrap() - Memory::INPUT_START;
        let heap_cursor = vm.alloc_heap(0).unwrap() - Memory::HEAP_START;
        print!(" {input_cursor} {heap_cursor}");
        assert_eq!(vm.output_used_len(), 0);
        let mut memory = [0u8; 65536];
        vm.load_bytes(Memory::INPUT_START, &mut memory).unwrap();
        assert!(memory[1024..].iter().all(|&byte| byte == 0));
        for x in &memory[..1024] {
            print!(" {x}");
        }
        if heap != 0 {
            vm.load_bytes(Memory::HEAP_START, &mut memory[..heap as usize])
                .unwrap();
            for x in &memory[..heap as usize] {
                print!(" {x}");
            }
        }
        println!();
    }
}
