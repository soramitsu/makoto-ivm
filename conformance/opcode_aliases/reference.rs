//! Exercise the actual baseline loader and interpreter without funding a syscall.
use ivm::{IVM, IvmProfileId, ProgramMetadata, VMError, VmTrap};
use std::io::{self, Read};

fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    for word in bytes.chunks_exact(4) {
        let profile = IvmProfileId::BASELINE_ABI_V1;
        let mut image = ProgramMetadata::default().encode_for_profile(profile, 0);
        image.extend_from_slice(word);
        image.extend_from_slice(&0x49000000u32.to_le_bytes());
        let mut vm = IVM::new(100);
        vm.set_gas_limit(4);
        let admission = vm.load_program_for_profile(&image, profile);
        vm.set_register(10, 0xabc);
        let before: [_; 256] = std::array::from_fn(|i| vm.register(i));
        let err = admission.and_then(|_| vm.run()).unwrap_err();
        let (stop, number) = match err {
            VMError::Trap(VmTrap::UnknownSyscall(n)) => (2, n),
            VMError::Trap(VmTrap::GenericSyscallNotAllowed { syscall }) => (3, syscall),
            VMError::Trap(VmTrap::OutOfGas) => (1, 0),
            other => panic!("{other:?}"),
        };
        for (i, saved) in before.into_iter().enumerate() {
            assert_eq!(saved, vm.register(i));
        }
        assert!(vm.last_staged_syscall_context().is_none());
        println!(
            "{stop} {number} {} {} {}",
            vm.remaining_gas(),
            vm.pc(),
            vm.get_cycle_count()
        );
    }
}
