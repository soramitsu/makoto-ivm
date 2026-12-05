// The driver appends Iroha's original complete-empty-hints contract fixture.
use ivm::{IvmProfileId,syscalls::SyscallAccess};
use std::io::{self,Read};

fn main() {
    let original=contract_artifact();
    let mut words=vec![];io::stdin().read_to_end(&mut words).unwrap();
    for bytes in words.chunks_exact(4) {
        let word=u32::from_le_bytes(bytes.try_into().unwrap());
        let number=if word>>24==0x60 {word&255} else {word&0xff_ffff};
        let local=ivm::syscalls::registered_syscall_access(number)==Some(SyscallAccess::None);
        let mut artifact=original[..original.len()-16].to_vec();
        artifact.extend_from_slice(&bytes);
        artifact.extend_from_slice(&original[original.len()-16..]);
        let accepted=ivm::verify_contract_artifact_for_profile(&artifact,IvmProfileId::BASELINE_ABI_V1);
        let why=accepted.as_ref().err().map(ToString::to_string).unwrap_or_default();
        println!("{word} {} {} {}",u32::from(local),u32::from(accepted.is_ok()),why);
    }
}
