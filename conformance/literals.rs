//! Capture ordinary generic baseline admission, indexed execution and literal publication.
use ivm::pointer_abi::{PointerType, encode_tlv};
use ivm::{IVM, IvmProfileId, Memory, ProgramMetadata, VMError, VmTrap};
use std::io::{self, Write};

mod standalone_proof_cases;
mod register_merkle_cases;
mod memory_merkle_cases;
#[cfg(ledger_inputs)]
mod core_input_cases;
#[cfg(ledger_inputs)]
mod core_input_context;
mod public_input_cases;
mod debug_cases;
mod digest_cases;
mod signature_cases;
mod sm2_cases;
mod sm4_cases;

const HALT: u32 = 0x4900_0000;
const PUBLISH: u32 = 0x6000_00e0;
const LEN: u32 = 0x6200_0077;
const HEADER: usize = 49;
const INPUT: u64 = Memory::INPUT_START;
const HEAP: u64 = Memory::HEAP_START;

fn op(code: u8, dest: u8, source: u8, arg: u8) -> u32 {
    u32::from_be_bytes([code, dest, source, arg])
}
fn image(words: &[u32], blob: usize) -> Vec<u8> {
    let data = [
        (0, encode_tlv(PointerType::Blob, &vec![0xad; blob]).unwrap()),
        (1, 0xfeed_0194_39ad_7889u64.to_le_bytes().to_vec()),
        // Generic admission authenticates the envelope without requiring a serialized AccountId.
        (0, encode_tlv(PointerType::AccountId, b"opaque").unwrap()),
        (0, encode_tlv(PointerType::NoritoBytes, b"").unwrap()),
    ];
    image_with_literals(words, &data)
}

fn image_with_literals(words: &[u32], data: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = ProgramMetadata::default().encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
    let length: usize = data.iter().map(|(_, v)| v.len()).sum();
    let mut target = 16 + 8 * data.len();
    let pad = (4 - (target + length) % 4) % 4;
    bytes.extend(b"LTLB");
    for v in [data.len(), pad, length] {
        bytes.extend((v as u32).to_le_bytes());
    }
    for (kind, value) in data {
        bytes.extend(((*kind as u64) << 56 | target as u64).to_le_bytes());
        target += value.len();
    }
    for (_, value) in data {
        bytes.extend(value);
    }
    bytes.resize(bytes.len() + pad, 0);
    for word in words {
        bytes.extend(word.to_le_bytes());
    }
    bytes
}

struct Oracle<W> {
    out: W,
    public_inputs: bool,
    proof_output: bool,
    memory_proof: bool,
    core_inputs: u64,
    cases: usize,
}
impl<W: Write> Oracle<W> {
    fn run(
        &mut self,
        artifact: &[u8],
        gas: u64,
        input: usize,
        heap: u64,
    ) -> io::Result<(u64, u64)> {
        let mut vm = IVM::new(100);
        #[cfg(ledger_inputs)]
        if self.core_inputs != 0 {vm.set_host(core_input_context::configured(self.core_inputs));}
        if self.public_inputs { vm.set_host(public_input_cases::configured()); }
        vm.memory.set_heap_max_limit(heap.max(256)).unwrap();
        vm.memory.set_heap_limit(heap).unwrap();
        vm.set_gas_limit(gas);
        vm.set_register(10, 0xa9);
        let loaded = vm.load_program_for_profile(artifact, IvmProfileId::BASELINE_ABI_V1);
        let admitted = loaded.is_ok();
        let status = match loaded.and_then(|()| {
            vm.alloc_input_tlv(&vec![0; input]).unwrap();
            vm.run()
        }) {
            Ok(()) => 0,
            Err(VMError::Trap(VmTrap::OutOfGas)) => 4,
            Err(ref e) if matches!(e.unmetered_trap(),Some(VmTrap::NotImplemented {syscall:0xf6})) => 27,
            Err(VMError::Trap(VmTrap::MemoryOutOfBounds)) => 28,
            Err(VMError::Trap(VmTrap::RegisterOutOfBounds)) => 25,
            Err(VMError::Trap(VmTrap::PrivacyViolation)) => 26,
            Err(VMError::Trap(VmTrap::OutOfMemory)) => 10,
            Err(VMError::Trap(VmTrap::PermissionDenied)) => 22,
            Err(VMError::Trap(VmTrap::NoritoInvalid)) => 20,
            Err(VMError::Trap(VmTrap::GenericSyscallNotAllowed { .. })) => 17,
            Err(VMError::Trap(VmTrap::UnknownSyscall(_))) => 9,
            Err(VMError::Trap(VmTrap::InvalidOpcode(_))) => 5,
            Err(VMError::Trap(VmTrap::MemoryAccessViolation { .. })) => 14,
            Err(_) if !admitted => 21,
            other => panic!("unexpected literal runtime result {other:?}"),
        };
        let allocated = vm.alloc_heap(0).unwrap() - HEAP;
        let input_top = vm.alloc_input_tlv(&[]).unwrap() - INPUT;
        let fields = [
            artifact.len() as u64,
            gas,
            (input as u64) | ((self.public_inputs as u64) << 63) | ((self.proof_output as u64) << 62) | ((self.memory_proof as u64) << 61) | (1 << 60) | (self.core_inputs << 58),
            heap,
            status,
            vm.pc(),
            vm.remaining_gas(),
            vm.get_cycle_count(),
            vm.register(5),
            vm.register(8),
            vm.register(10),
            vm.register(11),
            vm.register(12),
            allocated,
            input_top,
            u64::from(admitted),
        ];
        for field in fields {
            self.out.write_all(&field.to_le_bytes())?;
        }
        self.out.write_all(artifact)?;
        // Compare all materialized allocation bytes and untouched bytes in each resident window.
        if self.proof_output { self.out.write_all(&(vm.memory.output_used_len() as u64).to_le_bytes())?; }
        // This corpus selects only the low-bank registers. Check every other word too.
        assert!((32..256).all(|r| vm.register(r) == 0));
        for r in 0..32 { self.out.write_all(&vm.register(r).to_le_bytes())?; }
        let mut windows = if artifact.len() > 512 {
            vec![(INPUT, 65_536), (HEAP, heap as usize)]
        } else {
            vec![(INPUT, 160), (INPUT + 65_408, 128), (HEAP, heap as usize)]
        };
        if self.memory_proof { windows.extend([(Memory::OUTPUT_START,32768),(Memory::STACK_START,65536)]); }
        else if self.proof_output { windows.extend([(Memory::OUTPUT_START,256),(Memory::OUTPUT_START+32736,32)]); }
        for (start, width) in windows {
            let mut data = vec![0; width];
            if width > 0 {
                vm.load_bytes(start, &mut data).unwrap();
            }
            self.out.write_all(&data)?;
        }
        self.cases += 1;
        Ok((status, vm.register(10)))
    }
}

fn main() -> io::Result<()> {
    let mut o = Oracle {
        out: io::stdout().lock(),
        cases: 0,
        public_inputs: false,
        proof_output: false,
        memory_proof: false,
        core_inputs: 0,
    };
    let selection = std::env::args().nth(1);
    #[cfg(ledger_inputs)]
    if selection.as_deref()==Some("--core-inputs") {
        core_input_cases::run(&mut o)?;
        eprintln!("{}",o.cases);
        return Ok(());
    }
    if selection.as_deref()==Some("--memory-merkle") {
        memory_merkle_cases::run(&mut o)?;
        eprintln!("{}",o.cases);
        return Ok(());
    }
    if selection.as_deref()==Some("--standalone-proof") {
        standalone_proof_cases::run(&mut o)?;
        eprintln!("{}",o.cases);
        return Ok(());
    }
    if selection.as_deref() == Some("--register-merkle") {
        register_merkle_cases::run(&mut o)?;
        eprintln!("{}",o.cases);
        return Ok(());
    }
    if selection.as_deref() == Some("--public-inputs") {
        o.public_inputs = true;
        public_input_cases::run(&mut o)?;
        eprintln!("{}", o.cases);
        return Ok(());
    }
    if selection.as_deref() == Some("--sm2") {
        sm2_cases::run(&mut o)?;
        eprintln!("{}", o.cases);
        return Ok(());
    }
    if selection.as_deref() == Some("--debug") {
        debug_cases::run(&mut o)?;
        eprintln!("{}", o.cases);
        return Ok(());
    }
    if selection.as_deref() == Some("--digests") {
        digest_cases::run(&mut o)?;
        eprintln!("{}", o.cases);
        return Ok(());
    }
    if matches!(selection.as_deref(), Some("--sm4-gcm" | "--sm4-ccm")) {
        if selection.as_deref()==Some("--sm4-gcm") { sm4_cases::run_gcm(&mut o)?; } else { sm4_cases::run(&mut o)?; }
        eprintln!("{}", o.cases);
        return Ok(());
    }
    if matches!(
        selection.as_deref(),
        Some("--signatures" | "--signature-opcodes")
    ) {
        signature_cases::run(&mut o, selection.as_deref() == Some("--signature-opcodes"))?;
        eprintln!("{}", o.cases);
        return Ok(());
    }
    let ptr = |r, i| op(0x34, r, 0, i);
    let scalar = |r| op(0x35, r, 0, 1);
    let programs = [
        vec![ptr(10, 0), LEN, ptr(10, 2), LEN, scalar(8), HALT],
        vec![
            ptr(10, 0),
            PUBLISH,
            op(0x20, 12, 10, 0),
            ptr(10, 2),
            PUBLISH,
            LEN,
            HALT,
        ],
        vec![ptr(10, 3), PUBLISH, ptr(10, 0), PUBLISH, LEN, HALT],
        vec![ptr(10, 0), op(0x20, 10, 10, 1), PUBLISH, HALT],
        vec![ptr(10, 0), op(0x20, 10, 10, 1), LEN, HALT],
        vec![scalar(10), PUBLISH, HALT],
        vec![ptr(10, 0), op(0x30, 11, 10, 0), HALT],
        vec![ptr(10, 0), op(0x31, 10, 11, 0), HALT],
        vec![ptr(0, 0), scalar(0), HALT],
    ];
    for words in &programs {
        let artifact = image(words, 7);
        for (gas, input, heap) in [
            (0, 0, 256),
            (5, 0, 256),
            (16, 3, 256),
            (67, 3, 256),
            (68, 0, 256),
            (69, 0, 256),
            (200, 3, 256),
            (500, 65_440, 256),
            (500, 65_488, 256),
            (500, 65_536, 256),
            (500, 65_536, 8),
        ] {
            o.run(&artifact, gas, input, heap)?;
        }
    }
    let sized = image(&[ptr(10, 0), PUBLISH, HALT], 239);
    o.run(&sized, 1000, 65_536, 256)?;
    // The exact INPUT capacity, the first oversized envelope and an unfunded spill.
    for (blob, gas, heap) in [
        (65_497, 200_000, 65_544),
        (65_498, 200_000, 65_544),
        (65_498, 200_000, 256),
        (65_498, 65_558, 65_544),
    ] {
        let sized = image(&[ptr(10, 0), PUBLISH, op(0x20, 12, 10, 0), LEN, HALT], blob);
        o.run(&sized, gas, 0, heap)?;
    }
    // Admission checks even unreachable code. Generic syscall policy precedes reference binding.
    for forbidden in [0x6000_0050, 0x6000_00f2] {
        let both = image(&[HALT, ptr(10, 99), forbidden], 7);
        o.run(&both, 500, 0, 256)?;
        let mut bad_digest = both;
        bad_digest[HEADER + 48 + 7] ^= 1;
        o.run(&bad_digest, 500, 0, 256)?;
    }
    // Test all opcode bytes behind HALT: assigned foreign instruction classes need no execution.
    for opcode in u8::MIN..=u8::MAX {
        let word = match opcode {
            0x35 => scalar(10),
            0x60 | 0x62 => op(opcode, 0, 0, 0xe0),
            _ => op(opcode, 0, 0, 0),
        };
        o.run(&image(&[HALT, word], 7), 500, 0, 256)?;
    }
    for conflict in [[0xff00_0000, 0x6000_00f2], [ptr(10, 99), 0xff00_0000]] {
        o.run(&image(&conflict, 7), 500, 0, 256)?;
    }
    let ok = image(&[HALT, ptr(10, 0)], 7);
    for (at, bits) in [
        (0, 1),
        (HEADER + 4, 8),
        (HEADER + 8, 4),
        (HEADER + 12, 2),
        (HEADER + 16, 1),
        (HEADER + 23, 2),
        (HEADER + 24, 0x40),
        (HEADER + 32, 8),
        (HEADER + 48 + 2, 2),
        (HEADER + 48 + 7, 1),
        (ok.len() - 4, 7),
        (ok.len() - 1, 1),
    ] {
        let mut bad = ok.clone();
        bad[at] ^= bits;
        o.run(&bad, 500, 0, 256)?;
    }
    for end in [0, HEADER - 1, HEADER + 4, HEADER + 23, ok.len() - 1] {
        o.run(&ok[..end], 500, 0, 256)?;
    }
    eprintln!("{}", o.cases);
    Ok(())
}
