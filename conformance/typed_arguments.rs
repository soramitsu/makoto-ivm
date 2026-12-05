//! Compare protected calls with schema-hashed Boolean argument records against stock IVM.
use iroha_data_model::smart_contract::entrypoint::*;
use ivm::host::{IVMHost, SyscallContext, SyscallQuote};
use ivm::{IvmProfileId, PreparedArgumentRecord, VMError, VmTrap};
use std::any::Any;
use std::io::{self, Write};
use std::sync::Arc;

struct Prepared(PreparedArgumentRecord);
impl IVMHost for Prepared {
    fn prepared_entrypoint_arguments(&self) -> Option<PreparedArgumentRecord> {
        Some(self.0.clone())
    }
    fn prepare_syscall(&self, _: u32, _: SyscallQuote<'_>) -> Result<u64, VMError> {
        panic!("unexpected guest syscall")
    }
    fn syscall(&mut self, _: u32, _: &mut dyn SyscallContext) -> Result<u64, VMError> {
        panic!("unexpected guest syscall")
    }
    fn as_any(&mut self) -> &mut dyn Any {
        self
    }
}

fn run(
    count: usize,
    marker: u8,
    gas: u64,
    change: u8,
    heap: u64,
    frame_bytes: u32,
    out: &mut impl Write,
) {
    let schema = EntrypointArgumentSchemaV1 {
        fields: (0..count)
            .map(|i| EntrypointArgumentFieldV1 {
                name: format!("flag_{i}"),
                ty: EntrypointValueTypeV1 {
                    nodes: vec![EntrypointValueTypeNodeV1::Leaf(EntrypointValueKindV1::Bool)],
                },
            })
            .collect(),
    };
    let image = typed_artifact(&schema, frame_bytes);
    let verified =
        ivm::verify_contract_artifact_for_profile(&image, IvmProfileId::BASELINE_ABI_V1).unwrap();
    let keys = iroha_crypto::KeyPair::random_with_algorithm(iroha_crypto::Algorithm::Ed25519);
    let budget = iroha_allocation::AllocationBudget::new(10485760);
    let _scratch = budget.try_reserve_bytes(8388608).unwrap();
    let ctx = norito::core::DecodeBudgetContext::try_new_owned(
        norito::DecodeLimits::new(16384, 1048576, 16384, 8388608, 256),
        &budget,
    )
    .unwrap();
    let signed = verified
        .manifest
        .clone()
        .try_signed(&ctx, 1048576, &keys)
        .unwrap();
    let frame = signed.signature_payload_bytes(&ctx, 1048576).unwrap();
    let prov = signed.provenance.as_ref().unwrap();
    prov.signature.verify(&prov.signer, &frame).unwrap();
    let key = prov.signer.to_bytes().1;
    let mut signature = prov.signature.payload().to_vec();
    let hash = ivm::contract_code_hash(&image);
    let encoded = norito::encode_canonical(&schema).unwrap();
    let mut record = EntrypointArgumentRecordV1 {
        schema_hash: entrypoint_argument_schema_hash_v1(&encoded),
        atoms: (0..count)
            .map(|i| EntrypointValueAtomV1::Bool((marker.rotate_right((i % 8) as u32) & 1) == 1))
            .collect(),
    };
    match change {
        1 => record.schema_hash[2] ^= 0x20,
        2 => {
            record.atoms.pop();
        }
        3 => record.atoms[0] = EntrypointValueAtomV1::Tag(true),
        4 => record.atoms.push(EntrypointValueAtomV1::Bool(false)),
        _ => {}
    }
    let mut bytes = norito::encode_canonical(&record).unwrap();
    match change {
        5 => bytes[31] ^= 1,
        6 => {
            bytes.pop();
        }
        7 => bytes.push(0),
        8 => signature[14] ^= 8,
        9 => {
            let end = bytes.len() - 1;
            bytes[end] = 2;
            let crc = norito::core::hardware_crc64(&bytes[40..]);
            bytes[31..39].copy_from_slice(&crc.to_le_bytes());
        }
        _ => {}
    }
    let mut vm = ivm::IVM::new(100);
    vm.memory.set_heap_max_limit(heap).unwrap();
    vm.memory.set_heap_limit(heap).unwrap();
    vm.set_gas_limit(gas);
    let result = if change == 8 {
        assert!(
            iroha_crypto::Signature::from_bytes(&signature)
                .verify(&prov.signer, &frame)
                .is_err()
        );
        4u64
    } else {
        match ivm::prepare_argument_record_with_gas_limit(&schema, Arc::from(bytes.as_slice()), gas)
        {
            Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
            Err(VMError::Trap(VmTrap::DecodeError)) => 2,
            Err(e) => panic!("prepare error {e:?}"),
            Ok(plan) => {
                vm.load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
                    .unwrap();
                vm.select_entrypoint("run").unwrap();
                plan.precharge_vm(&mut vm).unwrap();
                vm.set_host(Prepared(plan));
                match vm.run() {
                    Ok(()) => {
                        assert_eq!(vm.public_call_result_word(0).unwrap(), 0);
                        0
                    }
                    Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
                    Err(VMError::Trap(VmTrap::MemoryOutOfBounds)) if frame_bytes > 65_536 => 5,
                    Err(VMError::Trap(VmTrap::OutOfMemory | VmTrap::MemoryOutOfBounds)) => 3,
                    other => panic!("gas {gas}, count {count}, unexpected {other:?}"),
                }
            }
        }
    };
    let allocated = vm.alloc_heap(0).unwrap() - ivm::Memory::HEAP_START;
    let mut ram = [0u8; 144];
    vm.load_bytes(ivm::Memory::HEAP_START, &mut ram[..heap.min(144) as usize])
        .unwrap();
    for n in [
        image.len() as u64,
        frame.len() as u64,
        bytes.len() as u64,
        gas,
        heap,
        result,
        vm.pc(),
        vm.remaining_gas(),
        vm.get_cycle_count(),
        vm.register(1),
        vm.register(5),
        vm.register(10),
        vm.register(11),
        vm.register(12),
        vm.register(13),
        allocated,
    ] {
        out.write_all(&n.to_le_bytes()).unwrap();
    }
    for chunk in [
        image.as_slice(),
        frame.as_slice(),
        bytes.as_slice(),
        key.as_ref(),
        signature.as_slice(),
        hash.as_ref(),
        ram.as_slice(),
    ] {
        out.write_all(chunk).unwrap();
    }
}
fn main() {
    let mut out = io::stdout().lock();
    let mut n = 0;
    for count in [1, 2, 7, 8, 15, 16] {
        for seed in [0, 1, 85, 170, 255] {
            run(count, seed, 10000, 0, 256, 0, &mut out);
            n += 1;
        }
    }
    for mutation in 1..=9 {
        run(2, 85, 10000, mutation, 256, 0, &mut out);
        n += 1;
    }
    for gas in [
        0, 32, 110, 160, 200, 240, 248, 249, 250, 251, 252, 253, 254, 255, 256, 257, 258, 259, 260,
        267, 268, 269, 277, 278, 285, 286, 295, 296, 300, 310, 332, 343, 344, 345, 346, 347, 348,
        349, 350, 351, 352, 353, 354, 355, 356, 360, 366, 370, 383, 400,
    ] {
        run(2, 170, gas, 0, 256, 0, &mut out);
        n += 1;
    }
    for heap in [8, 16, 24, 32] {
        run(2, 1, 10000, 0, heap, 0, &mut out);
        n += 1;
    }
    for frame_bytes in [16, 65_536, 65_552] {
        for gas in [255, 400, 8_500, 20_000] {
            run(2, 170, gas, 0, 256, frame_bytes, &mut out);
            n += 1;
        }
    }
    out.write_all(&0u64.to_le_bytes()).unwrap();
    eprintln!("{n}");
}
fn typed_artifact(schema: &EntrypointArgumentSchemaV1, frame_bytes: u32) -> Vec<u8> {
    use ivm_abi::baseline::{
        encoding::wide,
        instruction::wide::{arithmetic, control, memory},
    };
    let metadata = ivm::ProgramMetadata {
        max_cycles: 1_000,
        ..ivm::ProgramMetadata::default()
    };
    let interface = ivm::EmbeddedContractInterfaceV1 {
        events: Vec::new(),
        enum_types: Vec::new(),
        permissions: Vec::new(),
        callables: vec![ivm::call::EmbeddedCallableV1 {
                entry_pc: 0,
                frame_bytes,
                arguments: ivm::call::CallSchemaV1::from_entrypoint_arguments(schema).unwrap(),
                results: ivm::call::CallSchemaV1::unit(),
            }],
        seiyaku_name: "HeaderBinding".to_owned(),
        compiler_fingerprint: "core-header-binding-test".to_owned(),
        abi_hash: ivm::syscalls::compute_abi_hash(ivm::SyscallPolicy::AbiV1),
        features_bitmap: 0,
        access_set_hints: None,
        kotoba: Vec::new(),
        entrypoints: vec![ivm::EmbeddedEntrypointDescriptor {
            name: "run".to_owned(),
            kind: iroha_data_model::smart_contract::manifest::EntryPointKind::Kotoage,
            params: schema.fields.iter().map(|f| iroha_data_model::smart_contract::manifest::EntrypointParamDescriptor { name:f.name.clone(), type_name:"bool".into() }).collect(),
            argument_schema: Some(schema.clone()),
            return_type: Some("()".to_owned()),
            return_schema: Some(iroha_data_model::smart_contract::entrypoint::EntrypointValueTypeV1 {
                nodes: vec![iroha_data_model::smart_contract::entrypoint::EntrypointValueTypeNodeV1::Unit],
            }),
            authorization: iroha_data_model::smart_contract::manifest::EntrypointAuthorizationV1::Anyone,
            read_keys: Vec::new(),
            write_keys: Vec::new(),
            access_hints_complete: Some(true),
            access_hints_skipped: Vec::new(),
            triggers: Vec::new(),
            entry_pc: 0,
        }],
        error_messages: Vec::new(),
        error_types: Vec::new(),
        states: Vec::new(),
    };
    let mut artifact = metadata.encode_for_profile(ivm::IvmProfileId::BASELINE_ABI_V1, 0);
    artifact.extend_from_slice(&interface.encode_section());
    for instruction in [
        wide::encode_load(memory::LOAD64, 5, 10, ((schema.fields.len() - 1) * 8) as i8),
        wide::encode_store(memory::STORE64, 12, 0, 0),
        wide::encode_ri(arithmetic::ADDI, 10, 12, 0),
        wide::encode_ri(arithmetic::ADDI, 11, 0, 1),
        // The baseline protected return is the register form of `JALR`.
        wide::encode_rr(control::JALR, 0, 1, 0),
    ] {
        artifact.extend_from_slice(&instruction.to_le_bytes());
    }
    ivm::verify_contract_artifact_with_declared_profile(&artifact).expect("valid contract fixture");
    artifact
}
