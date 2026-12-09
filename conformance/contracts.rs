//! Execute stock Rust signed contract fixtures and emit exclusively public comparison records.
//! The harness prepends the original contract_artifact function from Iroha's binding test.
#[cfg(ledger_core)]
mod balances;
#[cfg(ledger_core)]
mod registrations;
mod state_records;
mod state_scan;
use ivm::{IvmProfileId, Memory, VMError, VmTrap};
use std::io::{self, Write};

fn bool_record(value: bool) -> Vec<u8> {
    use ivm_abi::state_value::*;
    let schema = norito::encode_canonical(&StateValueSchemaV1 {
        nodes: vec![StateValueNodeV1::Leaf(StateValueKindV1::Bool)],
    })
    .unwrap();
    norito::encode_canonical(&StateValueRecordV1 {
        schema_hash: state_value_schema_hash_v1(&schema),
        atoms: vec![StateValueAtomV1::Bool(value)],
    })
    .unwrap()
}

fn signed_case(image: &[u8], gas: u64, mutation: u64, ordinal: usize) -> io::Result<()> {
    let verified = if mutation == 9 || mutation == 20 {
        let reason =
            ivm::verify_contract_artifact_for_profile(image, IvmProfileId::BASELINE_ABI_V1)
                .unwrap_err();
        if mutation == 9 {
            assert!(
                reason
                    .to_string()
                    .contains("under-reports transitively reachable Dynamic syscall 0x0000fe")
            );
        } else {
            assert!(
                reason
                    .to_string()
                    .contains("literal index validation failed")
            );
        }
        ivm::verify_contract_artifact_for_profile(
            &contract_artifact(),
            IvmProfileId::BASELINE_ABI_V1,
        )
        .unwrap()
    } else {
        ivm::verify_contract_artifact_for_profile(image, IvmProfileId::BASELINE_ABI_V1)
            .unwrap_or_else(|error| panic!("case {ordinal}: {error:?}"))
    };
    let keys = iroha_crypto::KeyPair::random_with_algorithm(iroha_crypto::Algorithm::Ed25519);
    let budget = iroha_allocation::AllocationBudget::new(10_485_760);
    let _scratch = budget.try_reserve_bytes(8_388_608).unwrap();
    let ctx = norito::core::DecodeBudgetContext::try_new_owned(
        norito::DecodeLimits::new(16_384, 1_048_576, 16_384, 8_388_608, 256),
        &budget,
    )
    .unwrap();
    let mut manifest = verified.manifest.clone();
    if mutation == 9 || mutation == 20 {
        manifest.code_hash = Some(ivm::contract_code_hash(image));
    }
    if mutation == 6 {
        manifest.compiler_fingerprint = Some("another compiler".to_owned());
    }
    match mutation {
        33 => manifest.states.as_mut().unwrap()[0].name = "another".into(),
        34 => manifest.states.as_mut().unwrap()[0].type_name = "Int".into(),
        35 => manifest.states = None,
        36 => manifest.entrypoints.as_mut().unwrap()[0].write_keys.clear(),
        _ => {}
    }
    let signed = manifest.try_signed(&ctx, 1_048_576, &keys).unwrap();
    let mut frame = signed.signature_payload_bytes(&ctx, 1_048_576).unwrap();
    let prov = signed.provenance.as_ref().unwrap();
    prov.signature.verify(&prov.signer, &frame).unwrap();
    let mut signature = prov.signature.payload().to_vec();
    let mut public = prov.signer.to_bytes().1.to_vec();
    let mut hash = ivm::contract_code_hash(image).as_ref().to_vec();
    let mut bytes = image.to_vec();
    let mut name = b"run".to_vec();
    match mutation {
        1 => signature[39] ^= 1,
        2 => {
            public = iroha_crypto::KeyPair::random_with_algorithm(iroha_crypto::Algorithm::Ed25519)
                .public_key()
                .to_bytes()
                .1
                .to_vec()
        }
        3 => hash[0] ^= 1,
        4 => bytes[8] ^= 1,
        5 => frame[31] ^= 1,
        7 => name = b"absent".to_vec(),
        _ => {}
    }
    let mut host = ivm::host::DefaultHost::new();
    host.set_current_block_height(u64::MAX);
    host.set_current_time_ms(1_876_543_210_123);
    host.set_chain_id_bytes(b"SORA.Dev_0:4".to_vec());
    let mut vm = ivm::IVM::new(100);
    let json = mutation == 74;
    let scanning = (50..=53).contains(&mutation);
    let counting = (43..=44).contains(&mutation);
    let typed = (60..=73).contains(&mutation);
    let writing = (40..=42).contains(&mutation) || counting || typed;
    let mut candidates = Vec::new();
    let mut opening = vec![];
    let mut state_key = None;
    if (30..=32).contains(&mutation) || writing {
        use ivm::mock_wsv::{MockWorldStateView, WsvHost, contract_state_path};
        let authority = iroha_data_model::account::AccountId::new(keys.public_key().clone());
        let address = "irohac1qyqqqqqqqqqqqqz5cvzv4jl3rz9y8j5gwgjmh27p79c0djgpsceut"
            .parse()
            .unwrap();
        let key = contract_state_path(&address, &"balance".parse().unwrap()).unwrap();
        let mut world = MockWorldStateView::new();
        if writing {
            if mutation != 40 && mutation != 43 && (!typed || mutation % 2 == 1) {
                opening = if typed {
                    state_records::value(state_records::tag(mutation), true)
                } else {
                    bool_record(mutation == 42)
                };
                world.sc_set(key.as_ref(), opening.clone()).unwrap();
            }
            if counting {
                for name in [
                    "balance",
                    "balance/child",
                    "balance_extra",
                    "balances/other",
                    "different",
                ] {
                    if name == "balance" && opening.is_empty() {
                        continue;
                    }
                    if name != "balance" {
                        let path = contract_state_path(&address, &name.parse().unwrap()).unwrap();
                        world.sc_set(path.as_ref(), bool_record(true)).unwrap();
                    }
                    if name.starts_with("balance") {
                        candidates.push(1);
                        candidates.extend_from_slice(&(name.len() as u16).to_be_bytes());
                        candidates.extend_from_slice(name.as_bytes());
                    }
                }
            }
            state_key = Some(key);
        } else if mutation != 30 {
            world
                .sc_set(
                    key.as_ref(),
                    if mutation == 31 {
                        vec![]
                    } else {
                        vec![13, 37, 42]
                    },
                )
                .unwrap();
        }
        let mut ledger = WsvHost::new_with_subject(world, authority.clone());
        ledger
            .bind_contract_runtime_context(authority, address, "run".into())
            .unwrap();
        if writing {
            use ivm::host::IVMHost;
            ledger
                .begin_tx(&ivm::parallel::StateAccessSet::new())
                .unwrap();
        }
        vm.set_host(ledger);
    } else if scanning {
        let authority = iroha_data_model::account::AccountId::new(keys.public_key().clone());
        candidates = state_scan::install(&mut vm, mutation, authority);
    } else if mutation == 19 || json {
        vm.set_host(ivm::CoreHost::new());
    } else {
        vm.set_host(host);
    }
    #[cfg(ledger_core)]
    if (75..=80).contains(&mutation) {
        registrations::install(
            &mut vm,
            iroha_data_model::account::AccountId::new(keys.public_key().clone()),
            mutation,
        );
    }
    vm.memory.set_heap_max_limit(256).unwrap();
    vm.memory.set_heap_limit(256).unwrap();
    vm.set_gas_limit(gas);
    let status = match mutation {
        1 | 2 => {
            let verifier =
                iroha_crypto::PublicKey::from_bytes(iroha_crypto::Algorithm::Ed25519, &public)
                    .unwrap();
            assert!(
                iroha_crypto::Signature::from_bytes(&signature)
                    .verify(&verifier, &frame)
                    .is_err()
            );
            3
        }
        3 | 4 => {
            assert_ne!(ivm::contract_code_hash(&bytes).as_ref(), hash.as_slice());
            4
        }
        5 => {
            assert!(prov.signature.verify(&prov.signer, &frame).is_err());
            5
        }
        36 => {
            assert_ne!(verified.manifest.entrypoints, signed.entrypoints);
            5
        }
        33..=35 => {
            // The frame is genuinely re-signed, but differs from the stock projection.
            assert_ne!(verified.manifest.states, signed.states);
            5
        }
        6 => {
            assert_ne!(
                verified.manifest.compiler_fingerprint,
                signed.compiler_fingerprint
            );
            5
        }
        7 => {
            let mut selected = ivm::IVM::new(100);
            selected
                .load_program_for_profile(&bytes, IvmProfileId::BASELINE_ABI_V1)
                .unwrap();
            assert!(selected.select_entrypoint("absent").is_err());
            6
        }
        9 | 20 => 9,
        8 => {
            // Standalone Rust lacks live verifier authority. It first validates its call pointer.
            let mut standalone = ivm::IVM::new(10_000);
            standalone
                .load_program_for_profile(&bytes, IvmProfileId::BASELINE_ABI_V1)
                .unwrap();
            standalone.select_entrypoint("run").unwrap();
            let missing = standalone.run().expect_err("invalid proof call must fail");
            eprintln!("stock VERIFY_PROOF with empty r10: {missing:?}");
            8
        }
        _ => {
            vm.load_program_for_profile(&bytes, IvmProfileId::BASELINE_ABI_V1)
                .unwrap();
            vm.select_entrypoint("run").unwrap();
            #[cfg(ledger_core)]
            let result = if (81..=86).contains(&mutation) {
                balances::run(&mut vm, mutation)
            } else {
                vm.run()
            };
            #[cfg(not(ledger_core))]
            let result = vm.run();
            if mutation == 16 && gas == 10_000 {
                assert!(matches!(
                    result,
                    Err(VMError::Trap(VmTrap::AssertionFailed))
                ));
                assert!(vm.public_call_result_word(0).is_err());
            }
            match result {
                Ok(()) => {
                    assert_eq!(vm.public_call_result_word(0).unwrap(), 0);
                    if mutation == 10 || mutation == 11 {
                        assert_eq!(vm.register(5), u64::from(mutation == 10));
                    }
                    if mutation == 12 {
                        assert_eq!(vm.register(5), u64::MAX);
                    }
                    if mutation == 14 {
                        assert_ne!(vm.register(5), 0);
                    }
                    if mutation == 15 {
                        assert_eq!(vm.register(5), 0);
                    }
                    if mutation == 13 {
                        assert_eq!(vm.register(5), 1_876_543_210_123);
                    }
                    0
                }
                Err(VMError::Trap(VmTrap::HostOutputBudgetExceeded { resource, .. })) => {
                    match resource {
                        ivm::HostOutputResource::Items => 25,
                        ivm::HostOutputResource::Bytes => 26,
                    }
                }
                Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
                Err(VMError::Trap(VmTrap::SyscallOutOfGas { phase, .. })) => 100 + u64::from(phase),
                Err(VMError::Trap(VmTrap::AssertionFailed)) => 2,
                Err(VMError::Trap(VmTrap::PermissionDenied)) => 13,
                Err(VMError::Trap(VmTrap::DecodeError)) => 10,
                Err(VMError::Trap(VmTrap::NoritoInvalid)) => 11,
                Err(VMError::Trap(VmTrap::PointerAbiFault(fault))) => 200 + fault.tag(),
                Err(VMError::Trap(VmTrap::NumericFault(fault))) => 300 + fault.tag(),
                other => panic!("case {ordinal}, unexpected result {other:?}"),
            }
        }
    };
    let heap = vm.alloc_heap(0).unwrap() - Memory::HEAP_START;
    let input = vm.alloc_input_tlv(&[]).unwrap() - Memory::INPUT_START;
    let reg = |i| vm.register(i);
    let mut out = io::stdout().lock();
    for f in [
        bytes.len() as u64,
        frame.len() as u64,
        name.len() as u64,
        gas,
        status,
        vm.pc(),
        vm.remaining_gas(),
        vm.get_cycle_count(),
        reg(1),
        reg(5),
        reg(10),
        reg(11),
        reg(12),
        reg(13),
        heap,
        input,
        if (30..=32).contains(&mutation) {
            mutation - 29
        } else if scanning || typed || json || (75..=86).contains(&mutation) {
            mutation
        } else if counting {
            mutation - 34
        } else if writing {
            mutation - 36
        } else {
            0
        },
    ] {
        out.write_all(&f.to_le_bytes())?;
    }
    for v in [&bytes, &frame, &name, &public, &signature, &hash] {
        out.write_all(v)?;
    }
    #[cfg(ledger_core)]
    if (75..=80).contains(&mutation) {
        registrations::write(&mut vm, status == 0, &mut out)?;
    }
    #[cfg(ledger_core)]
    if (81..=86).contains(&mutation) {
        balances::opening(&mut out, mutation)?;
    }
    if let Some(key) = state_key {
        use ivm::host::IVMHost;
        let ledger = vm
            .host_mut_any()
            .unwrap()
            .downcast_mut::<ivm::mock_wsv::WsvHost>()
            .unwrap();
        // Publish only a successful protected return. On refusal the immutable
        // backing World still holds the predecessor, even after staged writes.
        let changed = status == 0 && !ledger.finish_tx().unwrap().write_keys.is_empty();
        let closing = ledger.wsv.sc_get(key.as_ref()).unwrap_or_default();
        assert!(status == 0 || closing == opening);
        if typed {
            out.write_all(&u64::from(state_records::tag(mutation)).to_le_bytes())?;
            out.write_all(&(opening.len() as u64).to_le_bytes())?;
        }
        out.write_all(&opening)?;
        if counting {
            out.write_all(&(candidates.len() as u64).to_le_bytes())?;
            out.write_all(&candidates)?;
        }
        out.write_all(&u64::from(changed).to_le_bytes())?;
        out.write_all(&(closing.len() as u64).to_le_bytes())?;
        out.write_all(&closing)?;
    }
    if scanning {
        out.write_all(&(candidates.len() as u64).to_le_bytes())?;
        out.write_all(&candidates)?;
    }
    if scanning || counting || typed || json {
        for i in 0..256 {
            out.write_all(&vm.register(i).to_le_bytes())?;
        }
    }
    let input_span = if json {
        32832
    } else if scanning || typed {
        2048
    } else {
        160
    };
    for (start, span) in [
        (Memory::HEAP_START, if json { 32 } else { 16 }),
        (Memory::INPUT_START, input_span),
    ] {
        let mut mem = vec![0; span];
        vm.load_bytes(start, &mut mem).unwrap();
        out.write_all(&mem)?;
    }
    Ok(())
}

fn workload(original: &[u8], instructions: &[u32], literal: Option<&[u8]>) -> Vec<u8> {
    let literals: Vec<_> = literal
        .into_iter()
        .map(|v| ivm::pointer_abi::encode_tlv(ivm::pointer_abi::PointerType::Blob, v).unwrap())
        .collect();
    literal_workload(original, instructions, &literals)
}

fn literal_workload(original: &[u8], instructions: &[u32], literals: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = original[..original.len() - 16].to_vec();
    if !literals.is_empty() {
        let mut offset = 16 + 8 * literals.len();
        let length: usize = literals.iter().map(Vec::len).sum();
        let pad = (4 - (bytes.len() - 49 + offset + length) % 4) % 4;
        bytes.extend(b"LTLB");
        for field in [literals.len(), pad, length] {
            bytes.extend((field as u32).to_le_bytes());
        }
        for tlv in literals {
            bytes.extend((offset as u64).to_le_bytes());
            offset += tlv.len();
        }
        for tlv in literals {
            bytes.extend(tlv);
        }
        bytes.resize(bytes.len() + pad, 0);
    }
    for w in instructions {
        bytes.extend(w.to_le_bytes());
    }
    bytes
}
fn int_literal(word: i64) -> Vec<u8> {
    let mut image =
        ivm::ProgramMetadata::default().encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
    for instruction in [0x62010100u32, 0x49000000] {
        image.extend(instruction.to_le_bytes());
    }
    let mut vm = ivm::IVM::new(100);
    vm.set_host(ivm::CoreHost::new());
    vm.set_gas_limit(20_000);
    vm.load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
        .unwrap();
    vm.set_register(10, word as u64);
    vm.run().unwrap();
    let pointer = vm.register(10);
    let mut header = [0; 7];
    vm.load_bytes(pointer, &mut header).unwrap();
    let mut tlv = vec![0; 39 + u32::from_be_bytes(header[3..].try_into().unwrap()) as usize];
    vm.load_bytes(pointer, &mut tlv).unwrap();
    ivm::numeric_tlv::decode_int_bytes(&tlv).unwrap();
    tlv
}

fn signed_aead(
    gcm: bool,
    original: &[u8],
    end: &[u32],
    run: &mut impl FnMut(&[u8], u64, u64) -> io::Result<()>,
) -> io::Result<()> {
    let key = [0x35u8; 16];
    let nonce = [0x62u8; 12];
    let aad = b"chain context";
    let plain = b"signed ledger contract";
    let cipher = iroha_crypto::Sm4Key::new(key);
    let ciphertext = if gcm {
        let (mut bytes, tag) = cipher.encrypt_gcm(&nonce, aad, plain).unwrap();
        bytes.extend(tag);
        bytes
    } else {
        let (mut bytes, tag) = cipher.encrypt_ccm(&nonce, aad, plain, 8).unwrap();
        bytes.extend(tag);
        bytes
    };
    let seal = if gcm { 0x60000092 } else { 0x60000094 };
    let open = if gcm { 0x62000093 } else { 0x62000095 };
    let mut damaged = ciphertext.clone();
    *damaged.last_mut().unwrap() ^= 1;
    for (call, source, expected) in [
        (seal, plain.as_slice(), 14),
        (open, ciphertext.as_slice(), 14),
        (open, damaged.as_slice(), 15),
    ] {
        let literals: Vec<_> = [key.as_slice(), nonce.as_slice(), aad.as_slice(), source]
            .into_iter()
            .map(|v| ivm::pointer_abi::encode_tlv(ivm::pointer_abi::PointerType::Blob, v).unwrap())
            .collect();
        let mut words = vec![
            0x20080c00, 0x340a0000, 0x340b0001, 0x340c0002, 0x340d0003, 0x200e0008, call,
            0x20050a00, 0x200c0800,
        ];
        words.extend_from_slice(end);
        let image = literal_workload(original, &words, &literals);
        run(&image, 10000, expected)?;
        run(&image, 60, 0)?;
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let original = contract_artifact();
    let end = [0x310c0000, 0x200a0c00, 0x200b0001, 0x48000100];
    assert_eq!(
        original[original.len() - 16..],
        end.iter()
            .copied()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>()
    );
    let mut cases = 0;
    let mut run = |image: &[u8], gas: u64, mutation: u64| -> io::Result<()> {
        cases += 1;
        signed_case(image, gas, mutation, cases)
    };
    let selected = std::env::args().nth(1);
    #[cfg(ledger_core)]
    if selected.as_deref() == Some("--registrations") {
        registrations::cases(&original, &end, &mut run)?;
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    #[cfg(ledger_core)]
    if selected.as_deref() == Some("--balances") {
        balances::cases(&original, &end, &mut run)?;
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--termination") {
        run(&original, 10_000, 0)?;
        for opcode in [0x60000000, 0x62000000] {
            for call in [ivm::syscalls::SYSCALL_EXIT, ivm::syscalls::SYSCALL_ABORT] {
                // Prepare none or all of the expected return fields before stopping. Only the
                // final protected return can make the Unit table available to the caller.
                for prefix in [0, end.len() - 1] {
                    let words = [&end[..prefix], &[opcode | call], &end[prefix..]].concat();
                    let image = workload(&original, &words, None);
                    for gas in [0, 9, 13, 14, 29, 30, 10_000] {
                        run(&image, gas, 16)?;
                    }
                }
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--state-records") {
        state_records::cases(&original, &end, &mut run)?;
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--state-scan") {
        state_scan::cases(&original, &end, &mut run)?;
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--state-count") {
        use ivm::pointer_abi::{PointerType, encode_tlv};
        use ivm::syscalls::*;
        let meta =
            ivm::ProgramMetadata::parse_for_profile(&original, IvmProfileId::BASELINE_ABI_V1)
                .unwrap();
        let mut cntr = meta.contract_interface.unwrap();
        cntr.states = vec![ivm::EmbeddedStateDescriptor {
            name: "balance".into(),
            ty: ivm::EmbeddedStateType::Bool,
        }];
        cntr.entrypoints[0].read_keys = vec!["state:balance".into()];
        cntr.entrypoints[0].write_keys = vec!["state:balance".into()];
        let mut base = original[..meta.header_len].to_vec();
        base.extend(cntr.encode_section());
        base.extend(&original[meta.code_offset..]);
        let call = |n| 0x62000000u32 | n;
        let path = |name: &str| {
            let path: iroha_model_base::state_path::StatePath = name.parse().unwrap();
            ivm_abi::codec::encode_canonical_norito(&path).unwrap()
        };
        let key = path("balance");
        let literal = |bytes: &[u8]| encode_tlv(PointerType::NoritoBytes, bytes).unwrap();
        for (query, changes) in [
            (literal(&key), vec![]),
            (literal(&key), vec![0x340a0000, call(SYSCALL_STATE_DEL)]),
            (
                literal(&key),
                vec![0x340a0000, 0x340b0001, call(SYSCALL_STATE_SET)],
            ),
            (literal(&path("other")), vec![]),
            (literal(&[0; 4]), vec![]),
            (encode_tlv(PointerType::Blob, &key).unwrap(), vec![]),
            (literal(&vec![0; 16440]), vec![]),
            (
                literal(&path("other")),
                vec![0x340a0000, call(SYSCALL_STATE_DEL)],
            ),
        ] {
            let mut words = changes;
            words.extend([0x340a0002, call(SYSCALL_STATE_COUNT), 0x20050a00]);
            words.extend_from_slice(&end);
            let image = literal_workload(
                &base,
                &words,
                &[literal(&key), literal(&bool_record(true)), query],
            );
            for seed in 43..=44 {
                for gas in [
                    // The first COUNT reaches prepare with 15 gas spent. The
                    // prefix minimum is 64. Each successive physical position
                    // then costs 76 (if present), 82, 82 and 83 gas.
                    0, 15, 78, 79, 154, 155, 160, 161, 236, 237, 242, 243, 318, 319, 325, 326, 401,
                    402, 475, 550, 10000,
                ] {
                    run(&image, gas, seed)?;
                }
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--state-writes") {
        use ivm::pointer_abi::{PointerType, encode_tlv};
        use ivm::syscalls::*;
        let meta =
            ivm::ProgramMetadata::parse_for_profile(&original, IvmProfileId::BASELINE_ABI_V1)
                .unwrap();
        let mut cntr = meta.contract_interface.unwrap();
        cntr.states = vec![ivm::EmbeddedStateDescriptor {
            name: "balance".into(),
            ty: ivm::EmbeddedStateType::Bool,
        }];
        #[derive(Clone, Copy, PartialEq)]
        enum Action {
            Set,
            Wildcard,
            RestoreAbsence,
            CorruptFrame,
            WrongSchema,
            WrongPath,
            EarlyExit,
            Delete,
            Read,
        }
        use Action::*;
        let literal = |bytes: &[u8]| encode_tlv(PointerType::NoritoBytes, bytes).unwrap();
        for action in [
            Set,
            Wildcard,
            RestoreAbsence,
            CorruptFrame,
            WrongSchema,
            WrongPath,
            EarlyExit,
            Delete,
            Read,
        ] {
            let logical = if action == WrongPath {
                "other"
            } else {
                "balance"
            };
            let path: iroha_model_base::state_path::StatePath = logical.parse().unwrap();
            let path = ivm_abi::codec::encode_canonical_norito(&path).unwrap();
            let key = if action == Wildcard {
                "*"
            } else {
                "state:balance"
            };
            cntr.entrypoints[0].read_keys = vec![key.into()];
            cntr.entrypoints[0].write_keys = if action == Read {
                vec![]
            } else {
                vec![key.into()]
            };
            let mut base = original[..meta.header_len].to_vec();
            base.extend(cntr.encode_section());
            base.extend(&original[meta.code_offset..]);
            let mut payload = bool_record(action != Wildcard);
            if action == CorruptFrame {
                payload[31] ^= 1;
            } else if action == WrongSchema {
                use ivm_abi::state_value::*;
                payload = norito::encode_canonical(&StateValueRecordV1 {
                    schema_hash: state_value_schema_hash_v1(b"another schema"),
                    atoms: vec![StateValueAtomV1::Bool(true)],
                })
                .unwrap();
            }
            let call = |n| 0x62000000u32 | n;
            let mut words = vec![];
            if action != Read {
                words.extend([0x340a0000, call(SYSCALL_STATE_DEL)]);
            }
            if !matches!(action, Delete | Read) {
                words.extend([0x340a0000, 0x340b0001, call(SYSCALL_STATE_SET)]);
            }
            words.extend([0x340a0000, call(SYSCALL_STATE_GET), 0x20050a00]);
            if action == RestoreAbsence {
                words.extend([0x340a0000, call(SYSCALL_STATE_DEL)]);
            }
            if action == EarlyExit {
                words.push(call(SYSCALL_EXIT));
            }
            words.extend_from_slice(&end);
            if action == Set {
                // At the raw limit the quote succeeds and the schema rejects
                // the non-Boolean value. One byte more must fail at quotation.
                for size in [STATE_MAX_VALUE_BYTES, STATE_MAX_VALUE_BYTES + 1] {
                    let image =
                        literal_workload(&base, &words, &[literal(&path), literal(&vec![0; size])]);
                    for gas in [200, 1_000_000] {
                        run(&image, gas, 40)?;
                    }
                }
            }
            let image = literal_workload(&base, &words, &[literal(&path), literal(&payload)]);
            if action != Read {
                run(&image, 10_000, 36)?;
            }
            for mutation in [1, 3, 33, 34] {
                run(&image, 10_000, mutation)?;
            }
            for seed in 40..=42 {
                for gas in [0, 90, 160, 230, 250, 280, 400, 500, 10_000] {
                    run(&image, gas, seed)?;
                }
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--state-reads") {
        use ivm::EmbeddedStateType::*;
        use ivm::pointer_abi::{PointerType, encode_tlv};
        let meta =
            ivm::ProgramMetadata::parse_for_profile(&original, IvmProfileId::BASELINE_ABI_V1)
                .unwrap();
        let mut cntr = meta.contract_interface.unwrap();
        let states = [
            Unit,
            Int,
            Decimal,
            Quantity,
            Bool,
            String,
            Bytes,
            DataSpaceId,
            AccountId,
            AssetDefinitionId,
            AssetId,
            NftId,
            DomainId,
            Name,
            Json,
        ];
        for (i, ty) in states.into_iter().enumerate() {
            cntr.states = vec![ivm::EmbeddedStateDescriptor {
                name: "balance".into(),
                ty,
            }];
            cntr.entrypoints[0].read_keys = vec![if i % 2 == 0 {
                "state:balance".into()
            } else {
                "*".into()
            }];
            let mut base = original[..meta.header_len].to_vec();
            base.extend(cntr.encode_section());
            base.extend(&original[meta.code_offset..]);
            let count = if i == 4 { 4 } else { 1 };
            for probe in 0..count {
                let path: iroha_model_base::state_path::StatePath = if probe == 1 {
                    "other"
                } else if probe == 2 {
                    "balance/00"
                } else {
                    "balance"
                }
                .parse()
                .unwrap();
                let mut encoded = ivm_abi::codec::encode_canonical_norito(&path).unwrap();
                if probe == 3 {
                    encoded[31] ^= 1;
                }
                let literal = encode_tlv(PointerType::NoritoBytes, &encoded).unwrap();
                for call in [
                    ivm::syscalls::SYSCALL_STATE_HAS,
                    ivm::syscalls::SYSCALL_STATE_LEN,
                ] {
                    let mut words = vec![
                        0x340a0000,
                        0x200b002a,
                        0x62000000 | call,
                        0x20050a00,
                        0x200d0b00,
                    ];
                    words.extend_from_slice(&end);
                    let image = literal_workload(&base, &words, std::slice::from_ref(&literal));
                    if i == 4 && probe == 0 {
                        for mismatch in 33..=35 {
                            run(&image, 10_000, mismatch)?;
                        }
                    }
                    for mode in 30..=32 {
                        run(&image, 10_000, mode)?;
                        if i == 4 && probe == 0 {
                            let quote = 16 + encoded.len() as u64;
                            for gas in quote..=quote + 25 {
                                run(&image, gas, mode)?;
                            }
                        }
                    }
                }
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--entry-values") {
        use iroha_data_model::smart_contract::entrypoint::{
            EntrypointArgumentFieldV1, EntrypointArgumentRecordV1, EntrypointArgumentSchemaV1,
            EntrypointValueAtomV1, entrypoint_argument_schema_hash_v1,
        };
        use iroha_data_model::smart_contract::entrypoint::{
            EntrypointValueKindV1 as Kind, EntrypointValueTypeNodeV1 as Node, EntrypointValueTypeV1,
        };
        use ivm::pointer_abi::{PointerType, encode_tlv};
        use ivm::syscalls::{SYSCALL_VALUE_ENCODE, SYSCALL_VALUE_TO_STRING};
        for count in 1..=2 {
            let ty = EntrypointValueTypeV1 {
                nodes: vec![Node::Leaf(Kind::Bool)],
            };
            let schema = EntrypointArgumentSchemaV1 {
                fields: (0..count)
                    .map(|i| EntrypointArgumentFieldV1 {
                        name: format!("flag{i}"),
                        ty: ty.clone(),
                    })
                    .collect(),
            };
            let bytes = ivm_abi::codec::encode_canonical_norito(&schema).unwrap();
            for bad_hash in [false, true] {
                let mut schema_hash = entrypoint_argument_schema_hash_v1(&bytes);
                if bad_hash {
                    schema_hash[0] ^= 1;
                }
                let record = EntrypointArgumentRecordV1 {
                    schema_hash,
                    atoms: (0..count)
                        .map(|i| EntrypointValueAtomV1::Bool(i == 0))
                        .collect(),
                };
                let original_record = ivm_abi::codec::encode_canonical_norito(&record).unwrap();
                let mut words = vec![
                    0x340a0000,
                    0x340b0001,
                    0x62000000 | ivm::syscalls::SYSCALL_DECODE_ARGUMENT_RECORD,
                    0x20050a00,
                ];
                words.extend_from_slice(&end);
                let image = literal_workload(
                    &original,
                    &words,
                    &[
                        encode_tlv(PointerType::NoritoBytes, &original_record).unwrap(),
                        encode_tlv(PointerType::NoritoBytes, &bytes).unwrap(),
                    ],
                );
                run(&image, 2_000_000, 74)?;
                run(&image, 1000, 74)?;
            }
        }
        use ivm_abi::{
            json::{JsonConstructionNodeV1 as J, JsonConstructionSchemaV1},
            state_value::{StateValueKindV1, StateValueNodeV1, StateValueSchemaV1},
        };
        let shape = JsonConstructionSchemaV1 {
            nodes: vec![
                J::Object {
                    keys: vec!["x".into()],
                },
                J::Value {
                    schema: StateValueSchemaV1 {
                        nodes: vec![StateValueNodeV1::Leaf(StateValueKindV1::Bool)],
                    },
                },
            ],
        };
        let encoded = ivm_abi::codec::encode_canonical_norito(&shape).unwrap();
        for tag in [PointerType::NoritoBytes, PointerType::Blob] {
            for word in [0, 1, 2] {
                let mut words = vec![
                    0x20080c00,
                    0x200a0008,
                    0x620000f0,
                    0x200c0a00,
                    0x20050000 | word,
                    0x310c0500,
                    0x340a0000,
                    0x200b0c00,
                    0x200c0001,
                    0x62000000 | ivm::syscalls::SYSCALL_JSON_BUILD,
                    0x20050a00,
                    0x200c0800,
                ];
                words.extend_from_slice(&end);
                let image =
                    literal_workload(&original, &words, &[encode_tlv(tag, &encoded).unwrap()]);
                run(&image, 2000, 74)?;
                run(&image, 150, 74)?;
            }
        }
        for op in [SYSCALL_VALUE_ENCODE, SYSCALL_VALUE_TO_STRING] {
            for (kind, word) in [
                (Kind::Bool, 0),
                (Kind::Bool, 1),
                (Kind::Bool, 2),
                (Kind::String, 0),
            ] {
                let schema = EntrypointValueTypeV1 {
                    nodes: vec![Node::Leaf(kind)],
                };
                let original_schema = ivm_abi::codec::encode_canonical_norito(&schema).unwrap();
                for wrong in [false, true] {
                    let tag = if wrong {
                        PointerType::Blob
                    } else {
                        PointerType::NoritoBytes
                    };
                    let mut literals = vec![encode_tlv(tag, &original_schema).unwrap()];
                    // The result word is write-only until return. Allocate a separate public table.
                    let load = if kind == Kind::String {
                        literals.push(encode_tlv(PointerType::Blob, b"public value").unwrap());
                        0x34050001
                    } else {
                        0x20050000 | word
                    };
                    let mut words = vec![
                        0x20080c00,
                        0x200a0008,
                        0x620000f0,
                        0x200c0a00,
                        load,
                        0x310c0500,
                        0x340a0000,
                        0x200b0c00,
                        0x200c0001,
                        0x62000000 | op,
                        0x20050a00,
                        0x200c0800,
                    ];
                    words.extend_from_slice(&end);
                    let image = literal_workload(&original, &words, &literals);
                    run(&image, 2000, 74)?;
                    if !wrong {
                        run(&image, 150, 74)?;
                    }
                }
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--json-values") {
        use ivm::pointer_abi::{PointerType, encode_tlv};
        use ivm::syscalls::*;
        let key = ivm_abi::codec::encode_canonical_norito(
            &"b".parse::<iroha_model_base::name::Name>().unwrap(),
        )
        .unwrap();
        let name = encode_tlv(PointerType::Name, &key).unwrap();
        for _ in 0..4 {
            let keys =
                iroha_crypto::KeyPair::random_with_algorithm(iroha_crypto::Algorithm::Ed25519);
            let account = iroha_data_model::account::AccountId::new(keys.public_key().clone());
            let id = encode_tlv(
                PointerType::AccountId,
                &norito::encode_canonical(&account).unwrap(),
            )
            .unwrap();
            for (op, text) in [
                (
                    SYSCALL_JSON_GET_ACCOUNT_ID,
                    format!(r#"{{"b":"{account}"}}"#),
                ),
                (SYSCALL_JSON_SET_ACCOUNT_ID, "{}".to_string()),
            ] {
                let json = iroha_primitives::json::Json::from_raw_json(text).unwrap();
                let object =
                    encode_tlv(PointerType::Json, &norito::encode_canonical(&json).unwrap())
                        .unwrap();
                let mut words = vec![
                    0x20080c00,
                    0x340a0000,
                    0x340b0001,
                    0x340c0002,
                    0x62000000 | op,
                    0x20050a00,
                    0x200c0800,
                ];
                words.extend_from_slice(&end);
                let image = literal_workload(
                    &original,
                    &words,
                    &[object.clone(), name.clone(), id.clone()],
                );
                run(&image, 2_000_000, 74)?;
                run(&image, 50_000, 74)?;
                let wrong =
                    literal_workload(&original, &words, &[object.clone(), name.clone(), object]);
                run(&wrong, 2_000_000, 74)?;
            }
        }
        for (op, text) in [
            (SYSCALL_JSON_OBJECT, "{}"),
            (SYSCALL_JSON_ENCODE, "true"),
            (SYSCALL_JSON_DECODE, "null"),
            (SYSCALL_JSON_SET_I64, "{}"),
            (SYSCALL_JSON_GET_JSON, r#"{"b":["\u001f",1e+20]}"#),
            (
                SYSCALL_JSON_GET_ASSET_DEFINITION_ID,
                r#"{"b":"6pEP9RjNoZ7beWkT3pLfKoM1dyfi"}"#,
            ),
            (SYSCALL_JSON_GET_NFT_ID, r#"{"b":"fox$birds.red"}"#),
            (SYSCALL_JSON_GET_NAME, r#"{"b":"balance"}"#),
            (SYSCALL_JSON_GET_BLOB_HEX, r#"{"b":"0xab"}"#),
            (SYSCALL_JSON_GET_INT, r#"{"b":"-17"}"#),
            (SYSCALL_JSON_GET_DECIMAL, r#"{"b":"-0.5"}"#),
            (SYSCALL_JSON_GET_QUANTITY, r#"{"b":"1.5"}"#),
            (SYSCALL_JSON_GET_STRING, r#"{"b":"value"}"#),
            (SYSCALL_JSON_GET_BOOL, r#"{"b":true}"#),
        ] {
            let ty = if op == SYSCALL_JSON_DECODE {
                PointerType::NoritoBytes
            } else {
                PointerType::Json
            };
            let values = [
                text.to_owned(),
                "{}".to_owned(),
                format!("\"{}\"", "x".repeat(32720)),
                format!("\"{}\"", "x".repeat(32721)),
            ];
            for (index, text) in values.into_iter().enumerate() {
                let json = iroha_primitives::json::Json::from_raw_json(text).unwrap();
                let payload = ivm_abi::codec::encode_canonical_norito(&json).unwrap();
                if index >= 2 {
                    assert_eq!(payload.len(), 32768 + index - 2);
                }
                let mut words = vec![
                    0x20080c00,
                    0x340a0000,
                    0x340b0001,
                    0x200c0007,
                    0x62000000 | op,
                    0x20050a00,
                    0x200c0800,
                ];
                words.extend_from_slice(&end);
                let image = literal_workload(
                    &original,
                    &words,
                    &[encode_tlv(ty, &payload).unwrap(), name.clone()],
                );
                run(&image, 2_000_000, 74)?;
                if index == 0 {
                    run(&image, 50_000, 74)?;
                    let wrong = literal_workload(
                        &original,
                        &words,
                        &[
                            encode_tlv(PointerType::Blob, &payload).unwrap(),
                            name.clone(),
                        ],
                    );
                    run(&wrong, 2_000_000, 74)?;
                }
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--pointer-codecs") {
        use ivm::pointer_abi::{PointerType, encode_tlv};
        let name = ivm_abi::codec::encode_canonical_norito(
            &"balance".parse::<iroha_model_base::name::Name>().unwrap(),
        )
        .unwrap();
        let mut broken = name.clone();
        broken[31] ^= 1;
        let typed = encode_tlv(PointerType::Name, &name).unwrap();
        let mut corrupted = typed.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        let packed = |v: &[u8]| encode_tlv(PointerType::NoritoBytes, v).unwrap();
        let selector = PointerType::Name as u32;
        let blob = encode_tlv(PointerType::Blob, b"ledger").unwrap();
        for (literal, operations, bound, hosts) in [
            (
                blob.clone(),
                vec![
                    0x6200005d,
                    0x200b0000 | PointerType::Blob as u32,
                    0x6200005e,
                ],
                16 + blob.len() as u64,
                &[0, 19][..],
            ),
            (
                packed(&typed),
                vec![0x200b0000 | selector, 0x6200005e],
                16 + typed.len() as u64,
                &[0, 19][..],
            ),
            (
                packed(&typed),
                vec![0x200b0000 | PointerType::Blob as u32, 0x6200005e],
                16 + typed.len() as u64,
                &[0, 19][..],
            ),
            (
                packed(&corrupted),
                vec![0x200b0000, 0x6200005e],
                16 + typed.len() as u64,
                &[0, 19][..],
            ),
            (
                packed(&name),
                vec![0x6200005c],
                65552 + name.len() as u64,
                &[19][..],
            ),
            (
                packed(&broken),
                vec![0x6200005c],
                65552 + name.len() as u64,
                &[19][..],
            ),
        ] {
            let mut words = vec![0x340a0000];
            words.extend(operations);
            words.push(0x20050a00);
            words.extend_from_slice(&end);
            let image = literal_workload(&original, &words, &[literal]);
            for gas in [0, 10, 100_000].into_iter().chain(bound + 9..=bound + 16) {
                for &host in hosts {
                    run(&image, gas, host)?;
                }
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--state-path") {
        use ivm::pointer_abi::{PointerType, encode_tlv};
        let good = ivm_abi::codec::encode_canonical_norito(
            &"balance".parse::<iroha_model_base::name::Name>().unwrap(),
        )
        .unwrap();
        let unicode = ivm_abi::codec::encode_canonical_norito(
            &"預金".parse::<iroha_model_base::name::Name>().unwrap(),
        )
        .unwrap();
        let mut bad_crc = good.clone();
        bad_crc[31] ^= 1;
        let mut wrong_schema = good.clone();
        wrong_schema[6] ^= 1;
        let mut decomposed =
            ivm_abi::codec::encode_canonical_norito(&"e\u{301}".to_owned()).unwrap();
        decomposed[6..22].copy_from_slice(&good[6..22]);
        let fixtures = [
            (PointerType::Name, good.clone()),
            (PointerType::Name, unicode),
            (PointerType::Name, bad_crc),
            (PointerType::Name, wrong_schema),
            (PointerType::Name, decomposed),
            (PointerType::Blob, good),
            (PointerType::Name, vec![0; 311]),
        ];
        for (index, (kind, frame)) in fixtures.into_iter().enumerate() {
            let mut words = vec![0x340a0000, 0x62010037, 0x20050a00];
            words.extend_from_slice(&end);
            let image = literal_workload(&original, &words, &[encode_tlv(kind, &frame).unwrap()]);
            if matches!(index, 2..=4 | 6) {
                run(&image, 10_000, 20)?;
                continue;
            }
            // Root setup, LTL load and dispatch are priced before the fixed host reservation.
            let bound =
                16 + frame.len() as u64 + ivm::syscalls::STATE_MAP_MAX_BASE_FRAME_BYTES as u64;
            for gas in [
                0,
                10,
                bound,
                bound + 10,
                bound + 11,
                bound + 12,
                bound + 13,
                bound + 14,
                10_000,
            ] {
                for host in [0, 19] {
                    run(&image, gas, host)?;
                }
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if matches!(
        selected.as_deref(),
        Some("--decimal-family" | "--quantity-family")
    ) {
        use iroha_primitives::numeric::{Numeric, Quantity};
        let decimal = |n: i64, scale: u32| {
            ivm_abi::numeric_tlv::encode_decimal(&Numeric::new(n, scale)).unwrap()
        };
        let quantity = |n: i64, scale: u32| {
            let value = Quantity::from_canonical_numeric(Numeric::new(n, scale)).unwrap();
            ivm_abi::numeric_tlv::encode_quantity(&value).unwrap()
        };
        let numbers = if selected.as_deref() == Some("--quantity-family") {
            0x10140..=0x10150u32
        } else {
            0x10120..=0x10130u32
        };
        for number in numbers {
            for refused in [false, true] {
                let fused = matches!(number, 0x10130 | 0x10150);
                let binary = matches!(number,0x10122..=0x1012c | 0x10143..=0x1014f) || fused;
                let mut literals = vec![if number == 0x10140 {
                    int_literal(3)
                } else if number == 0x10141 {
                    decimal(35, 1)
                } else if number >= 0x10142 {
                    quantity(35, 1)
                } else if number == 0x10120 {
                    int_literal(-3)
                } else if number == 0x1012d && !refused {
                    decimal(-3, 0)
                } else {
                    decimal(-35, 1)
                }];
                let mut words = vec![
                    0x20080c00, 0x340a0000, 0x200b0000, 0x200c0000, 0x200d0000, 0x200e0000,
                    0x200f0000,
                ];
                if binary {
                    literals.push(if matches!(number,0x10143..=0x10144 | 0x10148..=0x1014f) {
                        quantity(2, 0)
                    } else {
                        decimal(2, 0)
                    });
                    words.push(0x340b0001);
                }
                if fused {
                    literals.extend([decimal(3, 0), int_literal(1)]);
                    words.extend([0x340c0002, 0x340d0003, 0x200e0004]);
                } else if matches!(number, 0x10126 | 0x10147 | 0x10149) {
                    literals.push(int_literal(1));
                    words.extend([0x340c0002, 0x200d0004]);
                } else if number == 0x1012f {
                    words.push(0x200d0004);
                }
                if refused {
                    // Each entry still authenticates. Only the reached operand has the wrong nominal type.
                    if matches!(number, 0x10120 | 0x10140) {
                        literals[0] = decimal(1, 0);
                    } else {
                        literals[0] = int_literal(1);
                    }
                }
                words.extend([0x62000000 | number, 0x20050a00, 0x200c0800]);
                words.extend_from_slice(&end);
                let image = literal_workload(&original, &words, &literals);
                for gas in [10, 420, 850, 100_000] {
                    run(&image, gas, 0)?;
                }
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--int-family") {
        for number in 0x10100..=0x1011au32 {
            let constructor = number <= 0x10101;
            let unary = matches!(number, 0x10102..=0x10104 | 0x10110 | 0x10114 | 0x10115);
            for (left, right, mode) in [(13, 3, 0), (-13, 0, 0), (-13, -3, 1), (7, -2, 3)] {
                let literals = if constructor {
                    vec![]
                } else if unary {
                    vec![int_literal(left)]
                } else {
                    vec![int_literal(left), int_literal(right)]
                };
                let mut words = vec![0x20080c00, 0x200c0000, 0x200d0000, 0x200e0000 | mode];
                if constructor {
                    words.push(0x200a0000 | u32::from(left as u8));
                } else {
                    words.push(0x340a0000);
                }
                words.push(if constructor || unary {
                    0x200b0000
                } else {
                    0x340b0001
                });
                words.extend([0x62000000 | number, 0x20050a00, 0x200c0800]);
                words.extend_from_slice(&end);
                let image = literal_workload(&original, &words, &literals);
                for gas in [10, 420, 850, 100_000] {
                    run(&image, gas, 0)?;
                }
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--int-words") {
        // Both constructors run on original signed contract entrypoints, including -1 as unsigned.
        for call in [0x62010100, 0x62010101] {
            for immediate in [0u32, 0x7f, 0x80, 0xff] {
                let setup = [0x200a0000 | immediate, 0x200b0041, call, 0x20050a00];
                let words = [setup.as_slice(), end.as_slice()].concat();
                let image = workload(&original, &words, None);
                for gas in [10, 390, 394, 399, 403, 560, 590, 10_000] {
                    run(&image, gas, 0)?;
                }
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--chain-id") {
        for instructions in [
            vec![0x62010020, 0x20050a00],
            vec![0x62010020, 0x62000077, 0x20050a00],
            vec![0x62010020, 0x62010020, 0x20050a00],
        ] {
            let words = [instructions.as_slice(), end.as_slice()].concat();
            let image = workload(&original, &words, None);
            for gas in [0, 8, 30, 36, 44, 92, 10_000] {
                run(&image, gas, 0)?;
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if matches!(selected.as_deref(), Some("--sm4-ccm" | "--sm4-gcm")) {
        signed_aead(
            selected.as_deref() == Some("--sm4-gcm"),
            &original,
            &end,
            &mut run,
        )?;
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    run(&original, 10_000, 0)?;
    if std::env::args().nth(1).as_deref() != Some("one") {
        for gas in [0, 7, 8, 9, 11, 12, 13, 14, 15, 16, 17, 24, 25] {
            run(&original, gas, 0)?;
        }
        for mutation in 1..=7 {
            run(&original, 10_000, mutation)?;
        }
        for (n, length) in [
            (0x90, 0),
            (0x96, 1),
            (0x97, 64),
            (0x98, 127),
            (0x99, 135),
            (0x9a, 137),
        ] {
            let data = (0..length).map(|i| (i * 17 + 3) as u8).collect::<Vec<_>>();
            let words = [vec![0x340a0000, 0x60000000 | n, 0x20050a00], end.to_vec()].concat();
            let image = workload(&original, &words, Some(&data));
            run(&image, 10_000, 0)?;
            run(&image, 20, 0)?;
        }
        // These DefaultHost operations share the protected result-table allocation and leave
        // the caller's protected registers intact. Exercise both SCALL encodings.
        for (call, argument, literal) in [
            (0xf0, 0x200a0009, None),
            (0xf5, 0x200a0000, None),
            (0xfe, 0x200a0000, None),
            (0x77, 0x340a0000, Some(&b"ledger"[..])),
            (0xe0, 0x340a0000, Some(&b"input"[..])),
        ] {
            for opcode in [0x60000000, 0x62000000] {
                let words = [vec![argument, opcode | call, 0x20050a00], end.to_vec()].concat();
                let image = workload(&original, &words, literal);
                let control = if call == 0xfe { 9 } else { 0 };
                run(&image, 10_000, control)?;
                run(&image, 12, control)?;
            }
        }
        for (word, expected) in [
            (0x600000a8, 13),
            (0x620000a8, 13),
            (0x62010021, 12),
            (0x62010022, 13),
        ] {
            let words = [vec![0x200a0009, word, 0x20050a00], end.to_vec()].concat();
            let image = workload(&original, &words, None);
            for budget in [0, 1, 8, 9, 16, 23, 24, 25, 26, 27, 28, 29, 30, 32, 10_000] {
                run(&image, budget, expected)?;
            }
        }
        signed_aead(false, &original, &end, &mut run)?;
        signed_aead(true, &original, &end, &mut run)?;
        let publish_then_measure = [
            vec![0x340a0000, 0x600000e0, 0x62000077, 0x20050a00],
            end.to_vec(),
        ]
        .concat();
        run(
            &workload(
                &original,
                &publish_then_measure,
                Some(b"retained input view"),
            ),
            10_000,
            0,
        )?;
        let chained = [
            vec![0x340a0000, 0x60000096, 0x62000099, 0x20050a00],
            end.to_vec(),
        ]
        .concat();
        run(
            &workload(&original, &chained, Some(b"hash an allocated Blob")),
            10000,
            0,
        )?;
        for (scheme, alg) in [
            (1u32, iroha_crypto::Algorithm::Ed25519),
            (2, iroha_crypto::Algorithm::Secp256k1),
            (3, iroha_crypto::Algorithm::MlDsa),
        ] {
            let signing = iroha_crypto::KeyPair::from_seed(vec![scheme as u8; 32], alg);
            let message = b"signed contract signature precompile";
            let expected = iroha_crypto::Signature::new(signing.private_key(), message);
            for authentic in [true, false] {
                let mut sig = expected.payload().to_vec();
                if !authentic {
                    sig[0] ^= 1;
                }
                let literals: Vec<_> = [
                    message.as_slice(),
                    sig.as_slice(),
                    signing.public_key().to_bytes().1,
                ]
                .into_iter()
                .map(|bytes| {
                    ivm::pointer_abi::encode_tlv(ivm::pointer_abi::PointerType::Blob, bytes)
                        .unwrap()
                })
                .collect();
                for direct in [false, true] {
                    let opcode = match scheme {
                        1 => 0x87,
                        2 => 0x89,
                        3 => 0x8a,
                        _ => unreachable!(),
                    };
                    let verify = if direct {
                        opcode << 24 | 12 << 16 | 10 << 8 | 11
                    } else {
                        0x620000fc
                    };
                    let capture = if direct { 0x20050c00 } else { 0x20050a00 };
                    let words = [
                        vec![
                            0x20080c00,
                            0x340a0000,
                            0x340b0001,
                            0x340c0002,
                            0x200d0000 | scheme,
                            verify,
                            capture,
                            0x200c0800,
                        ],
                        end.to_vec(),
                    ]
                    .concat();
                    let image = literal_workload(&original, &words, &literals);
                    run(&image, 25000, if authentic { 10 } else { 11 })?;
                    run(&image, 30, 0)?;
                }
            }
        }
        // Exercise the public value utilities with the complete signed original, including
        // nulls, raw literals, separately allocated but equal envelopes and malformed types.
        use ivm::pointer_abi::{PointerType, encode_tlv};
        let text = encode_tlv(PointerType::Blob, "Iroha 葉".as_bytes()).unwrap();
        let bytes = encode_tlv(PointerType::Blob, &[0xf0, 0x80, 0x80, 0x80]).unwrap();
        let carrier = encode_tlv(PointerType::NoritoBytes, "Iroha 葉".as_bytes()).unwrap();
        let empty = encode_tlv(PointerType::Blob, b"").unwrap();
        let values = [text.clone(), bytes, carrier, empty, text];
        for (operation, setup) in [
            (0x5f, vec![]),                                   // two nulls
            (0x5f, vec![0x340a0000]),                         // non-null and null
            (0x5f, vec![0x340b0000]),                         // null and non-null
            (0x5f, vec![0x340a0000, 0x200b0a00]),             // charge the same pointer once
            (0x5f, vec![0x340a0000, 0x340b0004]),             // distinct equal literals
            (0x5f, vec![0x340a0000, 0x340b0001]),             // different payloads
            (0x5f, vec![0x340a0000, 0x340b0002]),             // different types, same payload
            (0x5f, vec![0x340a0000, 0x600000e0, 0x340b0004]), // INPUT and code
            (
                0x5f,
                vec![0x340a0000, 0x600000e0, 0x200b0a00, 0x340a0004, 0x600000e0],
            ),
            (0x5f, vec![0x200a0001]),                // non-envelope address
            (0x10052, vec![0x340a0000]),             // valid UTF-8 returns its original pointer
            (0x10052, vec![0x340a0001]),             // overlong UTF-8 returns zero
            (0x10052, vec![0x340a0003]),             // empty Blob
            (0x10052, vec![0x340a0000, 0x600000e0]), // INPUT
            (0x10052, vec![0x340a0002]),             // typed carrier cannot stand for a Blob
            (0x10052, vec![]),
            (0x10028, vec![0x340a0000]),
            (0x10028, vec![0x340a0002]), // a fresh NoritoBytes, even for a NoritoBytes input
            (0x10028, vec![0x340a0002, 0x600000e0]),
            (0x10028, vec![]),
            (0x10051, vec![0x340a0000, 0x340b0001]), // Blob + Blob
            (0x10051, vec![0x340a0003, 0x340b0003]), // two empty Blobs
            (0x10051, vec![0x340a0000, 0x600000e0, 0x200b0a00]), // aliased INPUT args
            (0x10051, vec![0x340a0000, 0x340b0002]), // invalid right-hand type
            (0x10051, vec![]),
        ] {
            let words = [
                setup,
                vec![0x62000000 | operation, 0x20050a00],
                end.to_vec(),
            ]
            .concat();
            let image = literal_workload(&original, &words, &values);
            for gas in [13, 22, 49, 10000] {
                run(&image, gas, 0)?;
            }
        }
        let wrong_count = [0x310c0000, 0x200a0c00, 0x200b0002, 0x48000100];
        run(&workload(&original, &wrong_count, None), 10_000, 0)?;
        let uninitialized = [0x200a0c00, 0x200b0001, 0x48000100];
        run(&workload(&original, &uninitialized, None), 10_000, 0)?;
        // Reuse the live r12 for an independent store, then return the original but
        // unwritten allocation. The initialized word belongs to the frame, not the register.
        let other_store = [
            vec![0x20080c00, 0x200c0c08, 0x310c0000, 0x200c0800],
            end[1..].to_vec(),
        ]
        .concat();
        run(&workload(&original, &other_store, None), 10_000, 0)?;
        let wrong_value = [vec![0x20050001, 0x310c0500], end[1..].to_vec()].concat();
        run(&workload(&original, &wrong_value, None), 10_000, 0)?;
        let missing_host = [vec![0x600000f6], end.to_vec()].concat();
        run(&workload(&original, &missing_host, None), 10_000, 8)?;
    }
    io::stdout().write_all(&0u64.to_le_bytes())?;
    eprintln!("{cases}");
    Ok(())
}
