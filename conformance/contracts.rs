//! Execute stock Rust signed contract fixtures and emit exclusively public comparison records.
//! The harness prepends the original contract_artifact function from Iroha's binding test.
use ivm::{IvmProfileId, Memory, VMError, VmTrap};
use std::io::{self, Write};

fn signed_case(image: &[u8], gas: u64, mutation: u64, ordinal: usize) -> io::Result<()> {
    let verified = if mutation == 9 || mutation == 17 || mutation == 20 {
        let reason =
            ivm::verify_contract_artifact_for_profile(image, IvmProfileId::BASELINE_ABI_V1)
                .unwrap_err();
        if mutation == 9 || mutation == 20 {
            let syscall = if mutation == 9 { "0x0000fe" } else { "0x0000a9" };
            assert!(
                reason
                    .to_string()
                    .contains(&format!("under-reports transitively reachable Dynamic syscall {syscall}"))
            );
        } else {
            let mut refused = ivm::IVM::new(gas);
            assert!(
                refused
                    .load_program_for_profile(image, IvmProfileId::BASELINE_ABI_V1)
                    .is_err()
            );
        }
        ivm::verify_contract_artifact_for_profile(
            &contract_artifact(),
            IvmProfileId::BASELINE_ABI_V1,
        )
        .unwrap()
    } else {
        ivm::verify_contract_artifact_for_profile(image, IvmProfileId::BASELINE_ABI_V1).unwrap()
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
    if mutation == 9 || mutation == 17 || mutation == 20 {
        manifest.code_hash = Some(ivm::contract_code_hash(image));
    }
    if mutation == 6 {
        manifest.compiler_fingerprint = Some("another compiler".to_owned());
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
    if mutation == 18 { name = b"fired".to_vec(); }
    if mutation == 19 { name = b"no_event".to_vec(); }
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
    let mut vm = ivm::IVM::new(gas);
    vm.set_host(host);
    #[cfg(ledger_inputs)]
    if mutation == 18 || mutation == 19 {
        vm.set_host(core_input_context::configured(if mutation == 18 { 2 } else { 1 }));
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
        17 => 400,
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
            vm.select_entrypoint(std::str::from_utf8(&name).unwrap()).unwrap();
            match vm.run() {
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
                Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
                Err(VMError::Trap(VmTrap::MemoryOutOfBounds)) => 401,
                Err(VMError::Trap(VmTrap::SyscallOutOfGas { phase, .. })) => 100 + u64::from(phase),
                Err(VMError::Trap(VmTrap::PointerAbiFault(fault))) => 200 + fault.tag(),
                Err(VMError::Trap(VmTrap::NumericFault(fault))) => 300 + fault.tag(),
                Err(VMError::Trap(VmTrap::AssertionFailed)) => 2,
                Err(VMError::Trap(VmTrap::DecodeError)) => 10,
                Err(VMError::Trap(VmTrap::NoritoInvalid)) => 11,
                Err(VMError::Trap(VmTrap::PermissionDenied)) => 402,
                Err(VMError::Deferred(ivm::error::VmDeferral::SyscallGasQuoteExceeded {
                    quoted,
                    actual,
                })) => {
                    assert_eq!(actual, 32);
                    12 + quoted
                }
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
    ] {
        out.write_all(&f.to_le_bytes())?;
    }
    for v in [&bytes, &frame, &name, &public, &signature, &hash] {
        out.write_all(v)?;
    }
    for (start, span) in [(Memory::HEAP_START, 16), (Memory::INPUT_START, if mutation == 18 || mutation == 19 { 256 } else { 160 })] {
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
    if selected.as_deref() == Some("--child-access") {
        for encoding in [0x60000000, 0x62000000] {
            let code = [vec![encoding | 0xa9], end.to_vec()].concat();
            let artifact = workload(&original, &code, None);
            for gas in [0, 1, 17, 1_000_000] {
                run(&artifact, gas, 20)?;
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    #[cfg(ledger_inputs)]
    if selected.as_deref() == Some("--signed-public-inputs") {
        use ivm::pointer_abi::{PointerType, encode_tlv};
        let metadata = ivm::ProgramMetadata::parse_for_profile(&original, IvmProfileId::BASELINE_ABI_V1).unwrap();
        let mut interface = metadata.contract_interface.unwrap();
        for (selector, mutation) in [("fired", 18), ("no_event", 19)] {
            interface.entrypoints[0].name = selector.to_owned();
            let mut scaffold = interface.encode_section_with_prefix(original[..metadata.header_len].to_vec());
            scaffold.extend(&original[metadata.code_offset..]);
            for text in ["trigger_event_json", "alpha", "broken"] {
                let name = text.parse().unwrap();
                let payload = ivm::codec::encode_canonical_norito(&name).unwrap();
                let _ = ivm::host::DefaultHost::new().with_public_inputs([(name, Vec::new())].into_iter().collect());
                let literal = encode_tlv(PointerType::NoritoBytes, &payload).unwrap();
                for encoding in [0x60000000, 0x62000000] {
                    let prefix = [0x340a0000, 0x6000005c, encoding | 0xf1, 0x20050a00];
                    let words = [prefix.as_slice(), end.as_slice()].concat();
                    for gas in [0, 11, 140, 255, 420, 1000, 10_000, 5_000_000] {
                        run(&literal_workload(&scaffold, &words, std::slice::from_ref(&literal)), gas, mutation)?;
                    }
                }
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--root-frames") {
        let parsed =
            ivm::ProgramMetadata::parse_for_profile(&original, IvmProfileId::BASELINE_ABI_V1)
                .unwrap();
        let mut interface = parsed.contract_interface.unwrap();
        for size in [
            0u32,
            1,
            8,
            15,
            16,
            17,
            32,
            65_520,
            65_536,
            65_552,
            80_000,
            80_016,
            4_194_288,
            4_194_304,
            4_194_320,
            u32::MAX,
        ] {
            interface.callables[0].frame_bytes = size;
            let mut image =
                interface.encode_section_with_prefix(original[..parsed.header_len].to_vec());
            // Make the incoming protected SP observable in a scratch result register.
            image.extend(0x20051f00u32.to_le_bytes());
            image.extend_from_slice(&original[parsed.code_offset..]);
            if !size.is_multiple_of(16) || size > 4_194_304 {
                run(&image, 40_000, 17)?;
                continue;
            }
            let ready = 8 + u64::from(size) / 8 + 1;
            for gas in [
                0,
                7,
                8,
                ready - 1,
                ready,
                ready + 1,
                ready + 32,
                20_000,
                1_048_576,
            ] {
                run(&image, gas, 0)?;
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--int-comparisons") {
        let negative = ivm_abi::numeric_tlv::encode_int(&(-129i64).into()).unwrap();
        let positive = ivm_abi::numeric_tlv::encode_int(&128i64.into()).unwrap();
        let literals = [negative, positive];
        for number in 0x01010au32..=0x01010f {
            // A literal start, its neighbour, the same pointer twice and a null operand.
            for right in [0x340b0001, 0x340b0000, 0x200b0000] {
                let setup = [0x340a0000, right, 0x62000000 | number, 0x20050a00];
                let words = [setup.as_slice(), end.as_slice()].concat();
                let image = literal_workload(&original, &words, &literals);
                for gas in [16, 410, 550, 700, 10_000] {
                    run(&image, gas, 0)?;
                }
            }
        }
        for number in [0x010102u32, 0x010103] {
            for (literal, mode, reserved) in [(0, 0, 0), (0, 1, 0), (1, 0, 0), (1, 2, 0), (0, 2, 1)]
            {
                // Preserve the protected result slot in r8 while r12 is a reserved argument.
                let setup = [
                    0x20080c00,
                    0x340a0000 | literal,
                    0x200b0000,
                    0x200c0000 | reserved,
                    0x200d0000,
                    0x200e0000 | mode,
                    0x62000000 | number,
                    0x20050a00,
                    0x200c0800,
                ];
                let words = [setup.as_slice(), end.as_slice()].concat();
                let image = literal_workload(&original, &words, &literals);
                for gas in [17, 412, 550, 10_000] {
                    run(&image, gas, 0)?;
                }
            }
        }
        io::stdout().write_all(&0u64.to_le_bytes())?;
        eprintln!("{cases}");
        return Ok(());
    }
    if selected.as_deref() == Some("--termination") {
        for call in [0x60000001, 0x62000001, 0x60000002, 0x62000002] {
            for setup in [vec![0x200a00ff], end[..3].to_vec()] {
                // Even fully initialized public outputs need a protected return to commit.
                let words = [setup.as_slice(), &[call], end.as_slice()].concat();
                let image = workload(&original, &words, None);
                for gas in [0, 8, 9, 14, 15, 30, 31, 32, 33, 1000] {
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
