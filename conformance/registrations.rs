//! Use the ledger CoreHost, which retains instructions until the transaction owner applies them.
use iroha_core::smartcontracts::ivm::host::{CoreHost, HostOutputLimits};
use iroha_data_model::account::AccountId;
use ivm::pointer_abi::{PointerType, encode_tlv};
use std::io::{self, Write};

pub fn install(vm: &mut ivm::IVM, authority: AccountId, mode: u64) {
    let mut host = CoreHost::new(authority);
    let limits = match mode {
        76 => (1, 476),
        77 => (2, 475),
        78 => (0, 0),
        79 => (0, 237),
        80 => (0, 238),
        _ => (2, 476),
    };
    host.restrict_output_limits(HostOutputLimits::new(limits.0, limits.1));
    vm.set_host(host);
}

pub fn write(vm: &mut ivm::IVM, returned: bool, out: &mut impl Write) -> io::Result<()> {
    let host = vm
        .host_mut_any()
        .unwrap()
        .downcast_mut::<CoreHost>()
        .unwrap();
    // Failed attempts are discarded wholesale before the ledger can consume them.
    let (count, size, queue) = if returned {
        (
            host.retained_output_items(),
            host.retained_output_bytes(),
            host.drain_instructions().unwrap(),
        )
    } else {
        (0, 0, vec![])
    };
    assert_eq!(count as usize, queue.len());
    out.write_all(&count.to_le_bytes())?;
    out.write_all(&size.to_le_bytes())?;
    for instruction in queue {
        let bytes = norito::encode_canonical(&instruction).unwrap();
        let original = &bytes[40..];
        out.write_all(&(original.len() as u64).to_le_bytes())?;
        out.write_all(original)?;
    }
    Ok(())
}

pub fn cases(
    original: &[u8],
    end: &[u32],
    mut run: impl FnMut(&[u8], u64, u64) -> io::Result<()>,
) -> io::Result<()> {
    let meta =
        ivm::ProgramMetadata::parse_for_profile(original, ivm::IvmProfileId::BASELINE_ABI_V1)
            .unwrap();
    let mut cntr = meta.contract_interface.unwrap();
    cntr.entrypoints[0].write_keys = vec!["*".into()];
    let mut base = original[..meta.header_len].to_vec();
    base.extend(cntr.encode_section());
    base.extend(&original[meta.code_offset..]);
    let original = &base;
    let literal = || {
        let keys = iroha_crypto::KeyPair::random_with_algorithm(iroha_crypto::Algorithm::Ed25519);
        let id = AccountId::new(keys.public_key().clone());
        encode_tlv(
            PointerType::AccountId,
            &norito::encode_canonical(&id).unwrap(),
        )
        .unwrap()
    };
    let a = literal();
    let b = literal();
    let wrong = encode_tlv(PointerType::Blob, &[1, 2, 3]).unwrap();
    let quote = 4096 + 4 * (65536 + 32768) + 64 * 119;
    for second in [&a, &b, &wrong] {
        let mut words = vec![0x340a0000, 0x62000013, 0x340a0001, 0x62000013];
        words.extend_from_slice(end);
        let image = super::literal_workload(original, &words, &[a.clone(), second.clone()]);
        for gas in [
            0,
            quote + 14,
            quote + 15,
            quote + 32968 + 20,
            quote + 32968 + 21,
            1_500_000,
        ] {
            run(&image, gas, 75)?;
        }
        for mode in 76..=80 {
            run(&image, 1_500_000, mode)?;
        }
    }
    // A trap after an otherwise successful enqueue rolls back the whole batch.
    let mut words = vec![0x340a0000, 0x62000013, 0x62000002];
    words.extend_from_slice(end);
    run(
        &super::literal_workload(original, &words, &[a]),
        1_500_000,
        75,
    )
}
