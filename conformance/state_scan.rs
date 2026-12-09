//! Compare deployed enumeration with the Rust WsvHost and its live transaction overlay.
use iroha_model_base::state_path::StatePath;
use ivm::EmbeddedStateType as Ty;
use ivm::host::IVMHost;
use ivm::pointer_abi::{PointerType, encode_tlv};
use ivm::syscalls::SYSCALL_STATE_SCAN;
use std::io;

pub const ADDRESS: &str = "irohac1qyqqqqqqqqqqqqz5cvzv4jl3rz9y8j5gwgjmh27p79c0djgpsceut";

fn scope() -> String {
    let address = ADDRESS.parse().unwrap();
    let path = ivm::mock_wsv::contract_state_path(&address, &"balance".parse().unwrap()).unwrap();
    path.as_ref().strip_suffix("balance").unwrap().to_owned()
}

fn key(on: bool) -> StatePath {
    ivm::host::canonical_state_map_path(&"balance".parse().unwrap(), &super::bool_record(on))
        .unwrap()
}

pub fn install(
    vm: &mut ivm::IVM,
    mode: u64,
    authority: iroha_data_model::account::AccountId,
) -> Vec<u8> {
    use ivm::mock_wsv::{MockWorldStateView, WsvHost, contract_state_path};
    let address = ADDRESS.parse().unwrap();
    let mut world = MockWorldStateView::new();
    let mut rows = match mode {
        50 => vec![],
        51 => vec![(key(false), true), (key(true), true)],
        52 => vec![(key(false), false), (key(true), true)],
        53 => vec![(key(true), true)],
        _ => unreachable!(),
    };
    rows.push(("balance_extra".parse().unwrap(), true));
    rows.sort();
    let mut originals = Vec::new();
    for (path, live) in &rows {
        let physical = contract_state_path(&address, path).unwrap();
        world
            .sc_set(physical.as_ref(), super::bool_record(true))
            .unwrap();
        originals.push(u8::from(*live));
        originals.extend_from_slice(&(path.as_ref().len() as u16).to_be_bytes());
        originals.extend_from_slice(path.as_ref().as_bytes());
    }
    let mut host = WsvHost::new_with_subject(world, authority.clone());
    host.bind_contract_runtime_context(authority, address, "run".into())
        .unwrap();
    host.begin_tx(&ivm::parallel::StateAccessSet::new())
        .unwrap();
    for (path, live) in rows {
        if !live {
            // Stage a genuine deletion in the current transaction. It remains an
            // examined candidate when the later signed read-only entry scans.
            let mut prior = ivm::IVM::new(100000);
            let frame = norito::encode_canonical(&path).unwrap();
            let tlv = encode_tlv(PointerType::NoritoBytes, &frame).unwrap();
            let ptr = prior.alloc_input_tlv(&tlv).unwrap();
            prior.set_register(10, ptr);
            host.syscall(ivm::syscalls::SYSCALL_STATE_DEL, &mut prior)
                .unwrap();
        }
    }
    vm.set_host(host);
    originals
}

fn cursor(on: bool, wrong_scope: bool, wrong_type: bool) -> Vec<u8> {
    use iroha_data_model::smart_contract::state_cursor::*;
    let ty = Ty::StateMap {
        key: Box::new(Ty::Bool),
        value: Box::new(if wrong_type { Ty::Int } else { Ty::Bool }),
    };
    let schema = norito::encode_canonical(&ty).unwrap();
    let ks = ivm_abi::state_value::state_map_key_schema_v1(&Ty::Bool).unwrap();
    StateCursorV1 {
        instance: if wrong_scope {
            ADDRESS.to_owned()
        } else {
            scope()
        },
        map: "balance".parse().unwrap(),
        schema_hash: iroha_crypto::Hash::new_from_chunks(&[
            STATE_CURSOR_SCHEMA_HASH_DOMAIN_V1,
            &schema,
        ])
        .into(),
        key_schema_hash: iroha_data_model::smart_contract::entrypoint::state_key_schema_hash_v1(
            &ks,
        )
        .unwrap(),
        last_key: key(on),
    }
    .encode_frame()
    .unwrap()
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
    cntr.states = vec![ivm::EmbeddedStateDescriptor {
        name: "balance".into(),
        ty: Ty::StateMap {
            key: Box::new(Ty::Bool),
            value: Box::new(Ty::Bool),
        },
    }];
    cntr.entrypoints[0].read_keys = vec!["state:balance".into()];
    cntr.entrypoints[0].write_keys.clear();
    let mut base = original[..meta.header_len].to_vec();
    base.extend(cntr.encode_section());
    base.extend(&original[meta.code_offset..]);
    let packed = |bytes: &[u8]| encode_tlv(PointerType::NoritoBytes, bytes).unwrap();
    let path = |name: &str| norito::encode_canonical(&name.parse::<StatePath>().unwrap()).unwrap();
    let name = |s: &str| {
        let value = s.parse::<iroha_model_base::name::Name>().unwrap();
        encode_tlv(
            PointerType::Name,
            &norito::encode_canonical(&value).unwrap(),
        )
        .unwrap()
    };
    let mut invalid = super::bool_record(false);
    invalid[31] ^= 1;
    for (base_name, record) in [
        (name("balance"), packed(&super::bool_record(false))),
        (name("balance"), packed(&super::bool_record(true))),
        (name("other"), packed(&super::bool_record(false))),
        (name("balance"), packed(&invalid)),
        (name("balance"), name("other")),
        (packed(&[]), packed(&invalid)),
        (name("balance"), packed(&[])),
        (name("balance"), packed(&[0; 4096])),
        (name("balance"), packed(&[0; 4097])),
    ] {
        let n = (base_name.len() - 39) as u64;
        let m = (record.len() - 39) as u64;
        let mut words = vec![
            0x20060c00, 0x340a0000, 0x340b0001, 0x62000056, 0x20050a00, 0x200c0600,
        ];
        words.extend_from_slice(end);
        let image = super::literal_workload(&base, &words, &[base_name, record]);
        let quote = 16 + n + m + 311 + 2 * m;
        for gas in [0, quote + 16, quote + 17, quote + 18, 100000] {
            run(&image, gas, 50)?;
        }
    }
    let map = packed(&path("balance"));
    let wrong = encode_tlv(PointerType::Blob, &path("balance")).unwrap();
    for query in [
        "balance".parse().unwrap(),
        key(false),
        key(true),
        "balance/00".parse().unwrap(),
    ] {
        let mut words = vec![
            0x340a0000,
            0x62000000 | ivm::syscalls::SYSCALL_STATE_COUNT,
            0x20050a00,
        ];
        words.extend_from_slice(end);
        let image = super::literal_workload(
            &base,
            &words,
            &[packed(&norito::encode_canonical(&query).unwrap())],
        );
        for mode in 50..=53 {
            for gas in [0, 78, 79, 200, 400, 600, 10000] {
                run(&image, gas, mode)?;
            }
        }
    }
    for (name, continuation, limit, reserved) in [
        (map.clone(), None, 1, 0),
        (map.clone(), None, 2, 0),
        (map.clone(), None, 64, 0),
        (
            map.clone(),
            Some(packed(&cursor(false, false, false))),
            1,
            0,
        ),
        (map.clone(), Some(packed(&cursor(true, false, false))), 1, 0),
        (map.clone(), Some(packed(&cursor(false, true, false))), 1, 0),
        (map.clone(), Some(packed(&cursor(false, false, true))), 1, 0),
        (map.clone(), Some(packed(&[])), 1, 0),
        (map.clone(), Some(packed(&vec![0; 65536])), 1, 0),
        (map.clone(), Some(packed(&vec![0; 65537])), 1, 0),
        (map.clone(), Some(wrong.clone()), 1, 0),
        (wrong, None, 1, 0),
        (packed(&path("other")), None, 1, 0),
        (packed(&[1, 2, 3]), None, 1, 0),
        (packed(&vec![0; 16439]), None, 1, 0),
        (packed(&vec![0; 16440]), None, 1, 0),
        (map.clone(), None, 0, 0),
        (map.clone(), None, 65, 0),
        (map.clone(), None, 1, 1),
    ] {
        // Save the result-table address and all four outputs across the protected return.
        let cursor_bytes = continuation.as_ref().map_or(0, |value| value.len() - 39);
        let mut words = vec![0x20060c00, 0x340a0000];
        let mut literals = vec![name];
        if let Some(value) = continuation {
            words.push(0x340b0001);
            literals.push(value);
        } else {
            words.push(0x200b0000);
        }
        words.extend([
            0x200c0000 | limit,
            0x200d0000 | reserved,
            0x62000000 | SYSCALL_STATE_SCAN,
            0x20050a00,
            0x20070b00,
            0x20080c00,
            0x20090d00,
            0x200c0600,
        ]);
        words.extend_from_slice(end);
        let image = super::literal_workload(&base, &words, &literals);
        for mode in 50..=53 {
            // Five guest instructions and the dispatch price consume 19.
            let minimum = 19 + 16 + (literals[0].len() - 39 + cursor_bytes) as u64 + 256;
            let schema = minimum + 65536 + (256 + 2) * 64 + 1024;
            for gas in [0, 64, minimum - 1, minimum, schema - 1, schema, 100000] {
                run(&image, gas, mode)?;
            }
        }
        for mutation in [1, 3, 33, 34, 35] {
            run(&image, 100000, mutation)?;
        }
    }
    Ok(())
}
