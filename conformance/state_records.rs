//! Signed scalar fixtures. Construct the nominal records with the stock encoders.
use iroha_primitives::{
    numeric::Quantity,
    numeric_abi::{DecimalValueV1, QuantityValueV1},
};
use ivm::{
    EmbeddedStateType as Ty, IvmProfileId,
    pointer_abi::{PointerType, encode_tlv},
    syscalls::*,
};
use ivm_abi::state_value::{
    StateValueAtomV1 as Atom, StateValueKindV1 as Kind, StateValueNodeV1 as Node,
    StateValueRecordV1, StateValueSchemaV1, state_value_schema_hash_v1,
};
use std::io;

pub fn tag(mode: u64) -> u8 {
    [0, 1, 2, 4, 5, 20, 12][((mode - 60) / 2) as usize]
}

fn record(node: Node, atom: Atom) -> Vec<u8> {
    let schema = norito::encode_canonical(&StateValueSchemaV1 { nodes: vec![node] }).unwrap();
    norito::encode_canonical(&StateValueRecordV1 {
        schema_hash: state_value_schema_hash_v1(&schema),
        atoms: vec![atom],
    })
    .unwrap()
}

pub fn value(tag: u8, prior: bool) -> Vec<u8> {
    let number = if prior { "0.5" } else { "123.45" };
    let envelope = |kind, bytes: &[u8]| Atom::Pointer(encode_tlv(kind, bytes).unwrap());
    match tag {
        0 => record(
            Node::Leaf(Kind::Int),
            Atom::Pointer(super::int_literal(if prior { 42 } else { -987 })),
        ),
        1 => record(
            Node::Leaf(Kind::Decimal),
            envelope(
                PointerType::Decimal,
                &DecimalValueV1::new(number.parse().unwrap())
                    .encode_frame()
                    .unwrap(),
            ),
        ),
        2 => record(
            Node::Leaf(Kind::Quantity),
            envelope(
                PointerType::Quantity,
                &QuantityValueV1::new(
                    Quantity::from_canonical_numeric(number.parse().unwrap()).unwrap(),
                )
                .encode_frame()
                .unwrap(),
            ),
        ),
        4 => record(
            Node::Leaf(Kind::String),
            envelope(PointerType::Blob, if prior { b"" } else { "雪".as_bytes() }),
        ),
        5 => record(
            Node::Leaf(Kind::Bytes),
            envelope(PointerType::Blob, if prior { b"old" } else { &[0, 255] }),
        ),
        12 => {
            let name: iroha_model_base::name::Name =
                if prior { "opening" } else { "updated" }.parse().unwrap();
            record(
                Node::Leaf(Kind::Name),
                envelope(PointerType::Name, &norito::encode_canonical(&name).unwrap()),
            )
        }
        20 => record(Node::Unit, Atom::Unit),
        _ => unreachable!(),
    }
}

pub fn cases(
    original: &[u8],
    end: &[u32],
    mut run: impl FnMut(&[u8], u64, u64) -> io::Result<()>,
) -> io::Result<()> {
    let meta =
        ivm::ProgramMetadata::parse_for_profile(original, IvmProfileId::BASELINE_ABI_V1).unwrap();
    let mut cntr = meta.contract_interface.unwrap();
    cntr.entrypoints[0].read_keys = vec!["state:balance".into()];
    cntr.entrypoints[0].write_keys = vec!["state:balance".into()];
    let path: iroha_model_base::state_path::StatePath = "balance".parse().unwrap();
    let packed = |bytes: &[u8]| encode_tlv(PointerType::NoritoBytes, bytes).unwrap();
    let key = packed(&norito::encode_canonical(&path).unwrap());
    let call = |n| 0x62000000u32 | n;
    for (index, ty) in [
        Ty::Int,
        Ty::Decimal,
        Ty::Quantity,
        Ty::String,
        Ty::Bytes,
        Ty::Unit,
        Ty::Name,
    ]
    .into_iter()
    .enumerate()
    {
        let mode = 60 + index as u64 * 2;
        let tag = tag(mode);
        cntr.states = vec![ivm::EmbeddedStateDescriptor {
            name: "balance".into(),
            ty,
        }];
        let mut base = original[..meta.header_len].to_vec();
        base.extend(cntr.encode_section());
        base.extend(&original[meta.code_offset..]);
        let valid = value(tag, false);
        let mut corrupt = valid.clone();
        corrupt[31] ^= 1;
        let wrong = if tag == 20 {
            super::bool_record(true)
        } else {
            let kind = match tag {
                0 => Kind::Int,
                1 => Kind::Decimal,
                2 => Kind::Quantity,
                4 => Kind::String,
                5 => Kind::Bytes,
                12 => Kind::Name,
                _ => unreachable!(),
            };
            let nested = if tag == 4 {
                encode_tlv(PointerType::Blob, &[255]).unwrap()
            } else {
                encode_tlv(PointerType::NoritoBytes, &[]).unwrap()
            };
            record(Node::Leaf(kind), Atom::Pointer(nested))
        };
        let mut controls = vec![
            (valid.clone(), false, false),
            (valid.clone(), true, false),
            (valid, true, true),
            (corrupt, false, false),
            (wrong, false, false),
        ];
        if tag == 5 {
            let exact = record(
                Node::Leaf(Kind::Bytes),
                Atom::Pointer(encode_tlv(PointerType::Blob, &[7; 894]).unwrap()),
            );
            assert_eq!(exact.len(), 1024);
            controls.push((exact, false, false));
            let mut nested = encode_tlv(PointerType::Blob, &[7]).unwrap();
            *nested.last_mut().unwrap() ^= 1;
            controls.push((
                record(Node::Leaf(Kind::Bytes), Atom::Pointer(nested)),
                false,
                false,
            ));
        }
        for (payload, delete, abort) in controls {
            let mut words = vec![
                0x340a0000,
                call(SYSCALL_STATE_GET),
                0x340a0000,
                0x340b0001,
                call(SYSCALL_STATE_SET),
                0x340a0000,
                call(SYSCALL_STATE_GET),
                0x20050a00,
            ];
            if delete {
                words.extend([0x340a0000, call(SYSCALL_STATE_DEL)]);
            }
            if abort {
                words.push(call(SYSCALL_EXIT));
            }
            words.extend_from_slice(end);
            let image = super::literal_workload(&base, &words, &[key.clone(), packed(&payload)]);
            for opening in [mode, mode + 1] {
                // The entry consumes 15 before the first GET quote. Each
                // additional literal load costs one, and dispatch costs five.
                let path_fee = 16 + (key.len() - 39) as u64;
                let initial = if opening == mode {
                    0
                } else {
                    value(tag, true).len() as u64
                };
                let first_min = 15 + path_fee;
                let first = first_min + initial;
                let set = first + 7 + path_fee + payload.len() as u64;
                let read_min = set + 6 + path_fee;
                let read = read_min + payload.len() as u64;
                let mut cuts = std::collections::BTreeSet::from([0, 10000]);
                for boundary in [first_min, first, set, read_min, read] {
                    cuts.extend([boundary - 1, boundary]);
                }
                if delete {
                    let remove = read + 7 + path_fee;
                    cuts.extend([remove - 1, remove]);
                }
                for gas in cuts {
                    run(&image, gas, opening)?;
                }
            }
            run(&image, 10000, 36)?;
        }
    }
    Ok(())
}
