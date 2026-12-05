//! Named host-input retrieval using the unchanged pinned DefaultHost.
use super::{
    HALT, HEAP, INPUT, Memory, Oracle, PUBLISH, PointerType, encode_tlv, image_with_literals, op,
};
use ivm::host::DefaultHost;
use std::io::{self, Write};

pub(super) fn configured() -> DefaultHost {
    DefaultHost::new().with_public_inputs(
        [
            (
                "alpha".parse().unwrap(),
                encode_tlv(PointerType::Blob, b"hello").unwrap(),
            ),
            ("broken".parse().unwrap(), vec![0]),
            (
                "zeta".parse().unwrap(),
                encode_tlv(PointerType::NoritoBytes, b"").unwrap(),
            ),
        ]
        .into_iter()
        .collect(),
    )
}

pub(super) fn name(text: &str) -> Vec<u8> {
    let key = text.parse().unwrap();
    let bytes = ivm::codec::encode_canonical_norito(&key).unwrap();
    // Bind the wire type directly to the key type of the pinned host registry.
    let _ = DefaultHost::new().with_public_inputs([(key, Vec::new())].into_iter().collect());
    bytes
}

pub(super) fn run<W: Write>(oracle: &mut Oracle<W>) -> io::Result<()> {
    let ptr = op(0x34, 10, 0, 0);
    for encoding in [0x6000_0000, 0x6200_0000] {
        let call = encoding | 0xf1;
        let mut malformed_name = name("alpha");
        *malformed_name.last_mut().unwrap() ^= 1;
        for (kind, bytes, charge) in [
            (PointerType::Name, name("alpha"), 60),
            (PointerType::Name, name("zeta"), 55),
            (PointerType::Name, name("missing"), 16),
            (PointerType::Name, name("broken"), 16),
            (PointerType::Name, malformed_name, 16),
            (PointerType::Blob, name("alpha"), 16),
            (PointerType::Name, vec![], 16),
        ] {
            let envelope = encode_tlv(kind, &bytes).unwrap();
            let values = [(0, envelope.clone())];
            let direct = image_with_literals(&[ptr, call, HALT], &values);
            for gas in [0, 5, 6, 21, 22, 23, 5 + charge, 6 + charge, 7 + charge, 500] {
                oracle.run(&direct, gas, 0, 256)?;
            }
            for (initial, heap) in [(3, 256), (65_488, 256), (65_536, 256), (65_536, 8)] {
                oracle.run(&direct, 500, initial, heap)?;
            }
            let copied = image_with_literals(&[ptr, PUBLISH, call, HALT], &values);
            for initial in [0, 65_536] {
                oracle.run(&copied, 500, initial, 256)?;
            }
            let damaged =
                image_with_literals(&[ptr, PUBLISH, op(0x31, 10, 0, 8), call, HALT], &values);
            oracle.run(&damaged, 500, 65_536, 256)?;
            let interior = image_with_literals(&[ptr, op(0x20, 10, 10, 1), call, HALT], &values);
            oracle.run(&interior, 500, 0, 256)?;
        }
        for addr in [
            0,
            HEAP,
            INPUT + Memory::INPUT_SIZE - 6,
            Memory::OUTPUT_START,
            Memory::STACK_START,
            u64::MAX,
        ] {
            let artifact = image_with_literals(
                &[op(0x35, 10, 0, 0), call, HALT],
                &[(1, addr.to_le_bytes().to_vec())],
            );
            for gas in [21, 22, 500] {
                oracle.run(&artifact, gas, 0, 256)?;
            }
        }
    }
    Ok(())
}
