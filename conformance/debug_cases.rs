//! Guest-visible diagnostics. Build-only stderr messages are outside this comparison.
use super::{
    HALT, HEAP, INPUT, Memory, Oracle, PUBLISH, PointerType, encode_tlv, image_with_literals, op,
};
use std::io::{self, Write};

pub(super) fn run<W: Write>(oracle: &mut Oracle<W>) -> io::Result<()> {
    let scalar = op(0x35, 10, 0, 0);
    let ptr = op(0x34, 10, 0, 0);
    for encoding in [0x6000_0000, 0x6200_0000] {
        for address in [
            0,
            HEAP,
            INPUT + Memory::INPUT_SIZE - 6,
            Memory::OUTPUT_START,
            Memory::STACK_START,
            u64::MAX,
        ] {
            let values = [(1, address.to_le_bytes().to_vec())];
            let print = image_with_literals(&[scalar, encoding, HALT], &values);
            for gas in [0, 5, 6, 21, 22, 23, 160] {
                oracle.run(&print, gas, 0, 256)?;
            }
            let log = image_with_literals(&[scalar, encoding | 3, HALT], &values);
            for gas in [5, 6, 21, 22, 23, 256] {
                oracle.run(&log, gas, 0, 256)?;
            }
        }
        let call = encoding | 3;
        for kind in [
            PointerType::Blob,
            PointerType::NoritoBytes,
            PointerType::Json,
            PointerType::Name,
        ] {
            for data in [b"".as_slice(), b"abc", &[0xff, 0, 0x80]] {
                let envelope = encode_tlv(kind, data).unwrap();
                let values = [(0, envelope.clone())];
                let direct = image_with_literals(&[ptr, call, HALT], &values);
                let through_log = 6 + 16 + data.len() as u64;
                for gas in [6, through_log - 1, through_log, through_log + 1, 500] {
                    oracle.run(&direct, gas, 0, 256)?;
                }
                let copied = image_with_literals(&[ptr, PUBLISH, call, HALT], &values);
                for reserved in [0, 65536] {
                    oracle.run(&copied, 500, reserved, 256)?;
                }
                let changed =
                    image_with_literals(&[ptr, PUBLISH, op(0x31, 10, 0, 8), call, HALT], &values);
                let exact = through_log + 5 + 16 + envelope.len() as u64 + 3;
                for gas in [exact - 1, exact, exact + 1] {
                    oracle.run(&changed, gas, 65536, 256)?;
                }
                let interior =
                    image_with_literals(&[ptr, op(0x20, 10, 10, 1), call, HALT], &values);
                oracle.run(&interior, 500, 0, 256)?;
            }
        }
    }
    Ok(())
}
