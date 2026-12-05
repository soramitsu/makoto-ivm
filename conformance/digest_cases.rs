//! Run each digest through both guest call encodings and the stock host's gas reservation.
use super::{
    HALT, HEAP, INPUT, Memory, Oracle, PUBLISH, PointerType, encode_tlv, image_with_literals, op,
};
use std::io::{self, Write};

pub(super) fn run<W: Write>(oracle: &mut Oracle<W>) -> io::Result<()> {
    let payload = b"hash\0data";
    let ptr = op(0x34, 10, 0, 0);
    let scalar = op(0x35, 10, 0, 0);
    let blob = [(0, encode_tlv(PointerType::Blob, payload).unwrap())];
    let norito = [(0, encode_tlv(PointerType::NoritoBytes, payload).unwrap())];
    for number in [0x90, 0x96, 0x97, 0x98, 0x99, 0x9a] {
        for encoding in [0x60000000, 0x62000000] {
            let call = encoding | number;
            let direct = [ptr, call, HALT];
            let image = image_with_literals(&direct, &blob);
            // LDLIT and SCALL/SYSTEM consume six gas. The host reserves 16 plus the payload length.
            let exact = 6 + 16 + payload.len() as u64;
            assert_eq!(oracle.run(&image, exact - 1, 0, 256)?.0, 4);
            assert_eq!(oracle.run(&image, exact, 0, 256)?, (0, INPUT));
            assert_eq!(oracle.run(&image, exact, 65_536, 72)?, (0, HEAP));
            assert_eq!(oracle.run(&image, exact, 65_536, 64)?.0, 10);
            for length in [0, 129] {
                let data: Vec<_> = (0..length).map(|i| (i * 37 + 11) as u8).collect();
                let values = [(0, encode_tlv(PointerType::Blob, &data).unwrap())];
                assert_eq!(
                    oracle
                        .run(&image_with_literals(&direct, &values), 500, 0, 256)?
                        .0,
                    0
                );
            }

            let typed = image_with_literals(&direct, &norito);
            for (gas, status) in [(5, 4), (6, 20), (500, 20)] {
                assert_eq!(oracle.run(&typed, gas, 0, 256)?.0, status);
            }
            let interior = image_with_literals(&[ptr, op(0x20, 10, 10, 1), call, HALT], &blob);
            assert_eq!(oracle.run(&interior, 500, 0, 256)?.0, 20);
            for address in [
                0,
                HEAP,
                INPUT + Memory::INPUT_SIZE - 6,
                Memory::OUTPUT_START,
                Memory::STACK_START,
                u64::MAX,
            ] {
                let value = [(1, address.to_le_bytes().to_vec())];
                let invalid = image_with_literals(&[scalar, call, HALT], &value);
                assert_eq!(oracle.run(&invalid, 6, 0, 256)?.0, 20);
            }

            let copied = image_with_literals(&[ptr, PUBLISH, call, HALT], &blob);
            for reserved in [0, 65_536] {
                assert_eq!(oracle.run(&copied, 500, reserved, 256)?.0, 0);
            }
            // The full INPUT arena spills the source into writable HEAP. A zero STORE64
            // at offset 8 changes the payload while keeping its quoted header intact.
            let changed =
                image_with_literals(&[ptr, PUBLISH, op(0x31, 10, 0, 8), call, HALT], &blob);
            let through_store = 1 + 5 + 16 + blob[0].1.len() as u64 + 3;
            let through_hash = through_store + 5 + 16 + payload.len() as u64;
            assert_eq!(oracle.run(&changed, through_hash - 1, 65_536, 256)?.0, 4);
            assert_eq!(oracle.run(&changed, through_hash, 65_536, 256)?.0, 20);
            let bad_header =
                image_with_literals(&[ptr, PUBLISH, op(0x31, 10, 0, 0), call, HALT], &blob);
            assert_eq!(
                oracle.run(&bad_header, through_store + 5, 65_536, 256)?.0,
                20
            );
        }
    }
    Ok(())
}
