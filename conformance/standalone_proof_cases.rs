//! Standalone DefaultHost VERIFY_PROOF has no node verifier. Compare its actual metered refusal.
use super::{HALT, HEAP, INPUT, Oracle, PUBLISH, PointerType, encode_tlv, image_with_literals, op};
use std::io::{self, Write};
pub(super) fn run<W: Write>(oracle: &mut Oracle<W>) -> io::Result<()> {
    for enc in [0x60000000, 0x62000000] {
        let call = enc | 0xf6;
        for kind in [
            PointerType::Blob,
            PointerType::NoritoBytes,
            PointerType::ProofBlob,
        ] {
            for size in [0usize, 1, 31, 32, 33, 120] {
                let envelope = encode_tlv(kind, &vec![7; size]).unwrap();
                let data = [(0, envelope.clone())];
                let load = op(0x34, 10, 0, 0);
                let image = image_with_literals(&[load, call, HALT], &data);
                let threshold = 6 + ivm::gas::zk_verify_gas(size);
                for gas in [5, 6, 69, 70, 71, threshold - 1, threshold, threshold + 1] {
                    oracle.run(&image, gas, 0, 256)?;
                }
                let copy = image_with_literals(&[load, PUBLISH, call, HALT], &data);
                for reserved in [0, 65536] {
                    oracle.run(&copy, 900000, reserved, 256)?;
                }
                let corrupt =
                    image_with_literals(&[load, PUBLISH, op(0x31, 10, 0, 8), call, HALT], &data);
                oracle.run(&corrupt, 900000, 65536, 256)?;
            }
        }
        for pointer in [0, HEAP, INPUT + 65530, 0x210000, u64::MAX] {
            let image = image_with_literals(
                &[op(0x35, 10, 0, 0), call, HALT],
                &[(1, pointer.to_le_bytes().to_vec())],
            );
            for gas in [5, 6, 250006, 900000] {
                oracle.run(&image, gas, 0, 256)?;
            }
        }
    }
    Ok(())
}
