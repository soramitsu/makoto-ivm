//! A live ledger CoreHost with a WSV-configured registry and a separate firing event.
use super::{HALT, HEAP, INPUT, Oracle, PointerType, encode_tlv, image_with_literals, op};
use std::io::{self, Write};

pub(super) fn run<W: Write>(oracle: &mut Oracle<W>) -> io::Result<()> {
    let loader = op(0x34, 10, 0, 0);
    for mode in [1, 2] {
        oracle.core_inputs = mode;
        for encoding in [0x60000000, 0x62000000] {
            let call = encoding | 0xf1;
            for (text, fee) in [
                ("alpha", 139),
                ("free", 0),
                ("trigger_event_json", 110),
                ("broken", 16),
                ("absent", 16),
                ("costly", 16),
            ] {
                let name = super::public_input_cases::name(text);
                let data = [(0, encode_tlv(PointerType::Name, &name).unwrap())];
                let img = image_with_literals(&[loader, call, HALT], &data);
                for gas in [5, 6, 7, 21, 22, 23, 5 + fee, 6 + fee, 7 + fee, 500] {
                    oracle.run(&img, gas, 0, 256)?;
                }
                for (input, heap) in [(65536, 256), (65536, 8), (65488, 256)] {
                    oracle.run(&img, 500, input, heap)?;
                }
                let published = image_with_literals(&[loader, super::PUBLISH, call, HALT], &data);
                oracle.run(&published, 500, 65536, 256)?;
            }
            for addr in [0, HEAP, INPUT + 65532, u64::MAX] {
                let image = image_with_literals(
                    &[op(0x35, 10, 0, 0), call, HALT],
                    &[(1, addr.to_le_bytes().to_vec())],
                );
                for gas in [6, 7, 500] {
                    oracle.run(&image, gas, 0, 256)?;
                }
            }
            let wrong = image_with_literals(
                &[loader, call, HALT],
                &[(0, encode_tlv(PointerType::Blob, b"alpha").unwrap())],
            );
            oracle.run(&wrong, 500, 0, 256)?;
        }
    }
    Ok(())
}

