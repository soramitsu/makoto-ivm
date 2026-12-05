//! Original loaded guest programs exercising both committed-memory proof formats.
use super::{HALT, HEAP, INPUT, Oracle, image_with_literals, op};
use std::io::{self, Write};

pub(super) fn run<W: Write>(oracle: &mut Oracle<W>) -> io::Result<()> {
    oracle.proof_output = true;
    oracle.memory_proof = true;
    for syscall in [0xf7, 0xfa] {
        for enc in [0x6000_0000, 0x6200_0000] {
            let code = [
                op(0x35, 10, 0, 0),
                op(0x35, 11, 0, 1),
                op(0x35, 12, 0, 2),
                op(0x35, 13, 0, 3),
                enc | syscall,
                HALT,
            ];
            let fixture = |addr, dest, cap, root, words: &[u32]| {
                let args = [addr, dest, if syscall == 0xf7 { root } else { cap }, root];
                let mut literals: Vec<_> = args.map(|v: u64| (1, v.to_le_bytes().to_vec())).into();
                // Force large-case backing and commit nonzero code beyond the selected address.
                literals.push((
                    0,
                    super::encode_tlv(super::PointerType::Blob, &[0xa7; 520]).unwrap(),
                ));
                image_with_literals(words, &literals)
            };
            for addr in [
                0,
                17,
                608,
                0xfffff,
                HEAP,
                HEAP + 15,
                INPUT + 7,
                0x210004,
                0x2fffff,
                0x30ffff,
                0x310000,
                u64::MAX,
            ] {
                for cap in if syscall == 0xfa {
                    &[0, 1, 7, 32][..]
                } else {
                    &[0][..]
                } {
                    let img = fixture(addr, HEAP, *cap, HEAP + 608, &code);
                    oracle.run(&img, 120, 0, 768)?;
                }
            }
            for cap in if syscall == 0xfa {
                &[0, 1, 5, 19][..]
            } else {
                &[0][..]
            } {
                let img = fixture(0x30ffef, HEAP, *cap, HEAP + 608, &code);
                let depth = if syscall == 0xfa && *cap != 0 {
                    (*cap).min(17)
                } else {
                    17
                };
                let fee = 4 + 5 + 16 + depth;
                for gas in [4, 8, 9, fee - 1, fee, fee + 1] {
                    oracle.run(&img, gas, 0, 768)?;
                }
            }
            for (dest, root) in [
                (HEAP + 737, 0),
                (HEAP + 764, 0),
                (HEAP + 767, 0),
                (INPUT, 0),
                (0, 0),
                (HEAP, HEAP + 755),
                (0x210001, 0x210000),
                (u64::MAX, 0),
            ] {
                let img = fixture(HEAP + 32, dest, 2, root, &code);
                oracle.run(&img, 120, 0, 768)?;
            }
            let repeated = [&code[..5], &[op(0x35, 10, 0, 0), enc | syscall, HALT]].concat();
            let img = fixture(HEAP + 32, HEAP, 3, HEAP + 608, &repeated);
            oracle.run(&img, 180, 0, 768)?;
        }
    }
    Ok(())
}
