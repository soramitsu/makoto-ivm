//! Actual standalone IVM programs for the public signature precompile.
use super::{HALT, Oracle, PUBLISH, PointerType, encode_tlv, image_with_literals, io, op};
use iroha_crypto::{Algorithm, KeyPair, Signature};
use std::io::Write;

pub(super) fn run<W: Write>(oracle: &mut Oracle<W>, direct: bool) -> io::Result<()> {
    for (scheme, alg) in [
        (1u64, Algorithm::Ed25519),
        (2, Algorithm::Secp256k1),
        (3, Algorithm::MlDsa),
    ] {
        let key = KeyPair::from_seed(vec![scheme as u8; 32], alg);
        for length in [0, 1, 129] {
            let msg: Vec<_> = (0..length).map(|i| (17 * i + 31) as u8).collect();
            let sig = Signature::new(key.private_key(), &msg);
            let pk = key.public_key().to_bytes().1;
            let ptr = |r, i| op(0x34, r, 0, i);
            let mut data = vec![];
            for item in [&msg[..], sig.payload(), pk] {
                data.push((0, encode_tlv(PointerType::Blob, item).unwrap()));
            }
            data.push((1, scheme.to_le_bytes().to_vec()));
            // Use the full INPUT workspace of the shared literal-program comparison.
            data.push((0, encode_tlv(PointerType::Blob, &[0x42; 512]).unwrap()));
            let scalar = op(0x35, 13, 0, 3);
            let direct_opcode = match scheme {
                1 => 0x87,
                2 => 0x89,
                3 => 0x8a,
                _ => unreachable!(),
            };
            let verify = if direct {
                op(direct_opcode, 12, 10, 11)
            } else {
                0x600000fc
            };
            let result = if direct {
                op(0x20, 10, 12, 0)
            } else {
                op(0x20, 10, 10, 0)
            };
            let mut base = vec![ptr(10, 0), ptr(11, 1), ptr(12, 2), scalar, verify];
            if direct {
                base.push(result);
            }
            base.push(HALT);
            let gas = 100000;
            let genuine = oracle.run(&image_with_literals(&base, &data), gas, 0, 256)?;
            assert_eq!(
                genuine,
                (0, 1),
                "stock rejected scheme {scheme}, length {length}"
            );
            // Each input moves through the ordinary INPUT allocator; a full INPUT spills to HEAP.
            let mixed = [
                ptr(10, 1),
                PUBLISH,
                op(0x20, 11, 10, 0),
                ptr(10, 2),
                PUBLISH,
                op(0x20, 12, 10, 0),
                ptr(10, 0),
                PUBLISH,
                scalar,
                verify,
                HALT,
            ];
            let room = if image_with_literals(&mixed, &data).len() > 512 {
                8192
            } else {
                256
            };
            for (used, heap) in [(0, 256), (65_536, room)] {
                oracle.run(&image_with_literals(&mixed, &data), gas, used, heap)?;
            }
            let fixed = if direct {
                match scheme {
                    1 => 1000,
                    2 => 1500,
                    3 => 5000,
                    _ => unreachable!(),
                }
            } else {
                64
            };
            let cost = fixed + (msg.len() + sig.payload().len() + pk.len()) as u64;
            for budget in [cost - 1, cost, cost + 5, cost + 20] {
                oracle.run(&image_with_literals(&base, &data), budget, 0, 256)?;
            }
            if direct {
                // Aliased registers read their original pointer before writing the boolean result.
                for (rd, rs1, rs2) in [(12, 10, 10), (12, 12, 11), (0, 10, 11), (12, 11, 12)] {
                    let mut aliased = base.clone();
                    aliased[4] = op(direct_opcode, rd, rs1, rs2);
                    oracle.run(&image_with_literals(&aliased, &data), gas, 0, 256)?;
                }
            } else {
                for n in [0u64, 4, 257, u64::MAX] {
                    let mut foreign = data.clone();
                    foreign[3].1 = n.to_le_bytes().to_vec();
                    oracle.run(&image_with_literals(&base, &foreign), gas, 0, 256)?;
                }
            }
            for index in 0..3 {
                for kind in [PointerType::Blob, PointerType::NoritoBytes] {
                    let mut foreign = data.clone();
                    foreign[index].1 = encode_tlv(kind, &[99, 100]).unwrap();
                    oracle.run(&image_with_literals(&base, &foreign), gas, 0, 256)?;
                }
                let mut null = base.clone();
                null[index] = op(0x20, 10 + index as u8, 0, 0);
                oracle.run(&image_with_literals(&null, &data), gas, 0, 256)?;
            }
            // Move the signature to HEAP, then deliberately change a payload word without
            // changing its original TLV digest. A recognized header still reserves full gas.
            let altered = [
                ptr(10, 1),
                PUBLISH,
                op(0x31, 10, 0, 8),
                op(0x20, 11, 10, 0),
                ptr(12, 2),
                ptr(10, 0),
                scalar,
                verify,
                HALT,
            ];
            oracle.run(&image_with_literals(&altered, &data), gas, 65_536, 8192)?;
            // Change the header as well: structural failure occurs before the reservation.
            let mut wrong_type = altered;
            wrong_type[2] = op(0x31, 10, 0, 0);
            oracle.run(&image_with_literals(&wrong_type, &data), gas, 65_536, 8192)?;
            let mut changed = data.clone();
            let mut bytes = sig.payload().to_vec();
            bytes[0] ^= 1;
            changed[1].1 = encode_tlv(PointerType::Blob, &bytes).unwrap();
            let damaged = oracle.run(&image_with_literals(&base, &changed), gas, 0, 256)?;
            assert_eq!(
                damaged,
                (0, 0),
                "stock accepted damaged scheme {scheme}, length {length}"
            );
        }
    }
    Ok(())
}
