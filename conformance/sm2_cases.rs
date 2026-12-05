//! Full SM2 verification through the stock DefaultHost, including structural errors and funding.
use super::{
    HALT, HEAP, INPUT, Memory, Oracle, PUBLISH, PointerType, encode_tlv, image_with_literals, op,
};
use iroha_crypto::{Sm2PrivateKey, Sm2PublicKey};
use std::io::{self, Write};

fn blob(bytes: &[u8]) -> (u8, Vec<u8>) {
    (0, encode_tlv(PointerType::Blob, bytes).unwrap())
}

pub(super) fn run<W: Write>(oracle: &mut Oracle<W>) -> io::Result<()> {
    let message = b"message for IVM SM2 verification";
    let ptr = |dest, index| op(0x34, dest, 0, index);
    let mut compact_success = false;
    for encoding in [0x60000000, 0x62000000] {
        let call = encoding | 0x91;
        for (id, explicit, seed) in [
            (Sm2PublicKey::DEFAULT_DISTID, false, 3),
            ("識別", true, 5),
            ("", true, 7),
        ] {
            let key = Sm2PrivateKey::new(id, [seed; 32]).unwrap();
            let sig = key.sign(message).to_bytes();
            let public = key.public_key();
            let plain = public.to_sec1_bytes(false).to_vec();
            let compressed = public.to_sec1_bytes(true).to_vec();
            let mut compact = compressed.clone();
            compact[0] = 5;
            for pk in [&plain, &compressed, &compact] {
                let data = [
                    blob(message),
                    blob(sig.as_ref()),
                    blob(pk),
                    blob(id.as_bytes()),
                ];
                let set_id = if explicit {
                    ptr(13, 3)
                } else {
                    op(0x20, 13, 0, 0)
                };
                let words = [ptr(10, 0), ptr(11, 1), ptr(12, 2), set_id, call, HALT];
                let image = image_with_literals(&words, &data);
                let expected = if pk[0] == 5 {
                    let decoded = Sm2PublicKey::from_sec1_bytes(id, pk).unwrap();
                    u64::from(decoded.to_sec1_bytes(false) == plain)
                } else {
                    1
                };
                compact_success |= pk[0] == 5 && expected == 1;
                assert_eq!(oracle.run(&image, 10000, 0, 256)?, (0, expected));
                let total = 9
                    + 64
                    + message.len() as u64
                    + 64
                    + pk.len() as u64
                    + if explicit { id.len() as u64 } else { 0 };
                for gas in [total - 1, total, total + 1] {
                    oracle.run(&image, gas, 0, 256)?;
                }
                let mut altered = data.clone();
                altered[0] = blob(b"other message");
                assert_eq!(
                    oracle.run(&image_with_literals(&words, &altered), 10000, 0, 256)?,
                    (0, 0)
                );
            }
            let data = [
                blob(message),
                blob(sig.as_ref()),
                blob(&compressed),
                blob(id.as_bytes()),
            ];
            let words = [ptr(10, 0), ptr(11, 1), ptr(12, 2), ptr(13, 3), call, HALT];
            for (index, bytes, status) in [
                (0, b"".as_slice(), 0),
                (1, &[0; 63], 0),
                (1, &[0; 64], 0),
                (2, &[0; 33], 0),
                (2, &[3; 34], 0),
                (2, &[0; 65], 0),
                (2, &[0xff; 33], 0),
                (2, &[0x03; 33], 0),
                (2, &[1], 0),
                (3, b"wrong", 0),
                (3, &[0xff], 20),
            ] {
                let mut altered = data.clone();
                altered[index] = blob(bytes);
                let actual = oracle.run(&image_with_literals(&words, &altered), 10000, 0, 256)?;
                assert_eq!(actual.0, status);
                if status == 0 {
                    assert_eq!(actual.1, 0);
                }
            }
            for i in 0..4 {
                let mut altered = data.clone();
                altered[i] = (0, encode_tlv(PointerType::NoritoBytes, b"x").unwrap());
                assert_eq!(
                    oracle
                        .run(&image_with_literals(&words, &altered), 10000, 0, 256)?
                        .0,
                    20
                );
                for invalid in [HEAP, INPUT + Memory::INPUT_SIZE - 6, u64::MAX] {
                    let mut bad = data.to_vec();
                    bad.push((1, invalid.to_le_bytes().to_vec()));
                    let mut c = words;
                    c[i] = op(0x35, 10 + i as u8, 0, 4);
                    assert_eq!(
                        oracle.run(&image_with_literals(&c, &bad), 10000, 0, 256)?.0,
                        20
                    );
                }
            }
            for first in [0, 65536] {
                let mixed = [
                    ptr(10, 2),
                    PUBLISH,
                    op(0x20, 12, 10, 0),
                    ptr(11, 1),
                    ptr(13, 3),
                    ptr(10, 0),
                    call,
                    HALT,
                ];
                assert_eq!(
                    oracle.run(&image_with_literals(&mixed, &data), 10000, first, 256)?,
                    (0, 1)
                );
            }
            let damaged = [
                ptr(10, 2),
                PUBLISH,
                op(0x31, 10, 0, 8),
                op(0x20, 12, 10, 0),
                ptr(11, 1),
                ptr(13, 3),
                ptr(10, 0),
                call,
                HALT,
            ];
            assert_eq!(
                oracle
                    .run(&image_with_literals(&damaged, &data), 10000, 65536, 256)?
                    .0,
                20
            );
        }
        // The distinguishing identity length is a u16 bit count for SM2's ZA.
        let maximum = "a".repeat(8191);
        let secret = Sm2PrivateKey::new(&maximum, [13; 32]).unwrap();
        let signature = secret.sign(message).to_bytes();
        let pk = secret.public_key().to_sec1_bytes(false);
        let words = [ptr(10, 0), ptr(11, 1), ptr(12, 2), ptr(13, 3), call, HALT];
        for (distid, sig, status, result) in [
            (maximum.as_bytes().to_vec(), signature.to_vec(), 0, 1),
            (vec![b'a'; 8192], signature.to_vec(), 0, 0),
            (vec![0xff; 8192], vec![], 20, 0),
        ] {
            let data = [blob(message), blob(&sig), blob(&pk), blob(&distid)];
            let observed = oracle.run(&image_with_literals(&words, &data), 20000, 0, 256)?;
            assert_eq!(observed.0, status);
            if status == 0 {
                assert_eq!(observed.1, result);
            }
        }
    }
    assert!(compact_success);
    Ok(())
}
