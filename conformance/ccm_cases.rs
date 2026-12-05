//! Exercise SM4-CCM through admitted baseline images and the stock IVM host.
use super::{HALT, Oracle, image_with_literals, op};
use iroha_crypto::Sm4Key;
use ivm::pointer_abi::{PointerType, encode_tlv};
use std::io::{self, Write};

fn program(
    parts: &[Vec<u8>; 4],
    selector: u64,
    open: bool,
    omit_aad: bool,
    wrong_type: Option<usize>,
    publish: bool,
) -> Vec<u8> {
    let mut data: Vec<_> = parts
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let kind = if wrong_type == Some(i) {
                PointerType::AccountId
            } else {
                PointerType::Blob
            };
            (0, encode_tlv(kind, p).unwrap())
        })
        .collect();
    data.push((1, selector.to_le_bytes().to_vec()));
    if publish {
        // Select the full-INPUT image in the cross-backend fixture. This guest
        // publishes both operands and its result beyond the short 160-byte window.
        data.push((0, encode_tlv(PointerType::Blob, &[0; 160]).unwrap()));
    }
    let mut words = vec![];
    for index in 0..4u8 {
        if index == 2 && omit_aad {
            continue;
        }
        words.push(op(0x34, 10 + index, 0, index));
        if publish && (index == 0 || index == 1) {
            if index != 0 {
                words.push(op(0x01, 10, 11, 0));
            }
            words.push(0x6000_00e0);
            if index == 0 {
                words.push(op(0x01, 6, 10, 0));
            } else {
                words.push(op(0x01, 11, 10, 0));
            }
        }
    }
    if publish {
        words.push(op(0x01, 10, 6, 0));
    }
    words.extend([
        op(0x35, 14, 0, 4),
        if open { 0x6200_0095 } else { 0x6000_0094 },
        HALT,
    ]);
    image_with_literals(&words, &data)
}

pub(super) fn run<W: Write>(oracle: &mut Oracle<W>) -> io::Result<()> {
    let key_bytes = [0x5du8; 16];
    let key = Sm4Key::new(key_bytes);
    for (i, width) in (4..=16usize).step_by(2).enumerate() {
        let nonce: Vec<u8> = (0..7 + i as u8).map(|b| 0x80 + b).collect();
        let msg: Vec<u8> = (0..[0, 1, 15, 16, 17, 31, 32][i])
            .map(|j| j * 3 + 1)
            .collect();
        let aad: Vec<u8> = (0..[0, 3, 14, 15, 16, 17, 32][i])
            .map(|j| 0x70 - j)
            .collect();
        let (mut sealed, tag) = key.encrypt_ccm(&nonce, &aad, &msg, width).unwrap();
        sealed.extend(tag);
        let selector = if width == 16 { 0 } else { width as u64 };
        for open in [false, true] {
            let parts = [
                key_bytes.to_vec(),
                nonce.clone(),
                aad.clone(),
                if open { sealed.clone() } else { msg.clone() },
            ];
            let program = program(&parts, selector, open, i == 0, None, false);
            let (status, pointer) = oracle.run(&program, 100000, 0, 256)?;
            assert_eq!(status, 0);
            assert_ne!(pointer, 0);
            if i == 2 {
                for gas in [3, 85, 86, 87, 88, 89, 90, 91, 92, 130] {
                    oracle.run(&program, gas, 0, 256)?;
                }
                oracle.run(&program, 100000, 65536, 256)?;
                oracle.run(&program, 100000, 65536, 0)?;
            }
        }
        let mut damaged = sealed;
        *damaged.last_mut().unwrap() ^= 1;
        let parts = [key_bytes.to_vec(), nonce, aad, damaged];
        assert_eq!(
            oracle.run(
                &program(&parts, selector, true, i == 0, None, false),
                100000,
                0,
                256
            )?,
            (0, 0)
        );
    }
    let parts = [key_bytes.to_vec(), vec![7; 12], vec![6; 9], vec![4; 19]];
    for i in 0..4 {
        assert_eq!(
            oracle
                .run(
                    &program(&parts, 8, false, false, Some(i), false),
                    100000,
                    0,
                    256
                )?
                .0,
            20
        );
    }
    for (field, wrong_len, selector, open) in [
        (0, 15, 16, false),
        (1, 6, 16, false),
        (1, 14, 16, false),
        (3, 3, 4, true),
        (3, 16, 5, false),
        (3, 16, u64::MAX, false),
    ] {
        let mut inval = parts.clone();
        inval[field].resize(wrong_len, 3);
        assert_eq!(
            oracle.run(
                &program(&inval, selector, open, false, None, false),
                100000,
                0,
                256
            )?,
            (0, 0)
        );
    }
    let materialized = program(&parts, 8, false, false, None, true);
    let (status, pointer) = oracle.run(&materialized, 100000, 0, 256)?;
    assert_eq!(status, 0);
    assert_ne!(pointer, 0);
    Ok(())
}
