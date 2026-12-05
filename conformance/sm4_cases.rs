//! Exercise SM4-GCM and SM4-CCM through admitted baseline images and the stock IVM host.
use super::{HALT, Oracle, image_with_literals, op};
use iroha_crypto::Sm4Key;
use ivm::pointer_abi::{PointerType, encode_tlv};
use std::io::{self, Write};

fn program(
    parts: &[Vec<u8>; 4],
    selector: u64,
    instruction: u32,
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
    words.extend([op(0x35, 14, 0, 4), instruction, HALT]);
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
            let program = program(
                &parts,
                selector,
                if open { 0x62000095 } else { 0x60000094 },
                i == 0,
                None,
                false,
            );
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
                &program(&parts, selector, 0x62000095, i == 0, None, false),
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
                    &program(&parts, 8, 0x60000094, false, Some(i), false),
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
                &program(
                    &inval,
                    selector,
                    if open { 0x62000095 } else { 0x60000094 },
                    false,
                    None,
                    false
                ),
                100000,
                0,
                256
            )?,
            (0, 0)
        );
    }
    let materialized = program(&parts, 8, 0x60000094, false, None, true);
    let (status, pointer) = oracle.run(&materialized, 100000, 0, 256)?;
    assert_eq!(status, 0);
    assert_ne!(pointer, 0);
    Ok(())
}

/// Compare all public gas, guest memory, registers and authenticated outputs.
pub(super) fn run_gcm<W: Write>(oracle: &mut Oracle<W>) -> io::Result<()> {
    let key_bytes = [0x27; 16];
    let nonce = [0xa3; 12];
    let key = Sm4Key::new(key_bytes);
    for (round, n) in [0, 1, 15, 16, 17, 31, 32].into_iter().enumerate() {
        let aad: Vec<u8> = (0..[0, 3, 15, 16, 17, 31, 32][round])
            .map(|j| 0x41 + j)
            .collect();
        let msg: Vec<u8> = (0..n).map(|j| 0x55 ^ j).collect();
        let (mut sealed, tag) = key.encrypt_gcm(&nonce, &aad, &msg).unwrap();
        sealed.extend(tag);
        for open in [false, true] {
            let op = if open { 0x62000093 } else { 0x60000092 };
            let parts = [
                key_bytes.to_vec(),
                nonce.to_vec(),
                aad.clone(),
                if open { sealed.clone() } else { msg.clone() },
            ];
            // A register ignored by stock GCM must not select a CCM tag size.
            let guest = program(&parts, u64::MAX, op, aad.is_empty(), None, false);
            let (status, pointer) = oracle.run(&guest, 10000, 0, 256)?;
            assert_eq!(status, 0);
            assert_ne!(pointer, 0);
            if n == 16 {
                for gas in [1, 27, 55, 80, 96, 97, 98, 99, 100, 101, 102, 103, 104, 140] {
                    oracle.run(&guest, gas, 0, 256)?;
                }
                oracle.run(&guest, 10000, 65536, 256)?;
                oracle.run(&guest, 10000, 65536, 0)?;
            }
        }
        *sealed.last_mut().unwrap() ^= 1;
        assert_eq!(
            oracle.run(
                &program(
                    &[key_bytes.to_vec(), nonce.to_vec(), aad.clone(), sealed],
                    0,
                    0x62000093,
                    aad.is_empty(),
                    None,
                    false
                ),
                10000,
                0,
                256
            )?,
            (0, 0)
        );
    }
    let parts = [
        key_bytes.to_vec(),
        nonce.to_vec(),
        vec![0x2a; 11],
        vec![0x30; 33],
    ];
    for index in 0..4 {
        assert_eq!(
            oracle
                .run(
                    &program(&parts, 0, 0x60000092, false, Some(index), false),
                    10000,
                    0,
                    256
                )?
                .0,
            20
        );
    }
    for (i, n) in [(0, 15), (1, 11), (1, 13), (3, 15)] {
        let mut invalid = parts.clone();
        invalid[i].resize(n, 0);
        assert_eq!(
            oracle.run(
                &program(&invalid, 0, 0x62000093, false, None, false),
                10000,
                0,
                256
            )?,
            (0, 0)
        );
    }
    let (status, pointer) = oracle.run(
        &program(&parts, 0, 0x60000092, false, None, true),
        10000,
        0,
        256,
    )?;
    assert_eq!(status, 0);
    assert_ne!(pointer, 0);
    Ok(())
}
