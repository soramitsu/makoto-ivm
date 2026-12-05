//! Extract Unicode properties from the compiled ICU4X data selected by the pinned Rust model.
use icu_normalizer::{
    ComposingNormalizer, DecomposingNormalizer,
    properties::{
        CanonicalCombiningClassMapBorrowed, CanonicalCompositionBorrowed,
        CanonicalDecompositionBorrowed, Decomposed,
    },
};
use iroha_model_base::{name::Name, state_path::StatePath};
use std::str::FromStr;
fn main() {
    // Name's NFC entry point also checks the data's consensus semantic fingerprint.
    assert_eq!(Name::normalize("e\u{301}").unwrap().as_ref(), "é");
    let ccc = CanonicalCombiningClassMapBorrowed::new();
    let pairs = CanonicalCompositionBorrowed::new();
    let dec = CanonicalDecompositionBorrowed::new();
    let nfc = ComposingNormalizer::new_nfc();
    let nfd = DecomposingNormalizer::new_nfd();
    let mut prev = 0;
    for c in (0..=0x10ffff).filter_map(char::from_u32) {
        let x = c as u32;
        let class = ccc.get_u8(c);
        if class != prev {
            println!("C {x} {class}");
            prev = class;
        }
        if (0xac00..0xd7a4).contains(&x) {
            continue;
        }
        let mut buf = [0; 4];
        let raw = c.encode_utf8(&mut buf);
        if !nfc.is_normalized(raw) {
            println!("X {x}");
            continue;
        }
        if let Decomposed::Expansion(a, b) = dec.decompose(c) {
            if pairs.compose(a, b) == Some(c) {
                println!("P {} {} {x}", a as u32, b as u32);
            }
        }
        let decomposition: Vec<u32> = nfd
            .normalize_iter(std::iter::once(c))
            .map(u32::from)
            .collect();
        if decomposition != [x] {
            assert!((2..=4).contains(&decomposition.len()));
            print!("D {x}");
            for y in decomposition {
                print!(" {y}");
            }
            println!();
        }
    }
    for (tag, frame) in [
        (
            "NAME",
            norito::encode_canonical(&Name::from_str("x").unwrap()).unwrap(),
        ),
        (
            "PATH",
            norito::encode_canonical(&StatePath::from_str("x").unwrap()).unwrap(),
        ),
    ] {
        print!("{tag}");
        for b in frame {
            print!(" {b}");
        }
        println!();
    }
}
