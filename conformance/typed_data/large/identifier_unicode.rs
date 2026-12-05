//! Reproduce scalar-property transitions using the pinned Rust standard library.
fn main() {
    let mut previous = 0;
    for n in 128..=0x10ffff {
        let class = match char::from_u32(n) {
            Some(c) if c.is_alphabetic() => 2,
            Some(c) if c.is_alphanumeric() => 1,
            _ => 0,
        };
        if class != previous {
            println!("{}", (n << 2) | class);
            previous = class;
        }
    }
}
