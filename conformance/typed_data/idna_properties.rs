//! UTS #46 canonical A-label property ranges from the reference's ICU4X data.
use idna_adapter::{
    Adapter, FIRST_BC_MASK, LAST_LTR_MASK, LAST_RTL_MASK, LEFT_OR_DUAL_JOINING_MASK,
    MIDDLE_LTR_MASK, MIDDLE_RTL_MASK, RIGHT_OR_DUAL_JOINING_MASK, RTL_MASK,
};
fn main() {
    let adapter = Adapter::new();
    let mut previous = None;
    for n in 0..=0x10ffffu32 {
        let flags = char::from_u32(n)
            .filter(|&c| {
                c != '\u{fffd}' && c != '.' && adapter.normalize_validate([c].into_iter()).eq([c])
            })
            .map_or(0, |c| {
                let b = adapter.bidi_class(c);
                let j = adapter.joining_type(c);
                [
                    true,
                    adapter.is_mark(c),
                    adapter.is_virama(c),
                    j.is_transparent(),
                    LEFT_OR_DUAL_JOINING_MASK.intersects(j.to_mask()),
                    RIGHT_OR_DUAL_JOINING_MASK.intersects(j.to_mask()),
                    RTL_MASK.intersects(b.to_mask()),
                    FIRST_BC_MASK.intersects(b.to_mask()),
                    b.is_ltr(),
                    b.is_nonspacing_mark(),
                    LAST_LTR_MASK.intersects(b.to_mask()),
                    LAST_RTL_MASK.intersects(b.to_mask()),
                    MIDDLE_LTR_MASK.intersects(b.to_mask()),
                    MIDDLE_RTL_MASK.intersects(b.to_mask()),
                    b.is_european_number(),
                    b.is_arabic_number(),
                ]
                .into_iter()
                .enumerate()
                .fold(0u64, |acc, (i, yes)| acc | ((yes as u64) << i))
            });
        if previous != Some(flags) {
            println!("{}", (u64::from(n) << 16) | flags);
            previous = Some(flags);
        }
    }
}
