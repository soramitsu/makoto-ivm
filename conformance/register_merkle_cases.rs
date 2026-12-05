//! The compact register tree uses the first 32 public words and a depth-local root.
use super::{HALT, HEAP, INPUT, Oracle, image_with_literals, op};
use std::io::{self, Write};
pub(super) fn run<W: Write>(oracle: &mut Oracle<W>) -> io::Result<()> {
    for enc in [0x6000_0000, 0x6200_0000] {
        let program = [
            op(0x35, 10, 0, 0),
            op(0x35, 11, 0, 1),
            op(0x35, 12, 0, 2),
            op(0x35, 13, 0, 3),
            op(0x35, 14, 0, 4),
            enc | 0xff,
            HALT,
        ];
        let values = |idx, dest, cap, root| {
            [idx, dest, cap, root, 0xfafdbac1020408u64].map(|v| (1, v.to_le_bytes().to_vec()))
        };
        for index in [0, 1, 4, 10, 11, 12, 13, 14, 31, 32, 255, u64::MAX] {
            for cap in [0, 1, 2, 5, 32, u64::MAX] {
                let image = image_with_literals(&program, &values(index, HEAP, cap, HEAP + 208));
                oracle.run(&image, 250, 0, 256)?;
            }
        }
        for cap in [0, 1, 2, 3, 4, 5] {
            let image = image_with_literals(&program, &values(15, HEAP, cap, 0));
            let exact = 5 + 5 + 16 + if cap == 0 { 5 } else { cap };
            for gas in [4, 5, 9, 10, 11, exact - 1, exact, exact + 1] {
                oracle.run(&image, gas, 0, 256)?;
            }
        }
        for dest in [
            0,
            HEAP + 1,
            HEAP + 248,
            HEAP + 253,
            HEAP + 255,
            HEAP + 256,
            INPUT,
            u64::MAX,
        ] {
            for root in [0, HEAP + 3, HEAP + 250, INPUT] {
                let image = image_with_literals(&program, &values(27, dest, 2, root));
                oracle.run(&image, 80, 0, 256)?;
            }
        }
        oracle.proof_output = true;
        for dest in [0x210000, 0x210003, 0x217fe0, 0x217ffa, 0x217ffe, HEAP + 253] {
            for root in [0, 0x210000, 0x2100b0, 0x217ff0, HEAP + 11] {
                let image = image_with_literals(&program, &values(27, dest, 5, root));
                oracle.run(&image, 90, 0, 256)?;
            }
        }
        // Mutate one committed word before regenerating a different proof in the same invocation.
        let repeated = [
            &program[..6],
            &[op(0x35, 10, 0, 0), op(0x20, 14, 14, 1), enc | 0xff, HALT],
        ]
        .concat();
        let image = image_with_literals(&repeated, &values(27, HEAP, 4, HEAP + 160));
        oracle.run(&image, 160, 0, 256)?;
        oracle.proof_output = false;
    }
    Ok(())
}
