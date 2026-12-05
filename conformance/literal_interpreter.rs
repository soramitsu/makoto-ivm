//! Feed dynamically sized original images and RAM into the ordinary Makoto reference interpreter.
use makoto_core::{FnId, IntTy};
use makoto_interp::{Interpreter, Limits, Outcome, Value};
use std::{
    io::{self, Read},
    path::PathBuf,
};

fn bytes(values: &[u8]) -> Value {
    Value::Array(
        values
            .iter()
            .map(|&n| Value::Int(i128::from(n), IntTy::U8))
            .collect(),
    )
}
fn main() {
    let package = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .expect("literal conformance package"),
    );
    let checked = kamotsu::load(&package).expect("check literal conformance");
    let p = checked.program();
    let idx = p
        .fns
        .iter()
        .position(|f| f.name.name == "check_machine")
        .expect("conformance driver");
    let vm = Interpreter::new(p).unwrap().with_limits(Limits {
        max_steps: 500_000_000,
        ..Limits::default()
    });
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut items = data.as_slice();
    let mut total = 0;
    while !items.is_empty() {
        let (numbers, rest) = items.split_at(16 * 8);
        let fields: Vec<_> = numbers
            .chunks_exact(8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
            .collect();
        let length = usize::try_from(fields[0]).unwrap();
        let heap = usize::try_from(fields[3]).unwrap();
        let (image, rest) = rest.split_at(length);
        let proof_output = fields[2] & (1 << 62) != 0;
        let (cursor, rest) = if proof_output {
            let (prefix, remaining) = rest.split_at(8);
            (u64::from_le_bytes(prefix.try_into().unwrap()), remaining)
        } else {
            (0, rest)
        };
        let input_len = if length > 512 { 65536 } else { 288 };
        let output_len = if fields[2] & (1 << 61) != 0 {
            98304
        } else if proof_output {
            288
        } else {
            0
        };
        let (registers, rest) = if fields[2] & (1 << 60) != 0 {
            let (packed, rest) = rest.split_at(32 * 8);
            (
                packed
                    .chunks_exact(8)
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                    .collect::<Vec<_>>(),
                rest,
            )
        } else {
            (vec![0; 32], rest)
        };
        let (expected, rest) = rest.split_at(input_len + heap + output_len);
        items = rest;
        let input = [
            bytes(image),
            Value::Int(length as i128, IntTy::Usize),
            Value::Array(
                fields
                    .iter()
                    .map(|&n| Value::Int(i128::from(n), IntTy::U64))
                    .collect(),
            ),
            bytes(&vec![0; expected.len()]),
            Value::Int(cursor as i128, IntTy::U64),
            Value::Array(
                registers
                    .into_iter()
                    .map(|n| Value::Int(n as i128, IntTy::U64))
                    .collect(),
            ),
        ];
        let run = vm
            .run_function(FnId(idx as u32), &input, &[], &mut io::stderr())
            .expect("execute");
        assert_eq!(
            run.outcome,
            Outcome::Returned(Value::Bool(true)),
            "case {total}"
        );
        assert!(run.contracts_ok(), "case {total} failed its contracts: {:?}, {:?}", run.violations, run.domain_violations);
        assert_eq!(
            run.referents[3].as_ref(),
            Some(&bytes(expected)),
            "case {total} RAM"
        );
        total += 1;
    }
    println!("{total}");
}
