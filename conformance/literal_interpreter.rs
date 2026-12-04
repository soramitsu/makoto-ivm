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
        let (expected, rest) = rest.split_at(if length > 512 {
            65536 + heap
        } else {
            288 + heap
        });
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
        ];
        let run = vm
            .run_function(FnId(idx as u32), &input, &[], &mut io::stderr())
            .expect("execute");
        assert_eq!(
            run.outcome,
            Outcome::Returned(Value::Bool(true)),
            "case {total}"
        );
        assert!(run.contracts_ok(), "case {total} failed its contracts");
        assert_eq!(
            run.referents[3].as_ref(),
            Some(&bytes(expected)),
            "case {total} RAM"
        );
        total += 1;
    }
    println!("{total}");
}
