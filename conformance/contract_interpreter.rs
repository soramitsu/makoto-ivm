//! Compare original stock signed contracts and memory in the Makoto reference interpreter.
use makoto_core::{FnId, IntTy};
use makoto_interp::{Interpreter, Limits, Outcome, Value};
use std::io::{self, Read};

fn bytes(src: &[u8]) -> Value {
    Value::Array(
        src.iter()
            .map(|&x| Value::Int(x.into(), IntTy::U8))
            .collect(),
    )
}

fn main() {
    let package = std::env::args_os()
        .nth(1)
        .expect("contract conformance package");
    let memory_bytes = std::env::args()
        .nth(2)
        .map_or(176, |s| s.parse().expect("comparison RAM size"));
    let field_count = std::env::args().nth(3).map_or(17, |n| n.parse::<usize>().unwrap());
    let checked =
        kamotsu::load(std::path::Path::new(&package)).expect("check contract conformance");
    let program = checked.program();
    let id = program
        .fns
        .iter()
        .position(|f| f.name.name == "check_machine")
        .unwrap();
    let vm = Interpreter::new(program).unwrap().with_limits(Limits {
        max_steps: 500_000_000,
        ..Limits::default()
    });
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let mut orig = input.as_slice();
    let mut count = 0;
    loop {
        let (first, tail) = orig.split_at(8);
        let image_len = u64::from_le_bytes(first.try_into().unwrap()) as usize;
        if image_len == 0 {
            assert!(tail.is_empty());
            break;
        }
        let (head, mut body) = orig.split_at(field_count * 8);
        let fields: Vec<_> = head
            .chunks_exact(8)
            .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
            .collect();
        let mut args = Vec::new();
        for n in [
            image_len,
            fields[1] as usize,
            fields[2] as usize,
            32,
            64,
            32,
        ] {
            let (value, rest) = body.split_at(n);
            args.push(bytes(value));
            body = rest;
        }
        args.push(Value::Array(
            fields
                .iter()
                .map(|&n| Value::Int(n.into(), IntTy::U64))
                .collect(),
        ));
        let (expected, tail) = body.split_at(memory_bytes);
        args.push(bytes(&vec![0; memory_bytes]));
        let run = vm
            .run_function(FnId(id as u32), &args, &[], &mut io::stderr())
            .unwrap();
        assert_eq!(
            run.outcome,
            Outcome::Returned(Value::Bool(true)),
            "case {count}"
        );
        assert!(run.contracts_ok(), "case {count}");
        assert_eq!(
            run.referents[7].as_ref(),
            Some(&bytes(expected)),
            "RAM in case {count}"
        );
        count += 1;
        orig = tail;
    }
    println!("{count}");
}
