//! General contract State. Generated contracts declare several scalar states,
//! write, replace, delete and read them, and fault at chosen positions. Each
//! case runs through the production iroha_core CoreHost with a durable World
//! snapshot and output limits. The WsvHost mock is a diagnostic control only.
//! The harness appends contract_artifact() from Iroha's header-binding test.
//!
//! stdout: binary cases for the checked-native Makoto driver.
//! argv[1]: one expected result line per case.
use iroha_core::smartcontracts::ivm::host::{CoreHost, HostOutputLimits};
mod general_programs;
mod state_order;
use general_programs::*;
use ivm::{EmbeddedStateType as Ty, IvmProfileId, Memory, VMError, VmTrap};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Write};

const UNLIMITED: (u64, u64) = (4096, 8_388_608);

fn status_of(result: Result<(), VMError>) -> u64 {
    match result {
        Ok(()) => 0,
        Err(VMError::Trap(VmTrap::HostOutputBudgetExceeded { resource, .. })) => match resource {
            ivm::HostOutputResource::Items => 25,
            ivm::HostOutputResource::Bytes => 26,
        },
        Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
        Err(VMError::Trap(VmTrap::SyscallOutOfGas { phase, .. })) => 100 + u64::from(phase),
        Err(VMError::Trap(VmTrap::AssertionFailed)) => 2,
        Err(VMError::Trap(VmTrap::PermissionDenied)) => 13,
        Err(VMError::Trap(VmTrap::DecodeError)) => 10,
        Err(VMError::Trap(VmTrap::NoritoInvalid)) => 11,
        Err(VMError::Trap(VmTrap::PointerAbiFault(fault))) => 200 + fault.tag(),
        Err(other) => {
            eprintln!("unclassified Rust outcome {other:?}");
            999
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

struct Ran {
    line: String,
    status: u64,
    remaining: u64,
    items: u64,
    bytes: u64,
}

fn run_core(
    image: &[u8],
    keys: &iroha_crypto::KeyPair,
    world: &BTreeMap<String, Vec<u8>>,
    gas: u64,
    limits: (u64, u64),
) -> Ran {
    let authority = iroha_data_model::account::AccountId::new(keys.public_key().clone());
    let address = ADDRESS.parse().unwrap();
    let mut snapshot = BTreeMap::new();
    for (name, value) in world {
        let path = ivm::mock_wsv::contract_state_path(&address, &name.parse().unwrap()).unwrap();
        snapshot.insert(path, value.clone());
    }
    let mut host = CoreHost::new(authority.clone());
    host.set_durable_state_snapshot(snapshot);
    host.bind_contract_runtime_context_for_reference(
        authority,
        address.clone(),
        "run",
        ivm::contract_code_hash(image),
    );
    host.restrict_output_limits(HostOutputLimits::new(limits.0 as _, limits.1 as _));
    let mut vm = ivm::IVM::new(100);
    vm.set_host(host);
    vm.memory.set_heap_max_limit(256).unwrap();
    vm.memory.set_heap_limit(256).unwrap();
    vm.set_gas_limit(gas);
    if let Err(error) = vm
        .load_program_for_profile(image, IvmProfileId::BASELINE_ABI_V1)
        .and_then(|()| vm.select_entrypoint("run"))
    {
        eprintln!("CoreHost refuses to load: {error:?}");
        return Ran { line: "990 - - - - - - - - -".into(), status: 990, remaining: gas, items: 0, bytes: 0 };
    }
    let status = status_of(vm.run());
    let mut input = vec![0; 4096];
    vm.load_bytes(Memory::INPUT_START, &mut input).unwrap();
    let digest = iroha_crypto::Hash::new(&input);
    let (pc, remaining, r5, r10, r11) =
        (vm.pc(), vm.remaining_gas(), vm.register(5), vm.register(10), vm.register(11));
    let host = vm
        .host_mut_any()
        .unwrap()
        .downcast_mut::<CoreHost>()
        .unwrap();
    let items = host.retained_output_items();
    let bytes = host.retained_output_bytes();
    let changes = host.drain_durable_state_overlay();
    let prefix = format!(
        "{}/",
        ivm::mock_wsv::contract_state_path(&address, &"x".parse().unwrap())
            .unwrap()
            .as_ref()
            .strip_suffix("/x")
            .unwrap()
    );
    let mut journal = String::new();
    for (path, value) in &changes {
        let logical = path.as_ref().strip_prefix(&prefix).unwrap();
        let _ = write!(
            journal,
            "{}:{};",
            hex(logical.as_bytes()),
            value.as_ref().map_or("-".to_owned(), |v| hex(v))
        );
    }
    let line = if status == 0 {
        format!(
            "{status} {pc} {remaining} {r5} {r10} {r11} {items} {bytes} {journal} {}",
            hex(digest.as_ref())
        )
    } else {
        format!("{status} {pc} {remaining} - - - - - - -")
    };
    Ran { line, status, remaining, items, bytes }
}

/// Diagnostic control: the WsvHost mock has no output meter and no ledger
/// namespace policy. Report how often it agrees with CoreHost.
fn run_mock(
    image: &[u8],
    keys: &iroha_crypto::KeyPair,
    world: &BTreeMap<String, Vec<u8>>,
    gas: u64,
) -> (u64, u64, u64) {
    use ivm::host::IVMHost;
    use ivm::mock_wsv::{MockWorldStateView, WsvHost, contract_state_path};
    let authority = iroha_data_model::account::AccountId::new(keys.public_key().clone());
    let address = ADDRESS.parse().unwrap();
    let mut state = MockWorldStateView::new();
    for (name, value) in world {
        let path = contract_state_path(&address, &name.parse().unwrap()).unwrap();
        state.sc_set(path.as_ref(), value.clone()).unwrap();
    }
    let mut ledger = WsvHost::new_with_subject(state, authority.clone());
    ledger
        .bind_contract_runtime_context(authority, address, "run".into())
        .unwrap();
    ledger.begin_tx(&ivm::parallel::StateAccessSet::new()).unwrap();
    let mut vm = ivm::IVM::new(100);
    vm.set_host(ledger);
    vm.memory.set_heap_max_limit(256).unwrap();
    vm.memory.set_heap_limit(256).unwrap();
    vm.set_gas_limit(gas);
    vm.load_program_for_profile(image, IvmProfileId::BASELINE_ABI_V1)
        .unwrap();
    vm.select_entrypoint("run").unwrap();
    let status = status_of(vm.run());
    (status, vm.pc(), vm.remaining_gas())
}

struct Emitter<'a> {
    original: &'a [u8],
    keys: iroha_crypto::KeyPair,
    out: io::StdoutLock<'static>,
    expected: String,
    cases: usize,
    mock_agree: usize,
    mock_differ: Vec<String>,
    pinned: Vec<String>,
}

impl Emitter<'_> {
    /// kind 0 compares every field. kind 1 expects the local UnopenedState
    /// deferral and kind 2 the local admission refusal; both pin Rust's line.
    fn emit(
        &mut self,
        label: &str,
        program: &Program,
        ops: &[Op],
        opened: &[&str],
        world: &BTreeMap<String, Vec<u8>>,
        gas: u64,
        limits: (u64, u64),
        kind: u64,
    ) -> io::Result<Ran> {
        let image = program.image(self.original, ops);
        let signed = sign(&image, &self.keys);
        let ran = run_core(&image, &self.keys, world, gas, limits);
        if ran.status != 25 && ran.status != 26 {
            let (status, pc, remaining) = run_mock(&image, &self.keys, world, gas);
            let core: Vec<&str> = ran.line.split(' ').collect();
            if status.to_string() == core[0]
                && pc.to_string() == core[1]
                && remaining.to_string() == core[2]
            {
                self.mock_agree += 1;
            } else {
                self.mock_differ.push(format!(
                    "{label} gas {gas}: CoreHost {} {} {} WsvHost {status} {pc} {remaining}",
                    core[0], core[1], core[2]
                ));
            }
        }
        let rows = openings(program, opened, world);
        write_case(self, &image, &signed, &rows, gas, limits, kind, &ran.line, label)?;
        Ok(ran)
    }
}

/// Append one case to the driver stream and its CoreHost line to the
/// expected file.
fn write_case(
    e: &mut Emitter<'_>,
    image: &[u8],
    signed: &Signed,
    rows: &[u8],
    gas: u64,
    limits: (u64, u64),
    kind: u64,
    line: &str,
    label: &str,
) -> io::Result<()> {
    let hash = ivm::contract_code_hash(image);
    for f in [
        image.len() as u64,
        signed.frame.len() as u64,
        gas,
        limits.0,
        limits.1,
        rows.len() as u64,
        kind,
    ] {
        e.out.write_all(&f.to_le_bytes())?;
    }
    for v in [image, signed.frame.as_slice(), signed.public.as_slice(), signed.signature.as_slice(), hash.as_ref(), rows] {
        e.out.write_all(v)?;
    }
    if kind != 0 {
        e.pinned.push(format!("{label} gas {gas}: Rust {line}"));
    }
    let _ = writeln!(e.expected, "{kind} {line}");
    e.cases += 1;
    Ok(())
}

fn main() -> io::Result<()> {
    let original = contract_artifact();
    assert_eq!(
        original[original.len() - 16..],
        END.iter().copied().flat_map(u32::to_le_bytes).collect::<Vec<_>>()
    );
    let expected_path = std::env::args().nth(1).expect("expected-line path");
    let keys = iroha_crypto::KeyPair::from_seed(vec![7; 32], iroha_crypto::Algorithm::Ed25519);
    let mut e = Emitter {
        original: &original,
        keys,
        out: io::stdout().lock(),
        expected: String::new(),
        cases: 0,
        mock_agree: 0,
        mock_differ: vec![],
        pinned: vec![],
    };

    if std::env::args().nth(2).as_deref() == Some("order") {
        let totals = state_order::emit(&mut e)?;
        e.out.write_all(&0u64.to_le_bytes())?;
        std::fs::write(&expected_path, &e.expected)?;
        let labels = std::path::Path::new(&expected_path).with_extension("labels");
        std::fs::write(labels, totals.labels.join("\n") + "\n")?;
        eprintln!(
            "check-order cases: {} generated, {} refused by Rust admission, {} where CoreHost differs from the predicted first check",
            totals.cases,
            totals.refused_by_rust,
            totals.order_mismatches.len()
        );
        for line in &totals.order_mismatches {
            eprintln!("  order {line}");
        }
        for line in &e.pinned {
            eprintln!("pinned {line}");
        }
        eprintln!("{}", e.cases);
        return Ok(());
    }

    // Three declared states. CNTR order is not path order: publication must
    // follow the overlay's byte order alpha, beta, gamma.
    let (program, main_ops, world) = main_program();
    let all = ["alpha", "beta", "gamma"];
    // Gas: every prefix's exact consumption, one unit below and one above.
    let entry = 100_000
        - run_core(&program.image(&original, &[]), &e.keys, &world, 100_000, UNLIMITED).remaining;
    let mut cuts = std::collections::BTreeSet::from([0u64, entry - 1, entry]);
    let mut totals = vec![];
    for k in 0..=main_ops.len() {
        let ran = run_core(&program.image(&original, &main_ops[..k]), &e.keys, &world, 100_000, UNLIMITED);
        assert_eq!(ran.status, 0, "prefix {k}");
        let used = 100_000 - ran.remaining - entry;
        // The epilogue costs the same in every prefix; the full program adds it once.
        // A GET ends with one register move, so -2 underfunds its call.
        for g in [used + entry - 2, used + entry - 1, used + entry, used + entry + 1] {
            cuts.insert(g);
        }
        totals.push((ran.items, ran.bytes));
    }
    for gas in cuts {
        e.emit("main", &program, &main_ops, &all, &world, gas, UNLIMITED, 0)?;
    }
    // Output limits: each prefix total exactly, one item short and one byte short.
    let mut limits = std::collections::BTreeSet::new();
    for (items, bytes) in totals {
        limits.insert((items, bytes));
        if items > 0 {
            limits.insert((items - 1, bytes));
        }
        if bytes > 0 {
            limits.insert((items, bytes - 1));
        }
    }
    for limit in limits {
        e.emit("limits", &program, &main_ops, &all, &world, 100_000, limit, 0)?;
    }
    // Faults at every position: a type mismatch, an undeclared path, a
    // suffix on a scalar, an opaque and a read-only system path. Every staged
    // write before the fault must be discarded.
    for fault in [Op::Set(1, 4), Op::Set(3, 0), Op::Set(5, 0), Op::Set(4, 0), Op::Del(6), Op::Get(7)] {
        for k in 0..=main_ops.len() {
            let mut ops = main_ops[..k].to_vec();
            ops.push(fault);
            ops.extend_from_slice(&main_ops[k..]);
            e.emit("fault", &program, &ops, &all, &world, 100_000, UNLIMITED, 0)?;
        }
    }
    // Absent World: every first write inserts.
    let empty = BTreeMap::new();
    e.emit("insert", &program, &main_ops, &all, &empty, 100_000, UNLIMITED, 0)?;
    // Reads of undeclared paths resolve the declaration before the namespace.
    for op in [Op::Get(3), Op::Get(6), Op::Get(5)] {
        e.emit("undeclared-read", &program, &[op], &all, &world, 100_000, UNLIMITED, 0)?;
    }
    // Pinned local deferrals: Rust continues with gamma's World value.
    e.emit("unopened", &program, &main_ops, &["alpha", "beta"], &world, 100_000, UNLIMITED, 1)?;
    e.emit("unopened-read", &program, &[Op::Get(2)], &["alpha", "beta"], &world, 100_000, UNLIMITED, 1)?;
    // Slot workspace bound: a record above 1,024 bytes. Rust stores and reads
    // it; Makoto stops the SET with Workspace (903) and refuses the opening (902).
    let mut big = program.clone();
    big.values.push(bytes_record(&[9; 1100]));
    e.emit("workspace", &big, &[Op::Set(2, 5)], &all, &world, 100_000, UNLIMITED, 4)?;
    let mut heavy = world.clone();
    heavy.insert("gamma".to_owned(), bytes_record(&[9; 1100]));
    e.emit("large-opening", &program, &[Op::Get(2)], &all, &heavy, 100_000, UNLIMITED, 3)?;

    // One declared state runs on the single-slot opening (bind_scalar and
    // bind_record). Writes to other paths check the namespace first.
    let single = Program {
        states: vec![("alpha", Ty::Int, 0)],
        ..program.clone()
    };
    for op in [Op::Set(4, 0), Op::Del(6), Op::Set(3, 0), Op::Set(5, 0), Op::Get(7), Op::Get(3)] {
        e.emit("single", &single, &[Op::Set(0, 0), op], &["alpha"], &world, 100_000, UNLIMITED, 0)?;
    }
    e.emit("single", &single, &[Op::Get(0), Op::Set(0, 0), Op::Get(0)], &["alpha"], &world, 100_000, UNLIMITED, 0)?;

    // Consensus fee keys. CoreHost denies SET and DEL when the scoped key
    // sc/<64 hex>/<first segment> names ValidationFeeRewards or
    // ValidationFeeConversion (validation_fee_rewards::is_reserved_state_key),
    // after the namespace policy and before the declaration; reads are not
    // affected. Undeclared paths, declared states on both openings, and a
    // declared state left unopened (a write is denied first, a read defers).
    let mut fee = program.clone();
    fee.paths.extend(
        ["ValidationFeeRewards", "ValidationFeeConversion/x", "ValidationFeeRewards_x", "ValidationFeeConversion"]
            .map(String::from),
    );
    let fee_single = Program { states: vec![("alpha", Ty::Int, 0)], ..fee.clone() };
    for op in [Op::Set(8, 0), Op::Del(9), Op::Set(10, 0), Op::Del(11), Op::Get(8)] {
        e.emit("fee-undeclared", &fee, &[Op::Set(0, 0), op], &all, &world, 100_000, UNLIMITED, 0)?;
        e.emit("fee-undeclared-single", &fee_single, &[Op::Set(0, 0), op], &["alpha"], &world, 100_000, UNLIMITED, 0)?;
    }
    let mut fee_world = world.clone();
    fee_world.insert("ValidationFeeRewards".to_owned(), int_record(5));
    fee_world.insert("ValidationFeeConversion".to_owned(), int_record(6));
    let fee_declared = Program {
        states: vec![("alpha", Ty::Int, 0), ("ValidationFeeRewards", Ty::Int, 0), ("beta", Ty::Bool, 3)],
        ..fee.clone()
    };
    let fee_declared_single = Program { states: vec![("ValidationFeeConversion", Ty::Int, 0)], ..fee.clone() };
    for op in [Op::Set(8, 0), Op::Del(8), Op::Get(8)] {
        let opened = ["alpha", "ValidationFeeRewards", "beta"];
        e.emit("fee-declared", &fee_declared, &[Op::Set(0, 0), op], &opened, &fee_world, 100_000, UNLIMITED, 0)?;
        let deferred = if matches!(op, Op::Get(_)) { 1 } else { 0 };
        e.emit("fee-unopened", &fee_declared, &[op], &["alpha", "beta"], &fee_world, 100_000, UNLIMITED, deferred)?;
    }
    for op in [Op::Set(11, 0), Op::Del(11), Op::Get(11)] {
        e.emit("fee-declared-single", &fee_declared_single, &[op], &["ValidationFeeConversion"], &fee_world, 100_000, UNLIMITED, 0)?;
    }

    // Entry hints do not gate CoreHost execution of one state: a write hint
    // naming one state, a read hint naming one state, or wildcards. Every
    // opened declared state stays readable and writable once admitted. Hints
    // that name only an unopened state leave the opened ones without access,
    // and Makoto refuses the entry before execution (kind 2).
    let hinted = |read: &[&str], write: &[&str]| Program {
        hints: Some((
            read.iter().map(|s| s.to_string()).collect(),
            write.iter().map(|s| s.to_string()).collect(),
        )),
        ..program.clone()
    };
    let every = ["state:gamma", "state:alpha", "state:beta"];
    let hint_cases: [(&[&str], &[&str], Vec<Op>, &[&str], u64); 5] = [
        (&every, &["state:alpha"], vec![Op::Set(1, 1), Op::Del(2), Op::Get(1), Op::Set(0, 0)], &all, 0),
        (&["state:alpha"], &["state:alpha"], vec![Op::Get(2), Op::Get(1), Op::Set(2, 3), Op::Set(0, 0)], &all, 0),
        (&["*"], &["state:gamma"], main_ops.clone(), &all, 0),
        (&every, &["*"], main_ops.clone(), &all, 0),
        (&["state:gamma"], &["state:gamma"], vec![Op::Get(0), Op::Set(0, 0), Op::Del(1)], &["alpha", "beta"], 2),
    ];
    for (read, write, ops, opened, kind) in hint_cases {
        let narrow = hinted(read, write);
        e.emit("hints", &narrow, &ops, opened, &world, 100_000, UNLIMITED, kind)?;
        let ran = run_core(&narrow.image(&original, &ops), &e.keys, &world, 100_000, UNLIMITED);
        let used = 100_000 - ran.remaining;
        e.emit("hints-gas", &narrow, &ops, opened, &world, used - 1, UNLIMITED, kind)?;
    }

    // Eight states: the largest admitted declaration, published in byte order
    // with prefixes first. Nine states: Rust runs, Makoto refuses admission.
    let names8 = ["s_b", "a", "zz", "a_", "aa", "m", "b", "s"];
    for count in [8usize, 9] {
        let mut names: Vec<&'static str> = names8.to_vec();
        if count == 9 {
            names.push("q");
        }
        let states: Vec<_> = names.iter().map(|n| (*n, Ty::Bool, 3u8)).collect();
        let program = Program {
            states,
            paths: names.iter().map(|s| s.to_string()).collect(),
            values: vec![bool_record(true), bool_record(false)],
            ops: vec![],
            hints: None,
        };
        let ops: Vec<Op> = (0..count)
            .map(|i| if i % 3 == 2 { Op::Del(i) } else { Op::Set(i, i % 2) })
            .collect();
        let mut world = BTreeMap::new();
        world.insert("m".to_owned(), bool_record(false));
        world.insert("zz".to_owned(), bool_record(true));
        let opened: Vec<&str> = names8.to_vec();
        let full = run_core(&program.image(&original, &ops), &e.keys, &world, 100_000, UNLIMITED);
        assert_eq!(full.status, 0);
        if count == 8 {
            e.emit("eight", &program, &ops, &opened, &world, 100_000, UNLIMITED, 0)?;
        } else {
            // Nine declared states: admission refuses the entry (901). Nine
            // openings exceed the slot bound and the opening is refused (902).
            e.emit("nine", &program, &ops, &opened, &world, 100_000, UNLIMITED, 2)?;
            e.emit("nine-open", &program, &ops, &names, &world, 100_000, UNLIMITED, 3)?;
        }
        if count == 8 {
            let used = 100_000 - full.remaining;
            for gas in [used - 1, used] {
                e.emit("eight-gas", &program, &ops, &opened, &world, gas, UNLIMITED, 0)?;
            }
            for limit in [
                (full.items, full.bytes),
                (full.items - 1, full.bytes),
                (full.items, full.bytes - 1),
            ] {
                e.emit("eight-limits", &program, &ops, &opened, &world, 100_000, limit, 0)?;
            }
        }
    }
    e.out.write_all(&0u64.to_le_bytes())?;
    std::fs::write(&expected_path, &e.expected)?;
    eprintln!(
        "WsvHost diagnostic control agreed with CoreHost on {} cases and differed on {}",
        e.mock_agree,
        e.mock_differ.len()
    );
    for line in &e.mock_differ {
        eprintln!("  {line}");
    }
    for line in &e.pinned {
        eprintln!("pinned {line}");
    }
    eprintln!("{}", e.cases);
    Ok(())
}
