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
use ivm::pointer_abi::{PointerType, encode_tlv};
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
        Err(VMError::Trap(VmTrap::ExceededMaxCycles)) => 3,
        Err(VMError::Trap(VmTrap::ContractAbort { .. })) => 4,
        Err(VMError::Trap(VmTrap::AbiTypeNotAllowed { .. })) => 5,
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
    /// The drained overlay: logical path and new value (None deletes).
    changes: Vec<(String, Option<Vec<u8>>)>,
    detail: String,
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
        return Ran { changes: vec![], detail: format!("{error:?}"), line: "990 - - - - - - - - -".into(), status: 990, remaining: gas, items: 0, bytes: 0 };
    }
    let result = vm.run();
    let detail = match &result {
        Ok(()) => String::new(),
        Err(error) => format!("{error:?}"),
    };
    let status = status_of(result);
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
    let mut drained = vec![];
    for (path, value) in &changes {
        let logical = path.as_ref().strip_prefix(&prefix).unwrap();
        drained.push((logical.to_owned(), value.as_ref().map(|v| v.to_vec())));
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
    Ran { changes: drained, detail, line, status, remaining, items, bytes }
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
        let prefixes = inventories(program, opened, world);
        write_case(self, &image, &signed, &rows, &prefixes, gas, limits, kind, &ran.line, label)?;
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
    prefixes: &[u8],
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
        prefixes.len() as u64,
    ] {
        e.out.write_all(&f.to_le_bytes())?;
    }
    for v in [image, signed.frame.as_slice(), signed.public.as_slice(), signed.signature.as_slice(), hash.as_ref(), rows, prefixes] {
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

    if std::env::args().nth(2).as_deref() == Some("contract") {
        opening_contract(&mut e)?;
        e.out.write_all(&0u64.to_le_bytes())?;
        std::fs::write(&expected_path, &e.expected)?;
        for line in &e.pinned {
            eprintln!("pinned {line}");
        }
        eprintln!("{}", e.cases);
        return Ok(());
    }
    if std::env::args().nth(2).as_deref() == Some("hints") {
        hints(&mut e)?;
        e.out.write_all(&0u64.to_le_bytes())?;
        std::fs::write(&expected_path, &e.expected)?;
        for line in &e.pinned {
            eprintln!("pinned {line}");
        }
        eprintln!("{}", e.cases);
        return Ok(());
    }
    if std::env::args().nth(2).as_deref() == Some("traps") {
        traps(&mut e)?;
        e.out.write_all(&0u64.to_le_bytes())?;
        std::fs::write(&expected_path, &e.expected)?;
        for line in &e.pinned {
            eprintln!("pinned {line}");
        }
        eprintln!("{}", e.cases);
        return Ok(());
    }
    let suite = std::env::args().nth(2).unwrap_or_default();
    if suite == "order" || suite == "order-query" {
        use state_order::Call;
        let calls: &[Call] = if suite == "order" {
            &[Call::Get, Call::Set, Call::Del, Call::Has, Call::Len, Call::Count]
        } else {
            &[Call::Has, Call::Len, Call::Count]
        };
        let totals = state_order::emit(&mut e, calls)?;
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
    // A World value of another record type: GET traps DecodeError charging
    // everything reserved while the state is untouched; writes replace it.
    let mut foreign = world.clone();
    foreign.insert("beta".to_owned(), int_record(7));
    foreign.insert("gamma".to_owned(), bool_record(true));
    for (label, ops) in [
        ("foreign-get", vec![Op::Get(1)]),
        ("foreign-get-bytes", vec![Op::Get(2)]),
        ("foreign-set-get", vec![Op::Set(1, 1), Op::Get(1)]),
        ("foreign-del-get", vec![Op::Del(1), Op::Get(1)]),
        ("foreign-set-bytes", vec![Op::Set(2, 3), Op::Get(2), Op::Get(0)]),
        ("foreign-write-then-read-other", vec![Op::Set(1, 1), Op::Get(2)]),
        ("foreign-has-len", vec![Op::Has(1), Op::Len(1), Op::Has(2), Op::Len(2)]),
    ] {
        e.emit(label, &program, &ops, &all, &foreign, 100_000, UNLIMITED, 0)?;
    }
    // HAS and LEN see the run's own writes; a failed run publishes nothing.
    for (label, ops) in [
        ("has-len-world", vec![Op::Has(0), Op::Has(1), Op::Has(2), Op::Len(0), Op::Len(1), Op::Len(2)]),
        ("has-len-after-set", vec![Op::Set(2, 3), Op::Has(2), Op::Len(2), Op::Set(2, 4), Op::Len(2)]),
        ("has-len-after-del", vec![Op::Del(0), Op::Has(0), Op::Len(0), Op::Set(0, 0), Op::Has(0), Op::Len(0)]),
        ("has-undeclared", vec![Op::Has(3)]),
        ("len-suffix", vec![Op::Len(5)]),
        ("has-opaque", vec![Op::Has(6)]),
        ("len-multisig", vec![Op::Len(7)]),
        ("has-len-then-trap", vec![Op::Set(2, 3), Op::Has(2), Op::Has(3)]),
    ] {
        e.emit(label, &program, &ops, &all, &world, 100_000, UNLIMITED, 0)?;
    }
    // COUNT on declared scalars whose paths share a text prefix: the bound
    // inventories, the exact key and other opened slots as written in the run.
    let counted = Program {
        states: vec![("a", Ty::Int, 0), ("ab", Ty::Bool, 3), ("abc", Ty::Bytes, 5)],
        paths: ["a", "ab", "abc", "azz", "a/x"].iter().map(|s| s.to_string()).collect(),
        values: vec![int_record(1), bool_record(true), bytes_record(&[1, 2])],
        ops: vec![],
        hints: None,
    };
    let mut count_world = BTreeMap::new();
    count_world.insert("a".to_owned(), int_record(3));
    count_world.insert("ab".to_owned(), bool_record(false));
    count_world.insert("a/x".to_owned(), bytes_record(&[9]));
    count_world.insert("azz".to_owned(), bytes_record(&[8]));
    let three = ["a", "ab", "abc"];
    for (label, ops) in [
        ("count-world", vec![Op::Count(0), Op::Count(1), Op::Count(2)]),
        ("count-after-del-other", vec![Op::Del(1), Op::Count(0), Op::Count(1)]),
        ("count-after-set-unseen", vec![Op::Set(2, 2), Op::Count(0), Op::Count(1), Op::Count(2)]),
        ("count-after-del-exact", vec![Op::Del(0), Op::Count(0), Op::Set(0, 0), Op::Count(0)]),
        ("count-undeclared", vec![Op::Count(3)]),
        ("count-descendant-path", vec![Op::Count(4)]),
        ("count-then-trap", vec![Op::Set(2, 2), Op::Count(0), Op::Count(3)]),
    ] {
        e.emit(label, &counted, &ops, &three, &count_world, 100_000, UNLIMITED, 0)?;
    }
    let mut sparse = BTreeMap::new();
    sparse.insert("abc".to_owned(), bytes_record(&[7]));
    e.emit("count-sparse", &counted, &[Op::Count(0), Op::Set(0, 0), Op::Del(2), Op::Count(0), Op::Count(1)], &three, &sparse, 100_000, UNLIMITED, 0)?;
    e.emit("count-unopened", &counted, &[Op::Count(2)], &["a", "ab"], &count_world, 100_000, UNLIMITED, 1)?;
    let read_only = Program { hints: Some((vec!["state:alpha".into()], vec![])), ..program.clone() };
    e.emit("has-len-read-hints", &read_only, &[Op::Has(0), Op::Len(2)], &all, &world, 100_000, UNLIMITED, 0)?;
    e.emit("has-unopened", &program, &[Op::Has(2)], &["alpha", "beta"], &world, 100_000, UNLIMITED, 1)?;
    e.emit("len-unopened", &program, &[Op::Len(2)], &["alpha", "beta"], &world, 100_000, UNLIMITED, 1)?;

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
    // opened declared state stays readable and writable once admitted. The
    // access is the entry's: hints that name only an unopened state still
    // admit every opened one, as in Rust (this case was a 901 refusal before
    // the entry-wide rule).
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
        (&["state:gamma"], &["state:gamma"], vec![Op::Get(0), Op::Set(0, 0), Op::Del(1)], &["alpha", "beta"], 0),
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
    maps(&mut e)?;
    guest_pointers(&mut e)?;
    block(&mut e)?;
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

/// The traps the peer cannot publish yet, at library level against CoreHost:
/// the program-header cycle bound (ZK mode only in Rust) and CONTRACT_ABORT.
/// Every Rust trap is printed with its details.
/// The bind_states contract (baseline_host spec, rules 2 and 4): openings
/// that break it are refused locally before execution. Rust has no openings,
/// so CoreHost runs each program normally; the Rust line is for reference.
/// Kind 5 pins UndeclaredOpening (904), kind 6 OpeningType (905) and kind 7,
/// a second invocation on one binding, StaleOpening (906).
/// Guest-built pointers: the guest adds a byte offset to a literal pointer,
/// so the pointer names an envelope embedded in a literal's payload that no
/// literal table admitted. CoreHost validates its header, policy type,
/// length and digest at the call.
fn guest_pointers(e: &mut Emitter<'_>) -> io::Result<()> {
    let (program, _, world) = main_program();
    let all = ["alpha", "beta", "gamma"];
    let embedded = |ty: u16, version: u8, payload: &[u8], delta: i64, flip: bool| {
        let mut t = encode_tlv(PointerType::NoritoBytes, payload).unwrap();
        t[0..2].copy_from_slice(&ty.to_be_bytes());
        t[2] = version;
        t[3..7].copy_from_slice(&((payload.len() as i64 + delta) as u32).to_be_bytes());
        if flip {
            let n = t.len();
            t[n - 1] ^= 1;
        }
        t
    };
    let path = path_payload("alpha");
    let values = vec![
        embedded(9, 1, &path, 0, false),            // 0 a valid embedded path
        embedded(9, 1, &path, 0, true),             // 1 digest mismatch
        embedded(0x0c, 1, &path, 0, false),         // 2 unassigned type id
        embedded(6, 1, &path, 0, false),            // 3 Blob instead of NoritoBytes
        embedded(9, 2, &path, 0, false),            // 4 version 2
        embedded(9, 1, &path, 1, false),            // 5 length one over
        embedded(0x0ffe, 1, &path, 0, false),       // 6 Rust's test-only type id
        embedded(9, 1, &int_record(5), 0, false),   // 7 a valid embedded value
        embedded(9, 1, &int_record(5), 0, true),    // 8 value digest mismatch
        embedded(9, 1, &path, -1, false),           // 9 length one short
        embedded(0x11, 1, &path, 0, false),         // 10 Int, an allowed type
    ];
    let program = Program { values, ..program };
    for (label, ops) in [
        ("guest-path", vec![Op::GetAt(0, 7)]),
        ("guest-path-digest", vec![Op::GetAt(1, 7)]),
        ("guest-path-unassigned-type", vec![Op::GetAt(2, 7)]),
        ("guest-path-blob-type", vec![Op::GetAt(3, 7)]),
        ("guest-path-version", vec![Op::GetAt(4, 7)]),
        ("guest-path-long", vec![Op::GetAt(5, 7)]),
        ("guest-path-test-only-type", vec![Op::GetAt(6, 7)]),
        ("guest-path-short", vec![Op::GetAt(9, 7)]),
        ("guest-path-int-type", vec![Op::GetAt(10, 7)]),
        ("guest-path-misaligned", vec![Op::GetAt(0, 1)]),
        ("guest-path-inside-header", vec![Op::GetAt(0, 8)]),
        ("guest-outer-literal", vec![Op::GetAt(0, 0)]),
        ("guest-value", vec![Op::SetAt(0, 7, 7), Op::Get(0)]),
        ("guest-value-digest", vec![Op::SetAt(0, 8, 7)]),
        ("guest-after-write", vec![Op::SetAt(0, 7, 7), Op::GetAt(1, 7)]),
    ] {
        let ran = e.emit(label, &program, &ops, &all, &world, 100_000, UNLIMITED, 0)?;
        let used = 100_000 - ran.remaining;
        if ran.status == 0 {
            for gas in [used - 1, used] {
                e.emit(&format!("{label}-gas"), &program, &ops, &all, &world, gas, UNLIMITED, 0)?;
            }
        }
    }
    Ok(())
}

/// Several invocations in one block against one World: each binds afresh
/// from the World the earlier ones published; failed ones publish nothing.
fn block(e: &mut Emitter<'_>) -> io::Result<()> {
    let (program, _, mut world) = main_program();
    let all = ["alpha", "beta", "gamma"];
    let (original, keys) = (e.original, e.keys.clone());
    let probe = |world: &BTreeMap<String, Vec<u8>>, ops: &[Op]| {
        100_000 - run_core(&program.image(original, ops), &keys, world, 100_000, UNLIMITED).remaining
    };
    let steps: Vec<(&str, Vec<Op>, bool)> = vec![
        ("block-1", vec![Op::Set(0, 0), Op::Set(2, 2)], false),
        ("block-2", vec![Op::Get(0), Op::Del(1), Op::Has(2), Op::Len(2)], false),
        ("block-3-trap", vec![Op::Set(2, 3), Op::Get(3)], false),
        ("block-4", vec![Op::Get(2), Op::Has(1), Op::Count(0), Op::Count(2)], false),
        ("block-5-out-of-gas", vec![Op::Set(1, 1), Op::Get(1)], true),
        ("block-6", vec![Op::Get(1), Op::Len(0), Op::Del(0), Op::Set(1, 1)], false),
        ("block-7", vec![Op::Has(0), Op::Get(1), Op::Get(2), Op::Count(0)], false),
    ];
    for (label, ops, starve) in steps {
        let gas = if starve { probe(&world, &ops) - 1 } else { 100_000 };
        let ran = e.emit(label, &program, &ops, &all, &world, gas, UNLIMITED, 0)?;
        if ran.status == 0 {
            for (key, value) in ran.changes {
                match value {
                    Some(v) => world.insert(key, v),
                    None => world.remove(&key),
                };
            }
        }
    }
    Ok(())
}

/// StateMap entries in general State: one map per key type Makoto decodes
/// and a scalar, every entry opened. Value calls on entries, typed
/// BUILD_PATH_KEY_NORITO, the path faults CoreHost resolves before the
/// World, gas cuts and output limits at each prefix.
fn maps(e: &mut Emitter<'_>) -> io::Result<()> {
    let keyed = [
        ("kb", Ty::Bool, Ty::Int),
        ("ki", Ty::Int, Ty::Bool),
        ("kd", Ty::Decimal, Ty::Bytes),
        ("kq", Ty::Quantity, Ty::Int),
        ("ks", Ty::String, Ty::Bool),
        ("kx", Ty::Bytes, Ty::Bytes),
        ("kn", Ty::Name, Ty::Int),
    ];
    let mut states: Vec<(&'static str, Ty, u8)> = keyed
        .iter()
        .map(|(n, k, v)| (*n, map_of(k.clone(), v.clone()), tag_of(v)))
        .collect();
    states.push(("v", Ty::Int, 0));
    let keys: Vec<Vec<u8>> = keyed.iter().map(|(_, k, _)| scalar_record(tag_of(k), 0)).collect();
    let mut paths: Vec<String> = keyed.iter().zip(&keys).map(|((n, _, _), k)| key_path(n, k)).collect();
    let upper = key_path("kb", &keys[0]).to_uppercase().replacen("KB/", "kb/", 1);
    let mut corrupt = keys[1].clone();
    let last = corrupt.len() - 40;
    corrupt[last] ^= 0x40;
    let mut odd = key_path("kb", &keys[0]);
    odd.pop();
    paths.extend([
        "v".to_owned(),                          // 7
        "kb".to_owned(),                         // 8: map base
        "kb/zz".to_owned(),                      // 9: not hex
        upper,                                   // 10: uppercase hex
        key_path("ki", &bool_record(true)),      // 11: key of another type
        "v/00".to_owned(),                       // 12: suffix on a scalar
        key_path("kb", &scalar_record(3, 1)),    // 13: second Boolean key
        key_path("ki", &corrupt),                // 14: corrupted Int key record
        odd,                                     // 15: odd hex length
        "kb/".to_owned(),                        // 16: empty key
        key_path("ks", &scalar_record(4, 2)),    // 17: unopened String key
        key_path("kx", &bool_record(true)),      // 18: Boolean record as a Bytes key
    ]);
    // Values 0-3, then the seven key records (4-10), a Boolean key for the
    // Int map (11), the second Boolean key (12) and the corrupted Int key (13).
    let mut values = vec![int_record(5), bool_record(true), bytes_record(&[1, 2, 3]), bool_record(false)];
    values.extend(keys.iter().cloned());
    values.extend([bool_record(true), scalar_record(3, 1), corrupt.clone()]);
    let program = Program { states, paths: paths.clone(), values, ops: vec![], hints: None };
    let mut world = BTreeMap::new();
    world.insert(paths[0].clone(), int_record(3));
    world.insert(paths[1].clone(), bool_record(true));
    world.insert(paths[2].clone(), bytes_record(&[4]));
    world.insert(paths[6].clone(), int_record(-2));
    world.insert("v".to_owned(), int_record(1));
    world.insert(paths[13].clone(), int_record(9));
    let opened_owned: Vec<String> = paths[..8].to_vec();
    let opened: Vec<&str> = opened_owned.iter().map(String::as_str).collect();
    let sequence = vec![
        Op::Get(0), Op::Get(1), Op::Get(2), Op::Get(3), Op::Get(4), Op::Get(5), Op::Get(6), Op::Get(7),
        Op::Has(4), Op::Len(0), Op::Set(0, 0), Op::Del(1), Op::Has(1), Op::Set(4, 1), Op::Get(4),
        Op::Set(5, 2), Op::Del(6), Op::Count(0), Op::BuildGet(0, 4), Op::BuildSet(3, 7, 0),
        Op::BuildGet(5, 9), Op::BuildGet(6, 10), Op::BuildGet(2, 6), Op::BuildGet(1, 5),
    ];
    // Gas at each prefix's exact use, one and two below and one above;
    // limits at each prefix total and one item or byte short.
    let entry = 100_000
        - run_core(&program.image(e.original, &[]), &e.keys, &world, 100_000, UNLIMITED).remaining;
    let mut cuts = std::collections::BTreeSet::from([entry - 1, entry]);
    let mut limits = std::collections::BTreeSet::new();
    for k in 0..=sequence.len() {
        let ran = run_core(&program.image(e.original, &sequence[..k]), &e.keys, &world, 100_000, UNLIMITED);
        assert_eq!(ran.status, 0, "map prefix {k}: {}", ran.line);
        let used = 100_000 - ran.remaining - entry;
        for g in [used + entry - 2, used + entry - 1, used + entry, used + entry + 1] {
            cuts.insert(g);
        }
        limits.insert((ran.items, ran.bytes));
        if ran.items > 0 {
            limits.insert((ran.items - 1, ran.bytes));
        }
        if ran.bytes > 0 {
            limits.insert((ran.items, ran.bytes - 1));
        }
    }
    for gas in cuts {
        e.emit("map-sequence", &program, &sequence, &opened, &world, gas, UNLIMITED, 0)?;
    }
    for limit in limits {
        e.emit("map-limits", &program, &sequence, &opened, &world, 100_000, limit, 0)?;
    }
    // Path faults, read and write, after a staged write so the rollback shows.
    for (label, fault) in [
        ("map-base", 8),
        ("map-not-hex", 9),
        ("map-uppercase-hex", 10),
        ("map-key-of-other-type", 11),
        ("map-scalar-suffix", 12),
        ("map-corrupt-key", 14),
        ("map-odd-hex", 15),
        ("map-empty-key", 16),
        ("map-bool-as-bytes-key", 18),
    ] {
        e.emit(label, &program, &[Op::Set(0, 0), Op::Get(fault)], &opened, &world, 100_000, UNLIMITED, 0)?;
        e.emit(&format!("{label}-set"), &program, &[Op::Set(0, 0), Op::Set(fault, 0)], &opened, &world, 100_000, UNLIMITED, 0)?;
        e.emit(&format!("{label}-has"), &program, &[Op::Has(fault)], &opened, &world, 100_000, UNLIMITED, 0)?;
    }
    for (label, ops) in [
        ("map-wrong-value-type", vec![Op::Set(0, 1)]),
        ("map-build-scalar-base", vec![Op::BuildGet(7, 4)]),
        ("map-build-key-of-other-type", vec![Op::BuildGet(1, 11)]),
        ("map-build-corrupt-key", vec![Op::BuildGet(1, 13)]),
        ("map-build-bool-as-bytes", vec![Op::BuildGet(5, 4)]),
        ("map-count-entry-after-del", vec![Op::Del(0), Op::Count(0), Op::Set(0, 0), Op::Count(0)]),
    ] {
        e.emit(label, &program, &ops, &opened, &world, 100_000, UNLIMITED, 0)?;
    }
    // Local deferrals: an unopened entry (read, write, built) and COUNT on
    // a map base, which needs a base inventory Makoto does not bind yet.
    e.emit("map-unopened-entry", &program, &[Op::Get(13)], &opened, &world, 100_000, UNLIMITED, 1)?;
    e.emit("map-unopened-write", &program, &[Op::Set(17, 1)], &opened, &world, 100_000, UNLIMITED, 1)?;
    e.emit("map-unopened-built", &program, &[Op::BuildGet(0, 12)], &opened, &world, 100_000, UNLIMITED, 1)?;
    e.emit("map-count-base", &program, &[Op::Count(8)], &opened, &world, 100_000, UNLIMITED, 1)?;
    // Openings that do not match the declaration refuse the entry with
    // UndeclaredOpening (904): a key of another type, an entry of a scalar
    // and a map base opened as a value.
    for (label, path) in [("open-key-of-other-type", 11usize), ("open-bool-as-bytes", 18)] {
        let mut wrong = opened.clone();
        wrong[if path == 11 { 1 } else { 5 }] = paths[path].as_str();
        e.emit(label, &program, &[Op::Get(7)], &wrong, &world, 100_000, UNLIMITED, 5)?;
    }
    // Map declarations Makoto does not execute: Rust admits each one that
    // signs, and Makoto refuses the entry locally (901).
    for (label, ty) in [
        ("admit-unit-key", map_of(Ty::Unit, Ty::Int)),
        ("admit-account-key", map_of(Ty::AccountId, Ty::Int)),
        ("admit-tuple-key", map_of(Ty::Tuple(vec![Ty::Int, Ty::Bool]), Ty::Int)),
        ("admit-json-value", map_of(Ty::Int, Ty::Json)),
        ("admit-tuple-value", map_of(Ty::Int, Ty::Tuple(vec![Ty::Int, Ty::Bool]))),
        ("admit-nested-map", map_of(Ty::Int, map_of(Ty::Int, Ty::Int))),
    ] {
        let other = Program {
            states: vec![("m", ty, 0), ("v", Ty::Int, 0)],
            paths: vec!["v".into()],
            values: vec![],
            ops: vec![],
            hints: None,
        };
        match try_sign(&other.image(e.original, &[Op::Get(0)]), &e.keys) {
            Ok(_) => {
                e.emit(label, &other, &[Op::Get(0)], &["v"], &world, 100_000, UNLIMITED, 2)?;
            }
            Err(err) => eprintln!("{label}: refused by Rust admission: {}", err.chars().take(160).collect::<String>()),
        }
    }
    let image = program.image(e.original, &[Op::Get(7)]);
    let signed = sign(&image, &e.keys);
    let ran = run_core(&image, &e.keys, &world, 100_000, UNLIMITED);
    for (label, path, ty) in [("open-scalar-entry", "v/00", "v"), ("open-map-base", "kb", "kb")] {
        // A stand-in declaration only spells the opening row; the image
        // keeps the real one.
        let mut spelled = program.clone();
        for s in spelled.states.iter_mut() {
            if s.0 == ty {
                s.1 = if path.contains('/') { map_of(Ty::Bytes, Ty::Int) } else { Ty::Int };
                s.2 = 0;
            }
        }
        let mut rows_opened = opened.clone();
        rows_opened.retain(|p| p.split('/').next() != Some(ty));
        rows_opened.push(path);
        let rows = openings(&spelled, &rows_opened, &world);
        write_case(e, &image, &signed, &rows, &[], 100_000, UNLIMITED, 5, &ran.line, label)?;
    }
    Ok(())
}

/// Entry hint shapes against Rust's artifact verifier: every shape Rust
/// signs runs. Every shape it refuses is signed anyway (sign_refused) and
/// pinned to the local admission refusal (901): Makoto must not run an
/// artifact Rust would never admit. With complete hints Rust covers a state
/// read by the wildcard or any state: key in either list and a state write
/// by the wildcard or a state: key in the write list, without comparing the
/// name with the declarations.
fn hints(e: &mut Emitter<'_>) -> io::Result<()> {
    let (program, _, world) = main_program();
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let shapes: Vec<(&str, Vec<String>, Vec<String>)> = vec![
        ("ro", s(&["state:beta"]), vec![]),
        ("wild-ro", s(&["*"]), vec![]),
        ("none", vec![], vec![]),
        ("write-only", vec![], s(&["state:beta"])),
        ("wild-write-only", vec![], s(&["*"])),
        ("undeclared-hint", s(&["state:beta"]), s(&["state:delta"])),
        ("undeclared-only", s(&["state:delta"]), s(&["state:delta"])),
        ("suffix-hint", s(&["state:beta/x"]), s(&["state:beta/x"])),
        ("bare-hint", s(&["beta"]), s(&["beta"])),
        ("other-state", s(&["state:gamma"]), s(&["state:gamma"])),
        ("named", s(&["state:beta"]), s(&["state:beta"])),
        ("two-read-hints", s(&["state:alpha", "state:beta"]), vec![]),
        ("ledger-and-state", s(&["state:beta", "account"]), s(&["state:beta"])),
    ];
    let general = Program {
        paths: vec!["beta".into()],
        values: vec![bool_record(false)],
        ..program.clone()
    };
    let single = Program { states: vec![("beta", Ty::Bool, 3)], ..general.clone() };
    let mut refused = 0;
    for (mode, base, opened) in [
        ("general", &general, vec!["alpha", "beta", "gamma"]),
        ("general opened=alpha+beta", &general, vec!["alpha", "beta"]),
        ("general opened=beta+gamma", &general, vec!["beta", "gamma"]),
        ("general opened=alpha+gamma", &general, vec!["alpha", "gamma"]),
        ("single", &single, vec!["beta"]),
    ] {
        for (shape, read, write) in &shapes {
            for (body, ops) in [
                ("set", vec![Op::Set(0, 0)]),
                ("get", vec![Op::Get(0)]),
                ("set-get", vec![Op::Set(0, 0), Op::Get(0)]),
                ("has", vec![Op::Has(0)]),
                ("len", vec![Op::Len(0)]),
            ] {
                let label = format!("hints {mode} {shape} {body}");
                let program = Program { hints: Some((read.clone(), write.clone())), ..base.clone() };
                let image = program.image(e.original, &ops);
                if let Err(err) = try_sign(&image, &e.keys) {
                    eprintln!("{label}: refused by Rust admission: {}", err.chars().take(140).collect::<String>());
                    refused += 1;
                    let wildcard = vec!["*".to_string()];
                    let twin = Program { hints: Some((wildcard.clone(), wildcard)), ..program.clone() };
                    let signed = sign_refused(&image, &twin.image(e.original, &ops), &e.keys);
                    let ran = run_core(&image, &e.keys, &world, 100_000, UNLIMITED);
                    let rows = openings(&program, &opened, &world);
                    let prefixes = inventories(&program, &opened, &world);
                    write_case(e, &image, &signed, &rows, &prefixes, 100_000, UNLIMITED, 2, &ran.line, &label)?;
                    continue;
                }
                // Ledger keys are a local admission refusal; a state left
                // unopened defers with UnopenedState.
                let kind = if *shape == "ledger-and-state" {
                    2
                } else if !opened.contains(&"beta") {
                    1
                } else {
                    0
                };
                e.emit(&label, &program, &ops, &opened, &world, 100_000, UNLIMITED, kind)?;
            }
        }
    }
    eprintln!("hint shapes refused by Rust admission: {refused}");
    Ok(())
}

fn opening_contract(e: &mut Emitter<'_>) -> io::Result<()> {
    let (program, ops, world) = main_program();
    let image = program.image(e.original, &ops);
    let signed = sign(&image, &e.keys);
    let ran = run_core(&image, &e.keys, &world, 100_000, UNLIMITED);
    let row = |name: &str, tag: u8, value: &[u8]| {
        let mut r = (name.len() as u16).to_be_bytes().to_vec();
        r.extend(name.as_bytes());
        r.push(tag);
        r.extend((value.len() as u32).to_be_bytes());
        r.extend(value);
        r
    };
    let alpha = world.get("alpha").cloned().unwrap_or_default();
    let beta = world.get("beta").cloned().unwrap_or_default();
    let all = openings(&program, &["alpha", "beta", "gamma"], &world);
    let cases: Vec<(&str, Vec<u8>, u64)> = vec![
        ("control", all.clone(), 0),
        ("undeclared-middle", [row("alpha", 0, &alpha), row("beta", 3, &beta), row("delta", 3, &[]), row("gamma", 5, &[])].concat(), 5),
        ("undeclared-last", [row("alpha", 0, &alpha), row("beta", 3, &beta), row("gamma", 5, &[]), row("zeta", 5, &[])].concat(), 5),
        ("undeclared-only", [row("delta", 3, &[]), row("epsilon", 3, &[])].concat(), 5),
        ("undeclared-suffix", [row("alpha", 0, &alpha), row("alpha/x", 0, &[])].concat(), 5),
        ("type-absent", [row("alpha", 3, &[]), row("beta", 3, &beta), row("gamma", 5, &[])].concat(), 6),
        ("type-present", [row("alpha", 0, &alpha), row("beta", 3, &beta), row("gamma", 3, &[])].concat(), 6),
        ("rerun", all.clone(), 7),
    ];
    for (label, rows, kind) in cases {
        eprintln!("contract {label}: CoreHost {}", ran.line.split(' ').take(3).collect::<Vec<_>>().join(" "));
        write_case(e, &image, &signed, &rows, &[], 100_000, UNLIMITED, kind, &ran.line, label)?;
    }
    // bind_state_prefix refuses an inventory that disagrees with the
    // openings (kind 3, 902); the intact inventory runs and is compared.
    let counted = Program {
        states: vec![("a", Ty::Int, 0), ("ab", Ty::Bool, 3)],
        paths: vec!["a".into(), "ab".into()],
        values: vec![],
        ops: vec![],
        hints: None,
    };
    let mut world = BTreeMap::new();
    world.insert("a".to_owned(), int_record(3));
    world.insert("ab".to_owned(), bool_record(false));
    let image = counted.image(e.original, &[Op::Count(0), Op::Count(1)]);
    let signed = sign(&image, &e.keys);
    let ran = run_core(&image, &e.keys, &world, 100_000, UNLIMITED);
    let rows = openings(&counted, &["a", "ab"], &world);
    let inventory = |name: &str, entries: &[(u8, &str)]| {
        let mut r = vec![];
        for (live, key) in entries {
            r.push(*live);
            r.extend((key.len() as u16).to_be_bytes());
            r.extend(key.as_bytes());
        }
        let mut out = (name.len() as u16).to_be_bytes().to_vec();
        out.extend(name.as_bytes());
        out.extend((r.len() as u32).to_be_bytes());
        out.extend(r);
        out
    };
    for (label, prefixes, kind) in [
        ("inventory-intact", [inventory("a", &[(1, "a"), (1, "ab")]), inventory("ab", &[(1, "ab")])].concat(), 0),
        ("inventory-missing-live-slot", inventory("a", &[(1, "a")]), 3),
        ("inventory-slot-as-tombstone", inventory("a", &[(1, "a"), (0, "ab")]), 3),
        ("inventory-missing-exact", inventory("a", &[(1, "ab")]), 3),
        ("inventory-unopened-name", inventory("b", &[]), 3),
        ("inventory-twice", [inventory("a", &[(1, "a"), (1, "ab")]), inventory("ab", &[(1, "ab")]), inventory("ab", &[(1, "ab")])].concat(), 0),
        ("inventory-withheld-for-count", inventory("ab", &[(1, "ab")]), 1),
    ] {
        eprintln!("contract {label}: CoreHost {}", ran.line.split(' ').take(3).collect::<Vec<_>>().join(" "));
        write_case(e, &image, &signed, &rows, &prefixes, 100_000, UNLIMITED, kind, &ran.line, label)?;
    }
    Ok(())
}

fn traps(e: &mut Emitter<'_>) -> io::Result<()> {
    use iroha_data_model::smart_contract::manifest::{
        ContractErrorMessage, ContractErrorTypeDescriptor, ContractErrorVariantDescriptor,
    };
    let (program, ops, world) = main_program();
    let all = ["alpha", "beta", "gamma"];
    let rows_of = |p: &Program| openings(p, &all, &world);
    let mut emit_image = |e: &mut Emitter<'_>, label: &str, image: &[u8], program: &Program, gas: u64, kind: u64| -> io::Result<Option<Ran>> {
        let signed = match try_sign(image, &e.keys) {
            Ok(s) => s,
            Err(reason) => {
                eprintln!("traps {label}: Rust refuses the artifact: {reason}");
                return Ok(None);
            }
        };
        let ran = run_core(image, &e.keys, &world, gas, UNLIMITED);
        eprintln!("traps {label} gas {gas}: CoreHost {} {}", ran.line.split(' ').take(3).collect::<Vec<_>>().join(" "), ran.detail);
        // The pipeline applies the baseline header policy before CoreHost
        // runs anything; an artifact it refuses must be refused by Makoto.
        let meta = ivm_abi::metadata::ProgramMetadata {
            version_major: image[4],
            version_minor: image[5],
            mode: image[6],
            max_cycles: u64::from_le_bytes(image[8..16].try_into().unwrap()),
            abi_version: image[16],
        };
        let kind = match ivm_abi::baseline::validate_header_policy(&meta, image[7]) {
            Ok(()) => kind,
            Err(reason) => {
                eprintln!("traps {label}: pipeline header policy refuses: {reason:?}");
                2
            }
        };
        let rows = rows_of(program);
        let prefixes = inventories(program, &all, &world);
        write_case(e, image, &signed, &rows, &prefixes, gas, UNLIMITED, kind, &ran.line, label)?;
        Ok(Some(ran))
    };
    let patched = |image: &[u8], zk: bool, cycles: u64| {
        let mut image = image.to_vec();
        if zk {
            image[6] |= 1;
        }
        image[8..16].copy_from_slice(&cycles.to_le_bytes());
        image
    };
    let base = program.image(e.original, &ops);
    // A deployed entry enforces the header bound outside ZK mode too: the
    // smallest bound that completes, one below it, and small bounds.
    let plain = |cycles: u64| run_core(&patched(&base, false, cycles), &e.keys, &world, 100_000, UNLIMITED).status;
    let (mut low, mut high) = (0u64, 4096u64);
    while low + 1 < high {
        let mid = (low + high) / 2;
        if plain(mid) == 0 { high = mid } else { low = mid }
    }
    for cycles in [1u64, 2, 10, high - 1, high, high + 1, 0] {
        emit_image(e, &format!("cycles-plain {cycles}"), &patched(&base, false, cycles), &program, 100_000, 0)?;
    }
    // ZK mode: find the smallest bound that completes.
    let probe = |cycles: u64| run_core(&patched(&base, true, cycles), &e.keys, &world, 100_000, UNLIMITED);
    let unbounded = probe(0);
    eprintln!("traps zk unbounded: {} {}", unbounded.line.split(' ').take(3).collect::<Vec<_>>().join(" "), unbounded.detail);
    let (mut lo, mut hi) = (0u64, 4096u64);
    if probe(hi).status == 0 {
        while lo + 1 < hi {
            let mid = (lo + hi) / 2;
            if probe(mid).status == 0 { hi = mid } else { lo = mid }
        }
    }
    for cycles in [0u64, 1, hi - 1, hi, hi + 1] {
        emit_image(e, &format!("cycles-zk {cycles}"), &patched(&base, true, cycles), &program, 100_000, 0)?;
    }

    // CONTRACT_ABORT: r10 = &NoritoBytes(ContractErrorTypeDescriptor),
    // r11 = code, r12..r15 = 0.
    let descriptor = ContractErrorTypeDescriptor {
        identity: "pkg:unit/Failure".into(),
        variants: vec![ContractErrorVariantDescriptor { name: "Denied".into(), code: 1 }],
    };
    let encoded = norito::encode_canonical(&descriptor).unwrap();
    let two = ContractErrorTypeDescriptor {
        identity: "a".into(),
        variants: vec![
            ContractErrorVariantDescriptor { name: "B".into(), code: 1 },
            ContractErrorVariantDescriptor { name: "Cd".into(), code: 300 },
        ],
    };
    eprintln!("traps descriptor {}", hex(&encoded));
    eprintln!("traps descriptor-two {}", hex(&norito::encode_canonical(&two).unwrap()));
    let abort = |payload: &[u8], ty: PointerType, code: u32, r12: u32, declared: bool| {
        let literal = encode_tlv(ty, payload).unwrap();
        let words = vec![
            0x340a0000,
            0x200b0000 | code,
            0x200c0000 | r12,
            0x200d0000,
            0x200e0000,
            0x200f0000,
            0x62000000 | ivm::syscalls::SYSCALL_CONTRACT_ABORT,
        ];
        let meta = ivm::ProgramMetadata::parse_for_profile(e.original, IvmProfileId::BASELINE_ABI_V1).unwrap();
        let mut cntr = meta.contract_interface.clone().unwrap();
        cntr.states = program.states.iter().map(|(n, t, _)| ivm::EmbeddedStateDescriptor { name: (*n).into(), ty: t.clone() }).collect();
        let named: Vec<String> = program.states.iter().map(|(n, _, _)| format!("state:{n}")).collect();
        cntr.entrypoints[0].read_keys = named.clone();
        cntr.entrypoints[0].write_keys = named;
        if declared {
            cntr.error_types = vec![descriptor.clone()];
            cntr.error_messages = vec![ContractErrorMessage {
                error_type: descriptor.identity.clone(),
                code: 1,
                message: "denied by policy".into(),
            }];
        }
        let mut image = e.original[..meta.header_len].to_vec();
        image.extend(cntr.encode_section());
        image.extend(&e.original[meta.code_offset..]);
        let mut all_words = words;
        all_words.extend(END);
        literal_workload(&image, &all_words, &[literal])
    };
    // Frame edits with a recomputed CRC64-XZ checksum: each decides whether
    // the quote refuses the descriptor (no charge) or the handler does.
    fn crc64(data: &[u8]) -> u64 {
        let mut crc = !0u64;
        for &b in data {
            crc ^= u64::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 { (crc >> 1) ^ 0xc96c_5795_d787_0f42 } else { crc >> 1 };
            }
        }
        !crc
    }
    let reframe = |payload: &[u8], flags: u8| {
        let mut f = encoded[..40].to_vec();
        f[23..31].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        f[31..39].copy_from_slice(&crc64(payload).to_le_bytes());
        f[39] = flags;
        f.extend(payload);
        f
    };
    assert_eq!(reframe(&encoded[40..], 2), encoded, "CRC64-XZ reproduces the Rust frame");
    let body = encoded[40..].to_vec();
    let identity = &body[2..18];
    let element = [&[0x0du8, 0x07, 0x06][..], b"Denied", &[0x04, 1, 0, 0, 0]].concat();
    let variants = |count: u64, elements: &[u8]| {
        let mut v = count.to_le_bytes().to_vec();
        v.extend(elements);
        let mut f = vec![v.len() as u8];
        f.extend(v);
        f
    };
    let ident = |text: &[u8]| {
        let mut f = vec![text.len() as u8 + 1, text.len() as u8];
        f.extend(text);
        f
    };
    let mut bad_utf8 = identity.to_vec();
    bad_utf8[0] = 0xff;
    let code3 = [&[0x0cu8, 0x07, 0x06][..], b"Denied", &[0x03, 1, 0, 0]].concat();
    let edits: Vec<(&str, Vec<u8>)> = vec![
        ("frame-identity-slack", [vec![0x12, 0x10], identity.to_vec(), vec![0], variants(1, &element)].concat()),
        ("frame-trailing", [body.clone(), vec![0]].concat()),
        ("frame-count2", [ident(identity), variants(2, &element)].concat()),
        ("frame-code3", [ident(identity), variants(1, &code3)].concat()),
        ("frame-utf8", [ident(&bad_utf8), variants(1, &element)].concat()),
        ("frame-no-variants", [ident(identity), variants(0, &[])].concat()),
        ("frame-empty-identity", [ident(b""), variants(1, &element)].concat()),
        ("frame-long-length", [vec![0x91, 0x00, 0x10], identity.to_vec(), variants(1, &element)].concat()),
    ];
    let mut framed: Vec<(String, Vec<u8>)> =
        edits.into_iter().map(|(l, p)| (l.to_string(), reframe(&p, 2))).collect();
    framed.push(("frame-fixed-flags".into(), reframe(&body, 0)));
    let mut bad_crc = encoded.clone();
    bad_crc[31] ^= 1;
    framed.push(("frame-checksum".into(), bad_crc));
    let mut cases: Vec<(String, Vec<u8>, u64)> = framed
        .iter()
        .map(|(l, f)| (l.clone(), abort(f, PointerType::NoritoBytes, 1, 0, false), 0))
        .collect();
    let fixed: Vec<(&str, Vec<u8>, u64)> = vec![
        ("abort-undeclared", abort(&encoded, PointerType::NoritoBytes, 1, 0, false), 0),
        ("abort-code0", abort(&encoded, PointerType::NoritoBytes, 0, 0, false), 0),
        ("abort-r12", abort(&encoded, PointerType::NoritoBytes, 1, 5, false), 0),
        ("abort-blob", abort(&encoded, PointerType::Blob, 1, 0, false), 0),
        ("abort-garbage", abort(&[1, 2, 3], PointerType::NoritoBytes, 1, 0, false), 0),
        ("abort-65537", abort(&vec![0; 65_537], PointerType::NoritoBytes, 1, 0, false), 0),
        ("abort-declared", abort(&encoded, PointerType::NoritoBytes, 1, 0, true), 2),
        ("abort-declared-code2", abort(&encoded, PointerType::NoritoBytes, 2, 0, true), 2),
    ];
    cases.extend(fixed.into_iter().map(|(l, i, k)| (l.to_string(), i, k)));
    for (label, image, kind) in cases {
        let label = label.as_str();
        let kind_for = |e: &Emitter<'_>| kind;
        let k = kind_for(e);
        if let Some(ran) = emit_image(e, label, &image, &program, 100_000, k)? {
            if ran.status != 0 && ran.status != 990 {
                let used = 100_000 - ran.remaining;
                for gas in [used.saturating_sub(1), used] {
                    emit_image(e, &format!("{label}-gas"), &image, &program, gas, k)?;
                }
            }
        }
    }
    Ok(())
}
