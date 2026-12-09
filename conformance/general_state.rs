//! General contract State. Generated contracts declare several scalar states,
//! write, replace, delete and read them, and fault at chosen positions. Each
//! case runs through the production iroha_core CoreHost with a durable World
//! snapshot and output limits. The WsvHost mock is a diagnostic control only.
//! The harness appends contract_artifact() from Iroha's header-binding test.
//!
//! stdout: binary cases for the checked-native Makoto driver.
//! argv[1]: one expected result line per case.
use iroha_core::smartcontracts::ivm::host::{CoreHost, HostOutputLimits};
use ivm::{
    EmbeddedStateType as Ty, IvmProfileId, Memory, VMError, VmTrap,
    pointer_abi::{PointerType, encode_tlv},
    syscalls::*,
};
use ivm_abi::state_value::{
    StateValueAtomV1 as Atom, StateValueKindV1 as Kind, StateValueNodeV1 as Node,
    StateValueRecordV1, StateValueSchemaV1, state_value_schema_hash_v1,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Write};

const END: [u32; 4] = [0x310c0000, 0x200a0c00, 0x200b0001, 0x48000100];
const ADDRESS: &str = "irohac1qyqqqqqqqqqqqqz5cvzv4jl3rz9y8j5gwgjmh27p79c0djgpsceut";
const UNLIMITED: (u64, u64) = (4096, 8_388_608);

fn record(node: Node, atom: Atom) -> Vec<u8> {
    let schema = norito::encode_canonical(&StateValueSchemaV1 { nodes: vec![node] }).unwrap();
    norito::encode_canonical(&StateValueRecordV1 {
        schema_hash: state_value_schema_hash_v1(&schema),
        atoms: vec![atom],
    })
    .unwrap()
}

fn int_literal(word: i64) -> Vec<u8> {
    let mut image =
        ivm::ProgramMetadata::default().encode_for_profile(IvmProfileId::BASELINE_ABI_V1, 0);
    for instruction in [0x62010100u32, 0x49000000] {
        image.extend(instruction.to_le_bytes());
    }
    let mut vm = ivm::IVM::new(100);
    vm.set_host(ivm::CoreHost::new());
    vm.set_gas_limit(20_000);
    vm.load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
        .unwrap();
    vm.set_register(10, word as u64);
    vm.run().unwrap();
    let pointer = vm.register(10);
    let mut header = [0; 7];
    vm.load_bytes(pointer, &mut header).unwrap();
    let mut tlv = vec![0; 39 + u32::from_be_bytes(header[3..].try_into().unwrap()) as usize];
    vm.load_bytes(pointer, &mut tlv).unwrap();
    tlv
}

fn int_record(word: i64) -> Vec<u8> {
    record(Node::Leaf(Kind::Int), Atom::Pointer(int_literal(word)))
}
fn bool_record(value: bool) -> Vec<u8> {
    record(Node::Leaf(Kind::Bool), Atom::Bool(value))
}
fn bytes_record(value: &[u8]) -> Vec<u8> {
    record(
        Node::Leaf(Kind::Bytes),
        Atom::Pointer(encode_tlv(PointerType::Blob, value).unwrap()),
    )
}

fn literal_workload(original: &[u8], instructions: &[u32], literals: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = original[..original.len() - 16].to_vec();
    if !literals.is_empty() {
        let mut offset = 16 + 8 * literals.len();
        let length: usize = literals.iter().map(Vec::len).sum();
        let pad = (4 - (bytes.len() - 49 + offset + length) % 4) % 4;
        bytes.extend(b"LTLB");
        for field in [literals.len(), pad, length] {
            bytes.extend((field as u32).to_le_bytes());
        }
        for tlv in literals {
            bytes.extend((offset as u64).to_le_bytes());
            offset += tlv.len();
        }
        for tlv in literals {
            bytes.extend(tlv);
        }
        bytes.resize(bytes.len() + pad, 0);
    }
    for w in instructions {
        bytes.extend(w.to_le_bytes());
    }
    bytes
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Get(usize),
    Set(usize, usize),
    Del(usize),
}

#[derive(Clone)]
struct Program {
    /// Declared (name, type, Makoto record tag) in CNTR order.
    states: Vec<(&'static str, Ty, u8)>,
    paths: Vec<String>,
    values: Vec<Vec<u8>>,
    ops: Vec<Op>,
}

fn tag_of(ty: &Ty) -> u8 {
    match ty {
        Ty::Int => 0,
        Ty::Bool => 3,
        Ty::Bytes => 5,
        _ => unreachable!(),
    }
}

impl Program {
    fn image(&self, original: &[u8], ops: &[Op]) -> Vec<u8> {
        let meta =
            ivm::ProgramMetadata::parse_for_profile(original, IvmProfileId::BASELINE_ABI_V1)
                .unwrap();
        let mut cntr = meta.contract_interface.clone().unwrap();
        cntr.states = self
            .states
            .iter()
            .map(|(name, ty, _)| ivm::EmbeddedStateDescriptor {
                name: (*name).into(),
                ty: ty.clone(),
            })
            .collect();
        let hints: Vec<String> = self.states.iter().map(|(n, _, _)| format!("state:{n}")).collect();
        cntr.entrypoints[0].read_keys = hints.clone();
        cntr.entrypoints[0].write_keys = hints;
        let mut base = original[..meta.header_len].to_vec();
        base.extend(cntr.encode_section());
        base.extend(&original[meta.code_offset..]);
        let packed = |bytes: &[u8]| encode_tlv(PointerType::NoritoBytes, bytes).unwrap();
        let mut literals: Vec<Vec<u8>> = self
            .paths
            .iter()
            .map(|p| {
                let path: iroha_model_base::state_path::StatePath = p.parse().unwrap();
                packed(&norito::encode_canonical(&path).unwrap())
            })
            .collect();
        literals.extend(self.values.iter().map(|v| packed(v)));
        let call = |n: u32| 0x62000000u32 | n;
        let p = self.paths.len() as u32;
        let mut words = vec![];
        for op in ops {
            match *op {
                Op::Get(a) => words.extend([0x340a0000 | a as u32, call(SYSCALL_STATE_GET), 0x20050a00]),
                Op::Set(a, v) => words.extend([
                    0x340a0000 | a as u32,
                    0x340b0000 | (p + v as u32),
                    call(SYSCALL_STATE_SET),
                ]),
                Op::Del(a) => words.extend([0x340a0000 | a as u32, call(SYSCALL_STATE_DEL)]),
            }
        }
        words.extend(END);
        literal_workload(&base, &words, &literals)
    }
}

struct Signed {
    frame: Vec<u8>,
    public: Vec<u8>,
    signature: Vec<u8>,
}

fn sign(image: &[u8], keys: &iroha_crypto::KeyPair) -> Signed {
    let verified = ivm::verify_contract_artifact_for_profile(image, IvmProfileId::BASELINE_ABI_V1)
        .unwrap_or_else(|e| panic!("artifact refused: {e:?}"));
    let budget = iroha_allocation::AllocationBudget::new(10_485_760);
    let _scratch = budget.try_reserve_bytes(8_388_608).unwrap();
    let ctx = norito::core::DecodeBudgetContext::try_new_owned(
        norito::DecodeLimits::new(16_384, 1_048_576, 16_384, 8_388_608, 256),
        &budget,
    )
    .unwrap();
    let signed = verified.manifest.clone().try_signed(&ctx, 1_048_576, keys).unwrap();
    let frame = signed.signature_payload_bytes(&ctx, 1_048_576).unwrap();
    let prov = signed.provenance.as_ref().unwrap();
    prov.signature.verify(&prov.signer, &frame).unwrap();
    Signed {
        frame,
        public: prov.signer.to_bytes().1.to_vec(),
        signature: prov.signature.payload().to_vec(),
    }
}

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
    vm.load_program_for_profile(image, IvmProfileId::BASELINE_ABI_V1)
        .unwrap();
    vm.select_entrypoint("run").unwrap();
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
        let mut names: Vec<&(&str, Ty, u8)> =
            program.states.iter().filter(|s| opened.contains(&s.0)).collect();
        names.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut rows = vec![];
        for (name, _, tag) in names {
            rows.extend((name.len() as u16).to_be_bytes());
            rows.extend(name.as_bytes());
            rows.push(*tag);
            let value = world.get(*name).cloned().unwrap_or_default();
            rows.extend((value.len() as u32).to_be_bytes());
            rows.extend(value);
        }
        let hash = ivm::contract_code_hash(&image);
        for f in [
            image.len() as u64,
            signed.frame.len() as u64,
            gas,
            limits.0,
            limits.1,
            rows.len() as u64,
            kind,
        ] {
            self.out.write_all(&f.to_le_bytes())?;
        }
        for v in [&image, &signed.frame, &signed.public, &signed.signature, &hash.as_ref().to_vec(), &rows] {
            self.out.write_all(v)?;
        }
        if kind != 0 {
            self.pinned.push(format!("{label} gas {gas}: Rust {}", ran.line));
        }
        let _ = writeln!(self.expected, "{kind} {}", ran.line);
        self.cases += 1;
        Ok(ran)
    }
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

    // Three declared states. CNTR order is not path order: publication must
    // follow the overlay's byte order alpha, beta, gamma.
    let states = vec![("gamma", Ty::Bytes, 5), ("alpha", Ty::Int, 0), ("beta", Ty::Bool, 3)];
    let paths: Vec<String> = ["alpha", "beta", "gamma", "delta", "multisig/x", "alpha/x", "VerifiedLaneRelays", "multisig"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let values = vec![
        int_record(-987),      // 0
        bool_record(false),    // 1
        bytes_record(&[0, 255]), // 2
        bytes_record(&[7; 40]),  // 3
        bytes_record(&[1]),      // 4: wrong type for beta
    ];
    let program = Program { states: states.clone(), paths, values, ops: vec![] };
    let all = ["alpha", "beta", "gamma"];
    let mut world = BTreeMap::new();
    world.insert("alpha".to_owned(), int_record(42));
    world.insert("beta".to_owned(), bool_record(true));
    let main_ops = vec![
        Op::Get(1),
        Op::Set(2, 2),
        Op::Del(1),
        Op::Set(0, 0),
        Op::Set(2, 3),
        Op::Get(2),
        Op::Del(2),
        Op::Set(1, 1),
        Op::Get(0),
    ];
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
