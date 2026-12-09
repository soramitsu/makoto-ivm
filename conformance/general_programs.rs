//! Generated general contract State programs shared by the CoreHost
//! comparison and the measurement. Only ivm and data-model crates are used.
use ivm::{
    EmbeddedStateType as Ty, IvmProfileId,
    pointer_abi::{PointerType, encode_tlv},
    syscalls::*,
};
use ivm_abi::state_value::{
    StateValueAtomV1 as Atom, StateValueKindV1 as Kind, StateValueNodeV1 as Node,
    StateValueRecordV1, StateValueSchemaV1, state_value_schema_hash_v1,
};

pub const END: [u32; 4] = [0x310c0000, 0x200a0c00, 0x200b0001, 0x48000100];
pub const ADDRESS: &str = "irohac1qyqqqqqqqqqqqqz5cvzv4jl3rz9y8j5gwgjmh27p79c0djgpsceut";

pub fn record(node: Node, atom: Atom) -> Vec<u8> {
    let schema = norito::encode_canonical(&StateValueSchemaV1 { nodes: vec![node] }).unwrap();
    norito::encode_canonical(&StateValueRecordV1 {
        schema_hash: state_value_schema_hash_v1(&schema),
        atoms: vec![atom],
    })
    .unwrap()
}

pub fn int_literal(word: i64) -> Vec<u8> {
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

pub fn int_record(word: i64) -> Vec<u8> {
    record(Node::Leaf(Kind::Int), Atom::Pointer(int_literal(word)))
}
pub fn bool_record(value: bool) -> Vec<u8> {
    record(Node::Leaf(Kind::Bool), Atom::Bool(value))
}
/// A canonical record of scalar record tag (Makoto numbering: Int 0,
/// Decimal 1, Quantity 2, Bool 3, String 4, Bytes 5, Name 12); variant picks
/// one of a few distinct values.
pub fn scalar_record(tag: u8, variant: u8) -> Vec<u8> {
    use iroha_primitives::{
        numeric::Quantity,
        numeric_abi::{DecimalValueV1, QuantityValueV1},
    };
    let envelope = |kind, bytes: &[u8]| Atom::Pointer(encode_tlv(kind, bytes).unwrap());
    let number = ["0.5", "123.45", "7"][variant as usize % 3];
    match tag {
        0 => int_record([7, -3, 1 << 40][variant as usize % 3]),
        1 => record(
            Node::Leaf(Kind::Decimal),
            envelope(PointerType::Decimal, &DecimalValueV1::new(number.parse().unwrap()).encode_frame().unwrap()),
        ),
        2 => record(
            Node::Leaf(Kind::Quantity),
            envelope(
                PointerType::Quantity,
                &QuantityValueV1::new(Quantity::from_canonical_numeric(number.parse().unwrap()).unwrap())
                    .encode_frame()
                    .unwrap(),
            ),
        ),
        3 => bool_record(variant % 2 == 0),
        4 => record(Node::Leaf(Kind::String), envelope(PointerType::Blob, ["雪", "", "key"][variant as usize % 3].as_bytes())),
        5 => bytes_record(&[[0u8, 255].as_slice(), b"", b"k"][variant as usize % 3]),
        12 => {
            let name: iroha_model_base::name::Name = ["alpha", "beta", "gamma"][variant as usize % 3].parse().unwrap();
            record(Node::Leaf(Kind::Name), envelope(PointerType::Name, &norito::encode_canonical(&name).unwrap()))
        }
        _ => unreachable!(),
    }
}

/// The canonical map entry path: the base, a slash and the lowercase hex of
/// the key record.
pub fn key_path(base: &str, key: &[u8]) -> String {
    let mut path = format!("{base}/");
    for b in key {
        path.push_str(&format!("{b:02x}"));
    }
    path
}

pub fn bytes_record(value: &[u8]) -> Vec<u8> {
    record(
        Node::Leaf(Kind::Bytes),
        Atom::Pointer(encode_tlv(PointerType::Blob, value).unwrap()),
    )
}

pub fn literal_workload(original: &[u8], instructions: &[u32], literals: &[Vec<u8>]) -> Vec<u8> {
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
pub enum Op {
    Get(usize),
    Set(usize, usize),
    Del(usize),
    /// r5 = 2 * r5 + presence.
    Has(usize),
    /// r5 = 2 * r5 + length + presence.
    Len(usize),
    /// r5 = 2 * r5 + count.
    Count(usize),
    /// BUILD_PATH_KEY_NORITO from the Name of state s and key value k, then
    /// GET on the built path into r5.
    BuildGet(usize, usize),
    /// BUILD_PATH_KEY_NORITO from state s and key value k, then SET value v.
    BuildSet(usize, usize, usize),
    /// GET with a guest-built path pointer: value literal v plus a byte
    /// offset, into r5.
    GetAt(usize, u8),
    /// SET path a with a guest-built value pointer: value literal v plus a
    /// byte offset.
    SetAt(usize, usize, u8),
}

#[derive(Clone)]
pub struct Program {
    /// Declared (name, type, Makoto record tag) in CNTR order.
    pub states: Vec<(&'static str, Ty, u8)>,
    pub paths: Vec<String>,
    pub values: Vec<Vec<u8>>,
    pub ops: Vec<Op>,
    /// Entry read and write hints; None signs state:<name> for every state.
    pub hints: Option<(Vec<String>, Vec<String>)>,
}

pub fn tag_of(ty: &Ty) -> u8 {
    match ty {
        Ty::Int => 0,
        Ty::Decimal => 1,
        Ty::Quantity => 2,
        Ty::Bool => 3,
        Ty::String => 4,
        Ty::Bytes => 5,
        Ty::Name => 12,
        Ty::StateMap { value, .. } => tag_of(value),
        _ => unreachable!(),
    }
}

/// StateMap<key, value> of two scalar types.
pub fn map_of(key: Ty, value: Ty) -> Ty {
    Ty::StateMap { key: Box::new(key), value: Box::new(value) }
}

/// Signed-image builder shared by every generated State program: the CNTR
/// declarations and entry hints are replaced, then the literal table and the
/// instruction words follow the original header.
pub fn build_image(
    original: &[u8],
    states: &[(&str, Ty, u8)],
    hints: Option<(Vec<String>, Vec<String>)>,
    literals: &[Vec<u8>],
    words: &[u32],
) -> Vec<u8> {
    let meta =
        ivm::ProgramMetadata::parse_for_profile(original, IvmProfileId::BASELINE_ABI_V1).unwrap();
    let mut cntr = meta.contract_interface.clone().unwrap();
    cntr.states = states
        .iter()
        .map(|(name, ty, _)| ivm::EmbeddedStateDescriptor { name: (*name).into(), ty: ty.clone() })
        .collect();
    let named: Vec<String> = states.iter().map(|(n, _, _)| format!("state:{n}")).collect();
    let (read, write) = hints.unwrap_or((named.clone(), named));
    cntr.entrypoints[0].read_keys = read;
    cntr.entrypoints[0].write_keys = write;
    let mut base = original[..meta.header_len].to_vec();
    base.extend(cntr.encode_section());
    base.extend(&original[meta.code_offset..]);
    let mut all = words.to_vec();
    all.extend(END);
    literal_workload(&base, &all, literals)
}

pub fn path_payload(path: &str) -> Vec<u8> {
    let path: iroha_model_base::state_path::StatePath = path.parse().unwrap();
    norito::encode_canonical(&path).unwrap()
}

impl Program {
    pub fn image(&self, original: &[u8], ops: &[Op]) -> Vec<u8> {
        let packed = |bytes: &[u8]| encode_tlv(PointerType::NoritoBytes, bytes).unwrap();
        let mut literals: Vec<Vec<u8>> = self.paths.iter().map(|p| packed(&path_payload(p))).collect();
        literals.extend(self.values.iter().map(|v| packed(v)));
        // A program with a map declares a Name literal for every state.
        let mapped = self.states.iter().any(|s| matches!(s.1, Ty::StateMap { .. }));
        if mapped {
            for (name, _, _) in &self.states {
                let name: iroha_model_base::name::Name = name.parse().unwrap();
                literals.push(encode_tlv(PointerType::Name, &norito::encode_canonical(&name).unwrap()).unwrap());
            }
        }
        let call = |n: u32| 0x62000000u32 | n;
        let p = self.paths.len() as u32;
        let names = p + self.values.len() as u32;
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
                Op::Has(a) => words.extend([
                    0x340a0000 | a as u32,
                    call(ivm::syscalls::SYSCALL_STATE_HAS),
                    0x01050505,
                    0x0105050a,
                ]),
                Op::Count(a) => words.extend([
                    0x340a0000 | a as u32,
                    call(ivm::syscalls::SYSCALL_STATE_COUNT),
                    0x01050505,
                    0x0105050a,
                ]),
                Op::BuildGet(s, k) => {
                    assert!(mapped);
                    words.extend([
                        0x340a0000 | (names + s as u32),
                        0x340b0000 | (p + k as u32),
                        call(SYSCALL_BUILD_PATH_KEY_NORITO),
                        call(SYSCALL_STATE_GET),
                        0x20050a00,
                    ])
                }
                Op::BuildSet(s, k, v) => {
                    assert!(mapped);
                    words.extend([
                        0x340a0000 | (names + s as u32),
                        0x340b0000 | (p + k as u32),
                        call(SYSCALL_BUILD_PATH_KEY_NORITO),
                        0x340b0000 | (p + v as u32),
                        call(SYSCALL_STATE_SET),
                    ])
                }
                Op::GetAt(v, off) => words.extend([
                    0x340a0000 | (p + v as u32),
                    0x200a0a00 | off as u32,
                    call(SYSCALL_STATE_GET),
                    0x20050a00,
                ]),
                Op::SetAt(a, v, off) => words.extend([
                    0x340a0000 | a as u32,
                    0x340b0000 | (p + v as u32),
                    0x200b0b00 | off as u32,
                    call(SYSCALL_STATE_SET),
                ]),
                Op::Len(a) => words.extend([
                    0x340a0000 | a as u32,
                    call(ivm::syscalls::SYSCALL_STATE_LEN),
                    0x01050505,
                    0x0105050a,
                    0x0105050b,
                ]),
            }
        }
        build_image(original, &self.states, self.hints.clone(), &literals, &words)
    }
}

pub struct Signed {
    pub frame: Vec<u8>,
    pub public: Vec<u8>,
    pub signature: Vec<u8>,
}

pub fn sign(image: &[u8], keys: &iroha_crypto::KeyPair) -> Signed {
    try_sign(image, keys).unwrap_or_else(|e| panic!("artifact refused: {e}"))
}

/// Sign an image, or report why Rust refuses the artifact.
pub fn try_sign(image: &[u8], keys: &iroha_crypto::KeyPair) -> Result<Signed, String> {
    let verified = ivm::verify_contract_artifact_for_profile(image, IvmProfileId::BASELINE_ABI_V1)
        .map_err(|e| format!("{e:?}"))?;
    Ok(sign_manifest(verified.manifest.clone(), keys))
}

/// Sign an image that Rust's artifact verifier refuses, so that a comparison
/// can show Makoto refusing it too: the manifest Rust derives for `twin`, the
/// same program with wildcard complete hints, carrying this image's code hash
/// and entrypoints. Rust projects every other manifest field from the CNTR
/// fields the two images share.
pub fn sign_refused(image: &[u8], twin: &[u8], keys: &iroha_crypto::KeyPair) -> Signed {
    let verified = ivm::verify_contract_artifact_for_profile(twin, IvmProfileId::BASELINE_ABI_V1).unwrap();
    let meta = ivm::ProgramMetadata::parse_for_profile(image, IvmProfileId::BASELINE_ABI_V1).unwrap();
    let cntr = meta.contract_interface.unwrap();
    let mut manifest = verified.manifest.clone();
    manifest.code_hash = Some(ivm::contract_code_hash(image));
    manifest.entrypoints = Some(cntr.entrypoints.iter().map(|e| e.to_manifest_descriptor()).collect());
    sign_manifest(manifest, keys)
}

fn sign_manifest(
    manifest: iroha_data_model::smart_contract::manifest::ContractManifest,
    keys: &iroha_crypto::KeyPair,
) -> Signed {
    let budget = iroha_allocation::AllocationBudget::new(10_485_760);
    let _scratch = budget.try_reserve_bytes(8_388_608).unwrap();
    let ctx = norito::core::DecodeBudgetContext::try_new_owned(
        norito::DecodeLimits::new(16_384, 1_048_576, 16_384, 8_388_608, 256),
        &budget,
    )
    .unwrap();
    let signed = manifest.try_signed(&ctx, 1_048_576, keys).unwrap();
    let frame = signed.signature_payload_bytes(&ctx, 1_048_576).unwrap();
    let prov = signed.provenance.as_ref().unwrap();
    prov.signature.verify(&prov.signer, &frame).unwrap();
    Signed {
        frame,
        public: prov.signer.to_bytes().1.to_vec(),
        signature: prov.signature.payload().to_vec(),
    }
}

/// The heaviest successful item-2 call: three declared states, two opened
/// with values, nine operations mixing reads, inserts, replacements and
/// deletions. Returns the program, its operations and the World.
pub fn main_program() -> (Program, Vec<Op>, std::collections::BTreeMap<String, Vec<u8>>) {
    let states = vec![("gamma", Ty::Bytes, 5), ("alpha", Ty::Int, 0), ("beta", Ty::Bool, 3)];
    let paths: Vec<String> = [
        "alpha",
        "beta",
        "gamma",
        "delta",
        "multisig/x",
        "alpha/x",
        "VerifiedLaneRelays",
        "multisig",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let values = vec![
        int_record(-987),
        bool_record(false),
        bytes_record(&[0, 255]),
        bytes_record(&[7; 40]),
        bytes_record(&[1]),
    ];
    let program = Program { states, paths, values, ops: vec![], hints: None };
    let mut world = std::collections::BTreeMap::new();
    world.insert("alpha".to_owned(), int_record(42));
    world.insert("beta".to_owned(), bool_record(true));
    let ops = vec![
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
    (program, ops, world)
}

/// Owner opening rows for the Makoto driver: sorted logical paths.
/// Logical keys that iroha_core keeps in opaque system namespaces.
pub fn opaque_key(key: &str) -> bool {
    key == "multisig"
        || key.starts_with("multisig/")
        || key == "sc"
        || key.starts_with("sc/")
        || key == "merge_lane_frontier_v1"
        || key.starts_with("merge_lane_frontier_v1_")
        || key == "sorafs/provider_admission"
        || key.starts_with("sorafs/provider_admission/")
        || key.starts_with("sorafs/provider_admission_")
        || key == "sorafs_final_promotion_authority_v1"
        || key.starts_with("sorafs_final_promotion_authority_v1/")
        || key.starts_with("sorafs_final_promotion_authority_v1_")
}

/// The complete text-prefix inventory of each opened state, for
/// baseline_host::bind_state_prefix: per state, a big-endian u16 name length,
/// the name, a big-endian u32 row length and the state_candidates rows (live
/// flag, big-endian u16 length, logical path) of every World key that starts
/// with the name, in byte order.
pub fn inventories(
    program: &Program,
    opened: &[&str],
    world: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Vec<u8> {
    let mut names: Vec<&str> = opened_paths(program, opened).into_iter().map(|(n, _)| n).collect();
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let mut out = vec![];
    for name in names {
        // Keys in opaque system namespaces are not visible to STATE_COUNT.
        let mut keys: Vec<&String> =
            world.keys().filter(|k| k.starts_with(name) && !opaque_key(k)).collect();
        keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let mut rows = vec![];
        for k in keys {
            rows.push(1);
            rows.extend((k.len() as u16).to_be_bytes());
            rows.extend(k.as_bytes());
        }
        out.extend((name.len() as u16).to_be_bytes());
        out.extend(name.as_bytes());
        out.extend((rows.len() as u32).to_be_bytes());
        out.extend(rows);
    }
    out
}

/// The opened paths that name a declared scalar or an entry of a declared
/// map, each with the record tag of its value.
pub fn opened_paths<'a>(program: &Program, opened: &[&'a str]) -> Vec<(&'a str, u8)> {
    let mut out = vec![];
    for path in opened {
        let base = path.split('/').next().unwrap();
        for (name, ty, tag) in &program.states {
            let entry = matches!(ty, Ty::StateMap { .. });
            if (*path == *name && !entry) || (base == *name && entry && path.len() > name.len()) {
                out.push((*path, *tag));
            }
        }
    }
    out
}

pub fn openings(
    program: &Program,
    opened: &[&str],
    world: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Vec<u8> {
    let mut names: Vec<(&str, u8)> = opened_paths(program, opened);
    names.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut rows = vec![];
    for (name, tag) in names {
        rows.extend((name.len() as u16).to_be_bytes());
        rows.extend(name.as_bytes());
        rows.push(tag);
        let value = world.get(name).cloned().unwrap_or_default();
        rows.extend((value.len() as u32).to_be_bytes());
        rows.extend(value);
    }
    rows
}
