//! Mechanical check-order cases for STATE_GET, STATE_SET and STATE_DEL.
//!
//! The ordered check lists below are the ones written in
//! src/baseline_host.spec.mkt (see "State check order"). Every case is a base
//! call with zero, one or two dimensions changed: each variant alone, and
//! every pair of variants from dimensions that can apply to one call at once.
//! For every case the generator predicts the first failing CoreHost check
//! from the list and reports any case where CoreHost disagrees, so the list
//! itself is checked against Rust. It also predicts where Makoto stops
//! locally (admission, refused opening, UnopenedState, slot workspace): those
//! cases are pinned to the local status, all others must match CoreHost.
//! A program whose artifact Rust refuses (for example a write under read-only
//! hints) is still emitted: it is signed with the manifest of its
//! wildcard-hint twin and pinned to the local refusal before execution (901,
//! or the opening refusal that comes first).
use super::*;
use ivm::pointer_abi::{PointerType, encode_tlv};
use ivm::syscalls::{
    SYSCALL_STATE_COUNT, SYSCALL_STATE_DEL, SYSCALL_STATE_GET, SYSCALL_STATE_HAS, SYSCALL_STATE_LEN,
    SYSCALL_STATE_SET,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Call {
    Get,
    Set,
    Del,
    Has,
    Len,
    Count,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    General,
    Single,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Check {
    PathType,
    PathFrame,
    ValueType,
    ValueSize,
    GasQuote,
    PathHash,
    PathDecode,
    Declared,
    Namespace,
    Scoped,
    Fee,
    ValueHash,
    ValueRecord,
    Items,
    Bytes,
    GasActual,
    WorldRecord,
    // Makoto-only points: they never appear in a CoreHost list.
    Admission,
    Opening,
    Opened,
    RecordSize,
}
use Check::*;

/// CoreHost order, from prepare_syscall and the STATE_* handlers.
fn rust_order(call: Call) -> &'static [Check] {
    match call {
        Call::Set => &[
            PathType, PathFrame, ValueType, ValueSize, GasQuote, PathHash, PathDecode, Namespace,
            Scoped, Fee, Declared, ValueHash, ValueRecord, Items, Bytes,
        ],
        Call::Del => &[
            PathType, PathFrame, GasQuote, PathHash, PathDecode, Namespace, Scoped, Fee, Declared,
            Items, Bytes,
        ],
        Call::Get => &[
            PathType, PathFrame, GasQuote, PathHash, PathDecode, Declared, Namespace, Scoped,
            GasActual, WorldRecord,
        ],
        Call::Has | Call::Len => &[
            PathType, PathFrame, GasQuote, PathHash, PathDecode, Declared, Namespace, Scoped,
        ],
        // COUNT skips keys in opaque namespaces instead of refusing them.
        Call::Count => &[
            PathType, PathFrame, GasQuote, PathHash, PathDecode, Declared, Scoped, GasActual,
        ],
    }
}

/// Makoto order: the CoreHost list with the local points inserted.
fn makoto_order(call: Call) -> &'static [Check] {
    match call {
        Call::Set => &[
            Opening, Admission, PathType, PathFrame, ValueType, ValueSize, GasQuote, PathHash,
            PathDecode, Namespace, Scoped, Fee, Declared, Opened, ValueHash, RecordSize,
            ValueRecord, Items, Bytes,
        ],
        Call::Del => &[
            Opening, Admission, PathType, PathFrame, GasQuote, PathHash, PathDecode, Namespace,
            Scoped, Fee, Declared, Opened, Items, Bytes,
        ],
        Call::Get => &[
            Opening, Admission, PathType, PathFrame, GasQuote, PathHash, PathDecode, Declared,
            Namespace, Scoped, Opened, GasActual, WorldRecord,
        ],
        Call::Has | Call::Len => &[
            Opening, Admission, PathType, PathFrame, GasQuote, PathHash, PathDecode, Declared,
            Namespace, Scoped, Opened,
        ],
        Call::Count => &[
            Opening, Admission, PathType, PathFrame, GasQuote, PathHash, PathDecode, Declared,
            Scoped, Opened, GasActual,
        ],
    }
}

/// CoreHost status of each check (u64::MAX: any trap, settled by the run).
fn status(check: Check) -> u64 {
    match check {
        PathType | PathFrame | ValueType | ValueSize | Scoped | Declared => 11,
        GasQuote | GasActual => 1,
        PathDecode => 10,
        Namespace | Fee => 13,
        Items => 25,
        Bytes => 26,
        PathHash | ValueHash => u64::MAX,
        ValueRecord | WorldRecord => u64::MAX,
        Admission | Opening | Opened | RecordSize => u64::MAX,
    }
}

fn local_kind(check: Check) -> Option<u64> {
    match check {
        Opened => Some(1),
        Admission => Some(2),
        Opening => Some(3),
        RecordSize => Some(4),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Value {
    Valid,
    Wrong,
    Garbage,
    Big(usize),
    Raw(usize),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum World {
    Valid,
    Absent,
    Wrong,
    Big(usize),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Gas {
    Ample,
    QuoteShort,
    QuoteExact,
    ActualShort,
    ActualExact,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Limits {
    Unlimited,
    NoItem,
    OneItem,
    BytesShort,
    BytesExact,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Hints {
    Named,
    ReadOnly,
    Wild,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Raw {
    Text,
    Forbidden,
    Garbage(usize),
}

#[derive(Clone)]
struct Case {
    mode: Mode,
    call: Call,
    labels: Vec<String>,
    root: &'static str,
    declare_root: bool,
    opened: bool,
    suffix: String,
    raw: Raw,
    path_type: PointerType,
    path_hash: bool,
    bytes_type: bool,
    value: Value,
    value_type: PointerType,
    value_hash: bool,
    world: World,
    gas: Gas,
    limits: Limits,
    hints: Hints,
    /// Undeclared World keys next to the target: a slash descendant and a
    /// text neighbour (bits 1 and 2).
    neighbours: u8,
    /// The owner binds the text-prefix inventories (bind_state_prefix).
    inventory: bool,
}

const TARGET: &str = "beta";
const ROOTS: [&str; 12] = [
    "multisig",
    "sc",
    "merge_lane_frontier_v1",
    "sorafs",
    "VerifiedLaneRelays",
    "pkdeploy_verified_lane_relay_q",
    "ValidationFeeRewards",
    "ValidationFeeConversion",
    "ValidationFeeRewards_x",
    "sorafs_reserve_state_v1",
    "retail_fee_v1",
    "multisig_x",
];
const OPAQUE: [&str; 5] =
    ["multisig/", "sc/", "merge_lane_frontier_v1_", "sorafs/provider_admission", "sorafs_final_promotion_authority_v1"];
const READ_ONLY: [&str; 2] = ["VerifiedLaneRelays/", "pkdeploy_verified_lane_relay_"];
// sc/<64 hex>/ prefixes every contract key; StatePath allows 16384 bytes.
const SCOPED_ROOM: usize = 16384 - 68;

fn matches_namespace(key: &str, prefix: &str) -> bool {
    if let Some(root) = prefix.strip_suffix('/').or_else(|| prefix.strip_suffix('_')) {
        return key == root || key.starts_with(prefix);
    }
    key == prefix
        || key.strip_prefix(prefix).is_some_and(|s| s.starts_with('_') || s.starts_with('/'))
}

impl Case {
    fn base(mode: Mode, call: Call) -> Self {
        Case {
            mode,
            call,
            labels: vec![],
            root: TARGET,
            declare_root: true,
            opened: true,
            suffix: String::new(),
            raw: Raw::Text,
            path_type: PointerType::NoritoBytes,
            path_hash: true,
            bytes_type: false,
            value: Value::Valid,
            value_type: PointerType::NoritoBytes,
            value_hash: true,
            world: World::Valid,
            gas: Gas::Ample,
            limits: Limits::Unlimited,
            hints: Hints::Named,
            neighbours: 0,
            inventory: true,
        }
    }

    fn third(&self) -> &'static str {
        if self.declare_root { self.root } else { TARGET }
    }

    fn target_type(&self) -> (Ty, u8) {
        if self.bytes_type { (Ty::Bytes, 5) } else { (Ty::Bool, 3) }
    }

    fn states(&self) -> Vec<(&'static str, Ty, u8)> {
        let (ty, tag) = self.target_type();
        match self.mode {
            Mode::General => vec![("gamma", Ty::Bytes, 5), ("alpha", Ty::Int, 0), (self.third(), ty, tag)],
            Mode::Single => vec![(self.third(), ty, tag)],
        }
    }

    fn opened_names(&self) -> Vec<&'static str> {
        let mut names = vec![];
        for (name, _, _) in self.states() {
            if name != self.third() || self.opened || !self.declare_root {
                names.push(name);
            }
        }
        names
    }

    fn valid_record(&self, seed: u8) -> Vec<u8> {
        if self.bytes_type { bytes_record(&[seed, 255 - seed]) } else { bool_record(seed % 2 == 0) }
    }

    fn world_map(&self) -> BTreeMap<String, Vec<u8>> {
        let mut world = BTreeMap::new();
        if self.mode == Mode::General {
            world.insert("alpha".to_owned(), int_record(42));
        }
        let stored = match self.world {
            World::Valid => Some(self.valid_record(1)),
            World::Absent => None,
            World::Wrong => Some(int_record(7)),
            World::Big(n) => Some(bytes_record(&vec![3; n])),
        };
        if let Some(v) = stored {
            world.insert(self.third().to_owned(), v);
        }
        if self.neighbours & 1 != 0 {
            world.insert(format!("{}/x", self.third()), bytes_record(&[4]));
        }
        if self.neighbours & 2 != 0 {
            world.insert(format!("{}zz", self.third()), bytes_record(&[5]));
        }
        world
    }

    /// STATE_COUNT work: one plus the physical length of every World key
    /// whose logical text starts with the path text.
    fn count_work(&self) -> u64 {
        let Some(text) = self.text() else { return 0 };
        self.world_map()
            .keys()
            .filter(|k| k.starts_with(&text) && !OPAQUE.iter().any(|p| matches_namespace(k, p)))
            .map(|k| 1 + 68 + k.len() as u64)
            .sum()
    }

    /// Gas charged after the quote: GET's World value, COUNT's work.
    fn actual_extra(&self) -> u64 {
        match self.call {
            Call::Get => self.world_len() as u64,
            Call::Count => self.count_work(),
            _ => 0,
        }
    }

    fn text(&self) -> Option<String> {
        match self.raw {
            Raw::Text => Some(format!("{}{}", self.root_text(), self.suffix)),
            _ => None,
        }
    }

    fn root_text(&self) -> &'static str {
        if !self.declare_root && self.root == TARGET { "delta" } else { self.root }
    }

    fn path_payload(&self) -> Vec<u8> {
        match self.raw {
            Raw::Text => path_payload(&self.text().unwrap()),
            // A canonical Norito string frame whose text StatePath refuses.
            Raw::Forbidden => {
                let mut bytes = path_payload("beta");
                let at = bytes.len() - 2;
                bytes[at] = b'@';
                bytes
            }
            Raw::Garbage(n) => vec![0x41; n],
        }
    }

    fn value_payload(&self) -> Vec<u8> {
        match self.value {
            Value::Valid => self.valid_record(2),
            Value::Wrong => int_record(5),
            Value::Garbage => vec![1, 2, 3],
            Value::Big(n) => bytes_record(&vec![9; n]),
            Value::Raw(n) => vec![0x5a; n],
        }
    }

    fn value_valid(&self) -> bool {
        match self.value {
            Value::Valid => true,
            Value::Big(_) => self.bytes_type,
            _ => false,
        }
    }

    fn world_len(&self) -> usize {
        self.world_map().get(self.third()).map_or(0, Vec::len)
    }

    fn quote(&self) -> u64 {
        let mut q = 16 + self.path_payload().len() as u64;
        if self.call == Call::Set {
            q += self.value_payload().len() as u64;
        }
        q
    }

    fn entry_bytes(&self) -> u64 {
        let text = self.text().map_or(0, |t| t.len()) as u64;
        let value = if self.call == Call::Set { self.value_payload().len() as u64 } else { 0 };
        68 + text + 64 + value
    }

    fn gas(&self, prefix: u64) -> u64 {
        match self.gas {
            Gas::Ample => 2_000_000,
            Gas::QuoteShort => prefix + self.quote() - 1,
            Gas::QuoteExact => prefix + self.quote(),
            Gas::ActualShort => prefix + self.quote() + self.actual_extra() - 1,
            Gas::ActualExact => prefix + self.quote() + self.actual_extra(),
        }
    }

    fn limits(&self) -> (u64, u64) {
        match self.limits {
            Limits::Unlimited => UNLIMITED,
            Limits::NoItem => (0, UNLIMITED.1),
            Limits::OneItem => (1, UNLIMITED.1),
            Limits::BytesShort => (UNLIMITED.0, self.entry_bytes() - 1),
            Limits::BytesExact => (UNLIMITED.0, self.entry_bytes()),
        }
    }

    fn hints(&self) -> Option<(Vec<String>, Vec<String>)> {
        let named: Vec<String> = self.states().iter().map(|(n, _, _)| format!("state:{n}")).collect();
        match self.hints {
            Hints::Named => None,
            Hints::ReadOnly => Some((named, vec![])),
            Hints::Wild => Some((vec!["*".into()], vec!["*".into()])),
            Hints::Other => match self.mode {
                Mode::General => Some((vec!["state:gamma".into()], vec!["state:gamma".into()])),
                Mode::Single => Some((vec!["*".into()], vec![])),
            },
        }
    }

    fn literals(&self) -> Vec<Vec<u8>> {
        let seal = |ty: PointerType, payload: &[u8], intact: bool| {
            let mut tlv = encode_tlv(ty, payload).unwrap();
            if !intact {
                let last = tlv.len() - 1;
                tlv[last] ^= 1;
            }
            tlv
        };
        let mut literals = vec![seal(self.path_type, &self.path_payload(), self.path_hash)];
        if self.call == Call::Set {
            literals.push(seal(self.value_type, &self.value_payload(), self.value_hash));
        }
        literals
    }

    fn words(&self) -> Vec<u32> {
        let call = |n: u32| 0x62000000u32 | n;
        match self.call {
            Call::Get => vec![0x340a0000, call(SYSCALL_STATE_GET), 0x20050a00],
            Call::Set => vec![0x340a0000, 0x340b0001, call(SYSCALL_STATE_SET)],
            Call::Del => vec![0x340a0000, call(SYSCALL_STATE_DEL)],
            Call::Has => vec![0x340a0000, call(SYSCALL_STATE_HAS), 0x20050a00],
            // r5 = 2 * r10 + r11: the stored length and the presence word.
            Call::Len => vec![0x340a0000, call(SYSCALL_STATE_LEN), 0x01050a0a, 0x0105050b],
            Call::Count => vec![0x340a0000, call(SYSCALL_STATE_COUNT), 0x20050a00],
        }
    }

    fn image(&self, original: &[u8]) -> Vec<u8> {
        build_image(original, &self.states(), self.hints(), &self.literals(), &self.words())
    }

    fn program(&self) -> Program {
        Program { states: self.states(), paths: vec![], values: vec![], ops: vec![], hints: None }
    }

    /// Every check of either list that this case fails.
    fn failing(&self, gas_reaches: bool) -> Vec<Check> {
        let mut f = vec![];
        let writing = matches!(self.call, Call::Set | Call::Del);
        let text = self.text();
        if self.path_type != PointerType::NoritoBytes {
            f.push(PathType);
        }
        if self.path_payload().len() > 16439 {
            f.push(PathFrame);
        }
        if self.call == Call::Set {
            if self.value_type != PointerType::NoritoBytes {
                f.push(ValueType);
            }
            if self.value_payload().len() > 524_288 {
                f.push(ValueSize);
            }
            if !self.value_hash {
                f.push(ValueHash);
            }
            if !self.value_valid() {
                f.push(ValueRecord);
            }
            if self.value_payload().len() > 1024 && self.bytes_type {
                f.push(RecordSize);
            }
        }
        if !self.path_hash {
            f.push(PathHash);
        }
        // GET quotes the path only, so a World-value shortfall on an absent
        // value is a quote shortfall.
        let absent_short = matches!(self.call, Call::Get | Call::Count)
            && self.gas == Gas::ActualShort
            && self.actual_extra() == 0;
        if gas_reaches && (self.gas == Gas::QuoteShort || absent_short) {
            f.push(GasQuote);
        }
        match text {
            None => f.push(PathDecode),
            Some(t) => {
                let opaque = OPAQUE.iter().any(|p| matches_namespace(&t, p));
                let read_only = READ_ONLY.iter().any(|p| matches_namespace(&t, p));
                if opaque || (writing && read_only) {
                    f.push(Namespace);
                }
                if t.len() > SCOPED_ROOM {
                    f.push(Scoped);
                }
                if writing && (self.root == "ValidationFeeRewards" || self.root == "ValidationFeeConversion") {
                    f.push(Fee);
                }
                let resolves = self.declare_root && self.suffix.is_empty();
                if !resolves {
                    f.push(Declared);
                }
                if resolves && self.mode == Mode::General && (!self.opened || (self.call == Call::Count && !self.inventory)) {
                    f.push(Opened);
                }
            }
        }
        if writing {
            match self.limits {
                Limits::NoItem => f.push(Items),
                Limits::BytesShort => f.push(Bytes),
                _ => {}
            }
        } else if self.call == Call::Count {
            if matches!(self.gas, Gas::ActualShort | Gas::QuoteExact) && self.count_work() > 0 {
                f.push(GasActual);
            }
        } else if self.call == Call::Get {
            // GET quotes the path only; the World value is charged at the
            // preflight against everything reserved.
            if matches!(self.gas, Gas::ActualShort | Gas::QuoteExact) && self.world_len() > 0 {
                f.push(GasActual);
            }
            if matches!(self.world, World::Wrong) || (matches!(self.world, World::Big(_)) && !self.bytes_type) {
                f.push(WorldRecord);
            }
        }
        if self.makoto_refuses_opening() {
            f.push(Opening);
        }
        if self.makoto_refuses_admission() {
            f.push(Admission);
        }
        f
    }

    /// bind_states and bind_record decode every opened row with its declared
    /// type and hold at most 1,024 record bytes.
    fn makoto_refuses_opening(&self) -> bool {
        let opened_third = self.opened_names().contains(&self.third());
        opened_third
            && match self.world {
                // General State keeps a canonical record of another type.
                World::Wrong => self.mode == Mode::Single,
                World::Big(n) => !self.bytes_type || bytes_record(&vec![3; n]).len() > 1024,
                _ => false,
            }
    }

    /// Makoto admits each of this generator's four hint shapes (named,
    /// read-only, wildcard and another state's name) whenever Rust signs
    /// it. Other shapes are compared in the hints suite; ledger keys are a
    /// local refusal there.
    fn makoto_refuses_admission(&self) -> bool {
        false
    }
}

struct Dimension {
    name: &'static str,
    mask: u32,
    calls: &'static [Call],
    modes: &'static [Mode],
    variants: Vec<(String, Box<dyn Fn(&mut Case)>)>,
}

const ALL: &[Call] = &[Call::Get, Call::Set, Call::Del, Call::Has, Call::Len, Call::Count];
const COUNT: &[Call] = &[Call::Count];
const GET_COUNT: &[Call] = &[Call::Get, Call::Count];
const WRITES: &[Call] = &[Call::Set, Call::Del];
const SET: &[Call] = &[Call::Set];
const GET: &[Call] = &[Call::Get];
const BOTH: &[Mode] = &[Mode::General, Mode::Single];
const GENERAL: &[Mode] = &[Mode::General];

const F_PTYPE: u32 = 1;
const F_PHASH: u32 = 2;
const F_ROOT: u32 = 4;
const F_SUFFIX: u32 = 8;
const F_RAW: u32 = 16;
const F_DECL: u32 = 32;
const F_OPEN: u32 = 64;
const F_VTYPE: u32 = 128;
const F_VHASH: u32 = 256;
const F_VALUE: u32 = 512;
const F_GAS: u32 = 1024;
const F_LIMITS: u32 = 2048;
const F_HINTS: u32 = 4096;
const F_WORLD: u32 = 8192;
const F_TYPE: u32 = 16384;
const F_NEIGHBOURS: u32 = 32768;
const F_INVENTORY: u32 = 65536;

fn variant(label: impl Into<String>, f: impl Fn(&mut Case) + 'static) -> (String, Box<dyn Fn(&mut Case)>) {
    (label.into(), Box::new(f))
}

fn dimensions() -> Vec<Dimension> {
    let long = |n: usize| move |c: &mut Case| {
        let root = c.root_text().len();
        c.suffix = format!("/{}", "x".repeat(n - root - 1));
    };
    // A literal whose envelope hash is wrong never runs: Rust refuses the
    // artifact (literal index validation), so the hash checks of the STATE
    // calls are reached only by guest-built pointers (pointer ABI suite).
    vec![
        Dimension {
            name: "path_type",
            mask: F_PTYPE,
            calls: ALL,
            modes: BOTH,
            variants: vec![variant("blob", |c| c.path_type = PointerType::Blob)],
        },
        Dimension {
            name: "path_raw",
            mask: F_RAW | F_ROOT | F_SUFFIX | F_DECL | F_OPEN,
            calls: ALL,
            modes: BOTH,
            variants: vec![
                variant("forbidden", |c| c.raw = Raw::Forbidden),
                variant("garbage16439", |c| c.raw = Raw::Garbage(16439)),
                variant("garbage16440", |c| c.raw = Raw::Garbage(16440)),
            ],
        },
        Dimension {
            name: "root",
            mask: F_ROOT,
            calls: ALL,
            modes: BOTH,
            variants: ROOTS
                .iter()
                .map(|&r| variant(r, move |c: &mut Case| c.root = r))
                .collect(),
        },
        Dimension {
            name: "suffix",
            mask: F_SUFFIX,
            calls: ALL,
            modes: BOTH,
            variants: vec![
                variant("x", |c| c.suffix = "/x".into()),
                variant("provider_admission", |c| c.suffix = "/provider_admission".into()),
                variant("long16317", long(SCOPED_ROOM + 1)),
                variant("long16316", long(SCOPED_ROOM)),
            ],
        },
        Dimension {
            name: "undeclared",
            mask: F_DECL,
            calls: ALL,
            modes: BOTH,
            variants: vec![variant("undeclared", |c| c.declare_root = false)],
        },
        Dimension {
            name: "unopened",
            mask: F_OPEN,
            calls: ALL,
            modes: GENERAL,
            variants: vec![variant("unopened", |c| c.opened = false)],
        },
        Dimension {
            name: "value_type",
            mask: F_VTYPE,
            calls: SET,
            modes: BOTH,
            variants: vec![variant("blob", |c| c.value_type = PointerType::Blob)],
        },
        Dimension {
            name: "value",
            mask: F_VALUE,
            calls: SET,
            modes: BOTH,
            variants: vec![
                variant("wrong", |c| c.value = Value::Wrong),
                variant("garbage", |c| c.value = Value::Garbage),
                variant("big1100", |c| c.value = Value::Big(1100)),
                variant("raw524288", |c| c.value = Value::Raw(524_288)),
                variant("raw524289", |c| c.value = Value::Raw(524_289)),
            ],
        },
        Dimension {
            name: "type",
            mask: F_TYPE,
            calls: ALL,
            modes: BOTH,
            variants: vec![variant("bytes", |c| c.bytes_type = true)],
        },
        Dimension {
            name: "gas",
            mask: F_GAS,
            calls: ALL,
            modes: BOTH,
            variants: vec![
                variant("quote-1", |c| c.gas = Gas::QuoteShort),
                variant("quote", |c| c.gas = Gas::QuoteExact),
            ],
        },
        Dimension {
            name: "gas_actual",
            mask: F_GAS,
            calls: GET_COUNT,
            modes: BOTH,
            variants: vec![
                variant("actual-1", |c| c.gas = Gas::ActualShort),
                variant("actual", |c| c.gas = Gas::ActualExact),
            ],
        },
        Dimension {
            name: "limits",
            mask: F_LIMITS,
            calls: WRITES,
            modes: BOTH,
            variants: vec![
                variant("items0", |c| c.limits = Limits::NoItem),
                variant("items1", |c| c.limits = Limits::OneItem),
                variant("bytes-1", |c| c.limits = Limits::BytesShort),
                variant("bytes", |c| c.limits = Limits::BytesExact),
            ],
        },
        Dimension {
            name: "hints",
            mask: F_HINTS,
            calls: ALL,
            modes: BOTH,
            variants: vec![
                variant("read-only", |c| c.hints = Hints::ReadOnly),
                variant("wild", |c| c.hints = Hints::Wild),
                variant("other", |c| c.hints = Hints::Other),
            ],
        },
        Dimension {
            name: "world",
            mask: F_WORLD,
            calls: ALL,
            modes: BOTH,
            variants: vec![
                variant("absent", |c| c.world = World::Absent),
                variant("wrong", |c| c.world = World::Wrong),
                variant("big1100", |c| c.world = World::Big(1100)),
            ],
        },
        Dimension {
            name: "neighbours",
            mask: F_NEIGHBOURS,
            calls: COUNT,
            modes: GENERAL,
            variants: vec![
                variant("descendant", |c| c.neighbours = 1),
                variant("text", |c| c.neighbours = 2),
                variant("both", |c| c.neighbours = 3),
            ],
        },
        Dimension {
            name: "inventory",
            mask: F_INVENTORY,
            calls: COUNT,
            modes: GENERAL,
            variants: vec![variant("withheld", |c| c.inventory = false)],
        },
    ]
}

pub struct Totals {
    pub cases: usize,
    pub labels: Vec<String>,
    pub order_mismatches: Vec<String>,
    pub refused_by_rust: usize,
}

fn first(order: &[Check], failing: &[Check]) -> Option<Check> {
    order.iter().copied().find(|c| failing.contains(c))
}

fn pc_of(line: &str) -> u64 {
    line.split(' ').nth(1).and_then(|v| v.parse().ok()).unwrap_or(0)
}

pub fn emit(e: &mut Emitter<'_>, calls: &[Call]) -> io::Result<Totals> {
    let mut totals = Totals { cases: 0, labels: vec![], order_mismatches: vec![], refused_by_rust: 0 };
    let dims = dimensions();
    for &call in calls {
        // The gas spent before the call: the smallest budget that passes the
        // base call is this prefix plus the call's quote.
        let base = Case::base(Mode::General, call);
        let mut probe = base.clone();
        probe.path_type = PointerType::Blob;
        let image = probe.image(e.original);
        let observed = pc_of(&run_core(&image, &e.keys, &base.world_map(), 2_000_000, UNLIMITED).line);
        // The program counter counts image bytes: the call word's offset
        // moves with the CNTR section and the literal table.
        let origin = call_offset(&probe, &image) - observed;
        let call_pc = observed;
        let image = base.image(e.original);
        let world = base.world_map();
        let passes = |g: u64| {
            let ran = run_core(&image, &e.keys, &world, g, UNLIMITED);
            ran.status == 0 || pc_of(&ran.line) > call_pc
        };
        let (mut lo, mut hi) = (0u64, 2_000_000u64);
        while lo + 1 < hi {
            let mid = (lo + hi) / 2;
            if passes(mid) { hi = mid } else { lo = mid }
        }
        let needed = base.quote() + base.actual_extra();
        let prefix = hi - needed;
        // The single-slot COUNT needs its own prefix opening (bind_scalar_prefix).
        let modes: &[Mode] = if call == Call::Count { &[Mode::General] } else { &[Mode::General, Mode::Single] };
        for &mode in modes {
            let applicable: Vec<&Dimension> =
                dims.iter().filter(|d| d.calls.contains(&call) && d.modes.contains(&mode)).collect();
            let mut cases = vec![Case::base(mode, call)];
            for (i, a) in applicable.iter().enumerate() {
                for (la, fa) in &a.variants {
                    let mut c = Case::base(mode, call);
                    fa(&mut c);
                    c.labels = vec![format!("{}={la}", a.name)];
                    cases.push(c.clone());
                    for b in &applicable[i + 1..] {
                        if a.mask & b.mask != 0 {
                            continue;
                        }
                        for (lb, fb) in &b.variants {
                            let mut d = c.clone();
                            fb(&mut d);
                            // Re-apply the first change: a later root or
                            // declaration change can move the suffix.
                            fa(&mut d);
                            d.labels.push(format!("{}={lb}", b.name));
                            cases.push(d);
                        }
                    }
                }
            }
            for case in cases {
                emit_case(e, &case, prefix, origin, &mut totals)?;
            }
        }
    }
    Ok(totals)
}

fn call_offset(case: &Case, image: &[u8]) -> u64 {
    let after = match case.call {
        Call::Get | Call::Has | Call::Count => 1,
        Call::Len => 2,
        Call::Set | Call::Del => 0,
    };
    (image.len() - END.len() * 4 - 4 - 4 * after) as u64
}

fn emit_case(
    e: &mut Emitter<'_>,
    case: &Case,
    prefix: u64,
    origin: u64,
    totals: &mut Totals,
) -> io::Result<()> {
    let label = format!("{:?}/{:?} {}", case.mode, case.call, case.labels.join(" "));
    let image = case.image(e.original);
    let call_pc = call_offset(case, &image) - origin;
    let world = case.world_map();
    let gas = case.gas(prefix);
    let limits = case.limits();
    let program = case.program();
    let rows = openings(&program, &case.opened_names(), &world);
    let failing = case.failing(true);
    let local = first(makoto_order(case.call), &failing).and_then(local_kind);
    let signed = match try_sign(&image, &e.keys) {
        Ok(s) => s,
        Err(reason) => {
            // Makoto must refuse an artifact Rust never admits: signed with
            // the manifest of its wildcard-hint twin, the run stops before
            // execution (901), unless the opening is refused first.
            totals.refused_by_rust += 1;
            eprintln!("Rust refuses the artifact of {label}: {reason}");
            let twin = Case { hints: Hints::Wild, ..case.clone() };
            let signed = sign_refused(&image, &twin.image(e.original), &e.keys);
            let ran = run_core(&image, &e.keys, &world, gas, limits);
            let kind = match local {
                Some(k) if k == 3 || k >= 5 => k,
                _ => 2,
            };
            let prefixes = if case.inventory { inventories(&program, &case.opened_names(), &world) } else { vec![] };
            write_case(e, &image, &signed, &rows, &prefixes, gas, limits, kind, &ran.line, &label)?;
            totals.labels.push(label);
            totals.cases += 1;
            return Ok(());
        }
    };
    let ran = run_core(&image, &e.keys, &world, gas, limits);
    let predicted = first(rust_order(case.call), &failing);
    let want = predicted.map_or(0, status);
    let agrees = if want == u64::MAX { ran.status != 0 } else { ran.status == want }
        && (predicted.is_none() || pc_of(&ran.line) == call_pc || ran.status == 0);
    // Gas variants that do not reach the call trap later; only the status
    // at the call itself is predicted.
    let late = predicted.is_none() && ran.status == 1 && pc_of(&ran.line) > call_pc;
    if !agrees && !late {
        totals.order_mismatches.push(format!(
            "{label}: predicted {predicted:?} ({want}), CoreHost {}",
            ran.line
        ));
    }
    let kind = local.unwrap_or(0);
    let prefixes = if case.inventory { inventories(&program, &case.opened_names(), &world) } else { vec![] };
    write_case(e, &image, &signed, &rows, &prefixes, gas, limits, kind, &ran.line, &label)?;
    totals.labels.push(label);
    totals.cases += 1;
    Ok(())
}
