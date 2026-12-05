use iroha_core::{
    kura::Kura,
    query::store::LiveQueryStore,
    smartcontracts::ivm::host::CoreHostImpl,
    state::{State, World},
};
use iroha_data_model::{asset::AssetBalancePolicy, prelude::*};
use iroha_model_base::domain::DomainId;
use ivm::{IVM, IvmProfileId, Memory, ProgramMetadata, VMError, VmTrap};
use std::io::{self, Read, Write};

fn account() -> AccountId {
    AccountId::new(
        "ed012059C8A4DA1EBB5380F74ABA51F502714652FDCCE9611FAFB9904E4A3C4D382774"
            .parse()
            .unwrap(),
    )
}
fn definition(mode: u8) -> AssetDefinitionId {
    AssetDefinitionId::from_uuid_bytes([
        1,
        2,
        3,
        4,
        5,
        6,
        0x47,
        8,
        0x89,
        10,
        11,
        12,
        13,
        14,
        15,
        mode + 16,
    ])
    .unwrap()
}
fn amount(mode: u8) -> iroha_core::tx::Quantity {
    match mode {
        4 => "1",
        5 => "128",
        6 => "123.45",
        7 => "0.0000000000000000000000000001",
        8 => "987654321098765432109876543210987654321098765432109876543210987654321",
        _ => "0",
    }
    .parse()
    .unwrap()
}
fn state() -> State {
    let key = account();
    let domain = DomainId::try_new("wonder", "universal").unwrap();
    let definitions = (0..9)
        .filter(|m| *m != 2)
        .map(|m| {
            AssetDefinition::numeric(
                definition(m),
                "coin",
                if m == 3 {
                    AssetBalancePolicy::DataspaceRestricted
                } else {
                    AssetBalancePolicy::Global
                },
                Some(domain.clone()),
            )
            .build(&key)
        })
        .collect::<Vec<_>>();
    let assets = (4..9).map(|m| Asset::new(AssetId::of(definition(m), key.clone()), amount(m)));
    let world = World::with_assets(
        [Domain::new(domain).build(&key)],
        [Account::new(key.clone()).build(&key)],
        definitions,
        assets,
        [],
    );
    State::new_for_testing(
        world,
        Kura::blank_kura_for_testing(),
        LiveQueryStore::start_test(),
    )
}
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--frames") {
        let mut frames = vec![norito::to_bytes(&account()).unwrap()];
        for m in 0..9 {
            let asset = Asset::new(AssetId::of(definition(m), account()), amount(m));
            let item = iroha_data_model::query::SingularQueryOutputBox::Asset(asset);
            let mut bare = vec![];
            norito::core::serialize_to_writer(&item, &mut bare).unwrap();
            let response = iroha_data_model::query::QueryResponse::Singular(item);
            let measured = bare.len() + norito::to_bytes(&response).unwrap().len();
            frames.push(norito::to_bytes(&definition(m)).unwrap());
            frames.push((measured as u64).to_le_bytes().to_vec());
        }
        for frame in frames {
            io::stdout()
                .write_all(&(frame.len() as u32).to_le_bytes())
                .unwrap();
            io::stdout().write_all(&frame).unwrap();
        }
        return;
    }
    let state = state();
    let mut packet = vec![];
    io::stdin().read_to_end(&mut packet).unwrap();
    assert_eq!(packet.len() % 552, 0);
    for row in packet.chunks_exact(552) {
        let [word, gas, first, second, mode] =
            std::array::from_fn(|i| u64::from_le_bytes(row[8 * i..8 * i + 8].try_into().unwrap()));
        let view = state.view();
        let mut host = CoreHostImpl::new(account());
        if mode != 0 {
            host.set_query_state(&view);
        }
        let profile = IvmProfileId::BASELINE_ABI_V1;
        let mut image = ProgramMetadata::default().encode_for_profile(profile, 0);
        image.extend_from_slice(&(word as u32).to_le_bytes());
        image.extend_from_slice(&0x49000000u32.to_le_bytes());
        let mut vm = IVM::new(100);
        vm.load_program_for_profile(&image, profile).unwrap();
        vm.set_gas_limit(gas);
        vm.preload_input(0, &row[40..]).unwrap();
        for (i, v) in [(10, first), (11, second), (200, 0xabc)] {
            vm.set_register(i, v);
        }
        let before: [u64; 256] = std::array::from_fn(|i| vm.register(i));
        let status = match vm.run_with_host(&mut host) {
            Ok(()) => 0,
            Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
            Err(VMError::Trap(VmTrap::NoritoInvalid)) => 2,
            Err(VMError::Trap(VmTrap::DecodeError)) => 3,
            Err(VMError::Trap(VmTrap::NotImplemented { .. })) => 4,
            Err(VMError::Trap(VmTrap::PermissionDenied)) => 5,
            other => {
                eprintln!("unexpected {other:?} for mode {mode}");
                99
            }
        };
        assert!((0..256).all(|i| (i == 10 && vm.pc() > 0) || vm.register(i) == before[i]));
        let mut input = [0; 65536];
        vm.load_bytes(Memory::INPUT_START, &mut input).unwrap();
        let mut expected = [0u8; 65536];
        expected[..512].copy_from_slice(&row[40..]);
        assert_eq!(vm.output_used_len(), 0);
        print!(
            "{status} {} {} {} {} {} {}",
            vm.pc(),
            vm.remaining_gas(),
            vm.get_cycle_count(),
            vm.register(10),
            vm.alloc_input_tlv(&[]).unwrap(),
            vm.alloc_heap(0).unwrap()
        );
        if vm.pc() > 0 {
            let ptr = vm.register(10);
            let mut header = [0; 7];
            vm.load_bytes(ptr, &mut header).unwrap();
            let size = u32::from_be_bytes(header[3..].try_into().unwrap()) as usize + 39;
            let mut result = vec![0; size];
            vm.load_bytes(ptr, &mut result).unwrap();
            assert_eq!(ptr, Memory::INPUT_START);
            expected[..size].copy_from_slice(&result);
            for byte in result {
                print!(" {byte}");
            }
        }
        assert_eq!(expected.as_slice(), input.as_slice());
        println!();
    }
}
