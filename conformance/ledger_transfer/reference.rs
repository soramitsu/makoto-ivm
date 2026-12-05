//! Read both transfer balance policies from actual CoreHost query State and drain its native effects.
use iroha_core::{
    kura::Kura,
    query::store::LiveQueryStore,
    smartcontracts::ivm::host::{CoreHostImpl, HostOutputLimits},
    state::{State, World},
};
use iroha_data_model::{
    asset::{AssetBalancePolicy, AssetBalanceScope},
    prelude::*,
};
use iroha_model_base::{domain::DomainId, topology::DataSpaceId};
use ivm::{
    IVM, IVMHost, IvmProfileId, Memory, ProgramMetadata, VMError, VmTrap, error::HostOutputResource,
};
use std::io::{self, Read, Write};

fn key(hex: &str) -> AccountId {
    AccountId::new(hex.parse().unwrap())
}
fn state(
    source: &AccountId,
    to: &AccountId,
    id: &AssetDefinitionId,
    policy: AssetBalancePolicy,
) -> State {
    let domain = DomainId::try_new("wonder", "universal").unwrap();
    let definition = AssetDefinition::numeric(
        id.clone(),
        "fixture".to_owned(),
        policy,
        Some(domain.clone()),
    )
    .build(source);
    let world = World::with(
        [Domain::new(domain).build(source)],
        [
            Account::new(source.clone()).build(source),
            Account::new(to.clone()).build(source),
        ],
        [definition],
    );
    State::new_for_testing(
        world,
        Kura::blank_kura_for_testing(),
        LiveQueryStore::start_test(),
    )
}
fn main() {
    let source = key("ed012059C8A4DA1EBB5380F74ABA51F502714652FDCCE9611FAFB9904E4A3C4D382774");
    let dest = key("ed01203D4017C3E843895A92B70AA74D1B7EBC9C982CCF2EC4968CC0CD55F12AF4660C");
    let id = AssetDefinitionId::from_uuid_bytes([
        1, 2, 3, 4, 5, 6, 0x47, 8, 0x89, 10, 11, 12, 13, 14, 15, 16,
    ])
    .unwrap();
    if std::env::args().nth(1).as_deref() == Some("--frames") {
        for frame in [
            norito::to_bytes(&source).unwrap(),
            norito::to_bytes(&dest).unwrap(),
            norito::to_bytes(&id).unwrap(),
            norito::to_bytes(&DataSpaceId::new(7)).unwrap(),
            norito::to_bytes(&DataSpaceId::new(0)).unwrap(),
            norito::to_bytes(&DataSpaceId::new(u64::MAX)).unwrap(),
        ] {
            io::stdout()
                .write_all(&(frame.len() as u32).to_le_bytes())
                .unwrap();
            io::stdout().write_all(&frame).unwrap();
        }
        return;
    }
    let global = state(&source, &dest, &id, AssetBalancePolicy::Global);
    let restricted = state(&source, &dest, &id, AssetBalancePolicy::DataspaceRestricted);
    let mut data = vec![];
    io::stdin().read_to_end(&mut data).unwrap();
    const HEADER: usize = 11 * 8;
    const BYTES: usize = 896;
    assert_eq!(data.len() % (HEADER + BYTES), 0);
    for row in data.chunks_exact(HEADER + BYTES) {
        let [
            word,
            gas,
            from,
            to,
            asset,
            quantity,
            dataspace,
            policy,
            items,
            limit,
            count,
        ] = std::array::from_fn(|i| u64::from_le_bytes(row[i * 8..i * 8 + 8].try_into().unwrap()));
        let view = if policy == 2 {
            restricted.view()
        } else {
            global.view()
        };
        let mut host = CoreHostImpl::new(source.clone());
        if policy != 0 {
            host.set_query_state(&view);
        }
        host.restrict_output_limits(HostOutputLimits::new(items, limit));
        let mut vm = IVM::new(100);
        let profile = IvmProfileId::BASELINE_ABI_V1;
        let mut image = ProgramMetadata::default().encode_for_profile(profile, 0);
        for _ in 0..count {
            image.extend_from_slice(&(word as u32).to_le_bytes());
        }
        image.extend_from_slice(&0x49000000u32.to_le_bytes());
        vm.load_program_for_profile(&image, profile).unwrap();
        vm.set_gas_limit(gas);
        if policy == 4 {
            host.syscall(ivm::syscalls::SYSCALL_TRANSFER_V1_BATCH_BEGIN, &mut vm)
                .unwrap();
        }
        vm.preload_input(0, &row[HEADER..]).unwrap();
        for (i, v) in [from, to, asset, quantity, dataspace]
            .into_iter()
            .enumerate()
        {
            vm.set_register(10 + i, v);
        }
        vm.set_register(247, 0xd00d);
        let before: [_; 256] = std::array::from_fn(|i| vm.register(i));
        let mut fail = (0, 0);
        let status = match vm.run_with_host(&mut host) {
            Ok(()) => 0,
            Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
            Err(VMError::Trap(VmTrap::NoritoInvalid)) => 2,
            Err(VMError::Trap(VmTrap::DecodeError)) => 3,
            Err(VMError::Trap(VmTrap::PermissionDenied)) => 6,
            Err(VMError::Trap(VmTrap::HostOutputBudgetExceeded {
                resource,
                attempted,
                limit,
            })) => {
                fail = (attempted, limit);
                if resource == HostOutputResource::Items {
                    4
                } else {
                    5
                }
            }
            x => panic!("unexpected outcome {x:?} in policy {policy} gas {gas}"),
        };
        assert!((0..256).all(|i| vm.register(i) == before[i]));
        let mut mem = [0; 65536];
        vm.load_bytes(Memory::INPUT_START, &mut mem).unwrap();
        assert_eq!(&mem[..BYTES], &row[HEADER..]);
        assert!(mem[BYTES..].iter().all(|&b| b == 0));
        assert_eq!(vm.alloc_input_tlv(&[]).unwrap(), Memory::INPUT_START);
        assert_eq!(vm.alloc_heap(0).unwrap(), Memory::HEAP_START);
        assert_eq!(vm.output_used_len(), 0);
        print!(
            "{status} {} {} {} {} {} {} {}",
            vm.pc(),
            vm.remaining_gas(),
            vm.get_cycle_count(),
            fail.0,
            fail.1,
            host.retained_output_items(),
            host.retained_output_bytes()
        );
        for i in host.drain_instructions().unwrap() {
            let TransferBox::Asset(t) = i
                .as_any()
                .downcast_ref::<TransferBox>()
                .expect("queued transfer")
            else {
                panic!("wrong transfer variant")
            };
            let (restricted, ds) = match t.source.scope {
                AssetBalanceScope::Global => (0, 0),
                AssetBalanceScope::Dataspace(d) => (1, d.as_u64()),
            };
            print!(" {restricted} {ds}");
            for b in t
                .source
                .account
                .controller()
                .single_signatory()
                .unwrap()
                .to_bytes()
                .1
            {
                print!(" {b}");
            }
            for b in t
                .destination
                .controller()
                .single_signatory()
                .unwrap()
                .to_bytes()
                .1
            {
                print!(" {b}");
            }
            for b in t.source.definition.aid_bytes() {
                print!(" {b}");
            }
            print!(" {}", t.object);
        }
        println!();
    }
}
