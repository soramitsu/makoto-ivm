//! Drive the production ledger host with a generic program. Observe the drained effects.
use iroha_core::smartcontracts::ivm::host::{CoreHost, HostOutputLimits};
use iroha_data_model::{
    account::AccountId,
    asset::{AssetBalanceScope, AssetDefinitionId},
    isi::{BurnBox, MintBox},
};
use ivm::{IVM, IvmProfileId, Memory, ProgramMetadata, VMError, VmTrap, error::HostOutputResource};
use std::io::{self, Read, Write};

fn account() -> AccountId {
    AccountId::new(
        "ed012059C8A4DA1EBB5380F74ABA51F502714652FDCCE9611FAFB9904E4A3C4D382774"
            .parse()
            .unwrap(),
    )
}
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--frames") {
        let asset = AssetDefinitionId::from_uuid_bytes([
            1, 2, 3, 4, 5, 6, 0x47, 8, 0x89, 10, 11, 12, 13, 14, 15, 16,
        ])
        .unwrap();
        for f in [
            norito::to_bytes(&account()).unwrap(),
            norito::to_bytes(&asset).unwrap(),
        ] {
            io::stdout()
                .write_all(&(f.len() as u32).to_le_bytes())
                .unwrap();
            io::stdout().write_all(&f).unwrap();
        }
        return;
    }
    let mut input = vec![];
    io::stdin().read_to_end(&mut input).unwrap();
    let stride = 8 * 8 + 512;
    assert_eq!(input.len() % stride, 0);
    for row in input.chunks_exact(stride) {
        let [word, gas, ptr1, ptr2, ptr3, items, bytes, times] =
            std::array::from_fn(|i| u64::from_le_bytes(row[8 * i..8 * i + 8].try_into().unwrap()));
        let mut host = CoreHost::new(account());
        host.restrict_output_limits(HostOutputLimits::new(items, bytes));
        let profile = IvmProfileId::BASELINE_ABI_V1;
        let mut image = ProgramMetadata::default().encode_for_profile(profile, 0);
        for _ in 0..times {
            image.extend_from_slice(&(word as u32).to_le_bytes());
        }
        image.extend_from_slice(&0x49000000u32.to_le_bytes());
        let mut vm = IVM::new(100);
        vm.load_program_for_profile(&image, profile).unwrap();
        vm.set_gas_limit(gas);
        vm.preload_input(0, &row[64..]).unwrap();
        for (i, x) in [
            (10, ptr1),
            (11, ptr2),
            (12, ptr3),
            (14, 0x200000),
            (200, 0xbad),
        ] {
            vm.set_register(i, x);
        }
        let regs: [u64; 256] = std::array::from_fn(|i| vm.register(i));
        let mut attempted = 0;
        let mut limit = 0;
        let status = match vm.run_with_host(&mut host) {
            Ok(()) => 0,
            Err(VMError::Trap(VmTrap::OutOfGas)) => 1,
            Err(VMError::Trap(VmTrap::NoritoInvalid)) => 2,
            Err(VMError::Trap(VmTrap::DecodeError)) => 3,
            Err(VMError::Trap(VmTrap::HostOutputBudgetExceeded {
                resource,
                attempted: a,
                limit: l,
            })) => {
                attempted = a;
                limit = l;
                if resource == HostOutputResource::Items {
                    4
                } else {
                    5
                }
            }
            x => panic!("unexpected {x:?} for {word:x} at {gas}"),
        };
        let mut memory = [0u8; 65536];
        vm.load_bytes(Memory::INPUT_START, &mut memory).unwrap();
        assert_eq!(&memory[..512], &row[64..]);
        assert!(memory[512..].iter().all(|b| *b == 0));
        assert_eq!(vm.alloc_input_tlv(&[]).unwrap(), Memory::INPUT_START);
        assert_eq!(vm.alloc_heap(0).unwrap(), Memory::HEAP_START);
        assert_eq!(vm.output_used_len(), 0);
        assert!((0..256).all(|i| regs[i] == vm.register(i)));
        print!(
            "{status} {} {} {} {attempted} {limit} {} {}",
            vm.pc(),
            vm.remaining_gas(),
            vm.get_cycle_count(),
            host.retained_output_items(),
            host.retained_output_bytes()
        );
        for r in host.drain_instructions().unwrap() {
            let (tag, asset, quantity) =
                if let Some(MintBox::Asset(m)) = r.as_any().downcast_ref::<MintBox>() {
                    (0x22, &m.destination, &m.object)
                } else if let Some(BurnBox::Asset(b)) = r.as_any().downcast_ref::<BurnBox>() {
                    (0x23, &b.destination, &b.object)
                } else {
                    panic!("unexpected instruction {r:?}");
                };
            assert_eq!(asset.scope, AssetBalanceScope::Global);
            print!(" {tag}");
            for b in asset
                .account
                .controller()
                .single_signatory()
                .unwrap()
                .to_bytes()
                .1
            {
                print!(" {b}");
            }
            for b in asset.definition.aid_bytes() {
                print!(" {b}");
            }
            print!(" {quantity}");
        }
        println!();
    }
}
