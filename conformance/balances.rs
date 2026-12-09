//! Compare protected balance reads with the real singular-query executor.
use iroha_core::{
    kura::Kura,
    query::store::LiveQueryStore,
    smartcontracts::ivm::host::{CoreHostImpl, QueryStateSlot},
    state::{State, World},
};
use iroha_data_model::{asset::AssetBalancePolicy, prelude::*};
use iroha_model_base::domain::DomainId;
use iroha_primitives::numeric::Quantity;
use ivm::{
    IVM,
    pointer_abi::{PointerType, encode_tlv},
};
use std::io::{self, Write};

thread_local! {
 static KEYS:[iroha_crypto::KeyPair;2]=std::array::from_fn(|_|iroha_crypto::KeyPair::random_with_algorithm(iroha_crypto::Algorithm::Ed25519));
 static STATE:State=state();
}
fn account(index: usize) -> AccountId {
    KEYS.with(|keys| AccountId::new(keys[index].public_key().clone()))
}
fn definition(mode: u64) -> AssetDefinitionId {
    let name = match mode {
        82 => "absent",
        84 => "wide",
        86 => "fractional",
        _ => "rose",
    };
    AssetDefinitionId::derive_from_components(
        DomainId::try_new("wonderland", "universal").unwrap(),
        name.parse().unwrap(),
    )
}
fn amount(mode: u64) -> Quantity {
    let text = match mode {
        84 => "1234567890123456789012345678901234567890123456789012345678",
        86 => "0.012",
        _ => "42",
    };
    Quantity::from_canonical_numeric(text.parse().unwrap()).unwrap()
}
fn state() -> State {
    let owner = account(0);
    let accounts = [owner.clone(), account(1)].map(|id| Account::new(id).build(&owner));
    let defs = [81, 82, 84, 86].map(|m| {
        AssetDefinition::numeric(
            definition(m),
            format!("asset{m}"),
            AssetBalancePolicy::Global,
            None,
        )
        .build(&owner)
    });
    let assets =
        [81, 84, 86].map(|m| Asset::new(AssetId::of(definition(m), owner.clone()), amount(m)));
    State::new_for_testing(
        World::with_assets([], accounts, defs, assets, []),
        Kura::blank_kura_for_testing(),
        LiveQueryStore::start_test(),
    )
}
pub fn run(vm: &mut IVM, mode: u64) -> Result<(), ivm::VMError> {
    STATE.with(|state| {
        let view = state.view();
        let mut host: CoreHostImpl<'_, '_, QueryStateSlot<_>> =
            CoreHostImpl::new(account(usize::from(mode == 83)));
        host.set_query_state(&view);
        vm.run_with_host(&mut host)
    })
}
pub fn opening(out: &mut impl Write, mode: u64) -> io::Result<()> {
    KEYS.with(|keys| out.write_all(&keys[0].public_key().to_bytes().1))?;
    out.write_all(&definition(mode).aid_bytes())?;
    let value = if matches!(mode, 82 | 83) {
        vec![]
    } else {
        let tlv = ivm_abi::numeric_tlv::encode_quantity(&amount(mode)).unwrap();
        tlv[7..tlv.len() - 32].to_vec()
    };
    out.write_all(&(value.len() as u64).to_le_bytes())?;
    out.write_all(&value)
}
pub fn cases(
    original: &[u8],
    end: &[u32],
    mut compare: impl FnMut(&[u8], u64, u64) -> io::Result<()>,
) -> io::Result<()> {
    let meta =
        ivm::ProgramMetadata::parse_for_profile(original, ivm::IvmProfileId::BASELINE_ABI_V1)
            .unwrap();
    let mut cntr = meta.contract_interface.unwrap();
    cntr.entrypoints[0].read_keys = vec!["*".into()];
    let mut base = original[..meta.header_len].to_vec();
    base.extend(cntr.encode_section());
    base.extend(&original[meta.code_offset..]);
    for mode in 81..=86 {
        let a = encode_tlv(
            PointerType::AccountId,
            &norito::encode_canonical(&account(0)).unwrap(),
        )
        .unwrap();
        let b = encode_tlv(
            if mode == 85 {
                PointerType::Blob
            } else {
                PointerType::AssetDefinitionId
            },
            &norito::encode_canonical(&definition(mode)).unwrap(),
        )
        .unwrap();
        let mut words = vec![0x340a0000, 0x340b0001, 0x620000f9, 0x20050a00];
        words.extend_from_slice(end);
        let image = super::literal_workload(&base, &words, &[a, b]);
        // Charge the root setup, literal loads and syscall dispatch first.
        let mut vm = IVM::new(100);
        vm.load_program_for_profile(&image, ivm::IvmProfileId::BASELINE_ABI_V1)
            .unwrap();
        vm.set_gas_limit(100_000);
        vm.select_entrypoint("run").unwrap();
        let result = run(&mut vm, mode);
        match mode {
            83 => assert!(
                matches!(
                    result,
                    Err(ivm::VMError::Trap(ivm::VmTrap::PermissionDenied))
                ),
                "{result:?}"
            ),
            85 => assert!(
                matches!(result, Err(ivm::VMError::Trap(ivm::VmTrap::NoritoInvalid))),
                "{result:?}"
            ),
            _ => result.unwrap(),
        }
        let spent = 100_000 - vm.remaining_gas();
        for gas in [0, 1015, 1016, 1265, 1266, 100_000] {
            compare(&image, gas, mode)?;
        }
        if spent < 100_000 {
            for gas in spent - 20..=spent {
                compare(&image, gas, mode)?;
            }
        }
    }
    Ok(())
}
