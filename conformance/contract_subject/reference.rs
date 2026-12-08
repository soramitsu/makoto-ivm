//! Export the registered contract's complete AccountId TLV from the Rust ledger host.
use iroha_crypto::{Algorithm, KeyPair};
use iroha_data_model::{account::AccountId, smart_contract::ContractAddress};
use ivm::{
    IVM, IVMHost,
    mock_wsv::{MockWorldStateView, WsvHost},
    pointer_abi::PointerType,
};
use std::io::{self, Write};

fn main() {
    let authority = AccountId::new(
        KeyPair::from_seed(vec![19; 32], Algorithm::Ed25519)
            .into_parts()
            .0,
    );
    let net = "hash:0000000000000000000000000000000000000000000000000000000000000001#C50E"
        .parse()
        .unwrap();
    let mut host = WsvHost::new_with_subject(MockWorldStateView::new(), authority.clone());
    let call = ivm::syscalls::SYSCALL_SYSVAR_CONTRACT_SUBJECT;
    let mut absent = IVM::new(100_000);
    assert!(matches!(
        host.syscall(call, &mut absent),
        Err(ivm::VMError::Trap(ivm::VmTrap::PermissionDenied))
    ));
    let mut output = io::stdout().lock();
    for (nonce, space) in [
        (0, 0),
        (1, 0),
        (256, 0),
        (1, 1),
        (99, 82),
        (u64::MAX, u64::MAX),
    ] {
        let address = ContractAddress::derive(&net, &authority, nonce, space.into()).unwrap();
        assert_ne!(&address.subject_id(), &authority);
        host.bind_contract_runtime_context(authority.clone(), address.clone(), "run".into())
            .unwrap();
        let mut vm = IVM::new(100_000);
        let mut prior = 0;
        for _ in 0..2 {
            let quote = host.prepare_syscall(call, vm.syscall_quote()).unwrap();
            let gas = host.syscall(call, &mut vm).unwrap();
            assert_eq!(
                quote, gas,
                "the registered host must reserve its exact result"
            );
            let ptr = vm.register(10);
            assert_ne!(ptr, prior);
            prior = ptr;
            let tlv = vm.validate_tlv(ptr).unwrap();
            assert_eq!(tlv.type_id, PointerType::AccountId);
            assert_eq!(gas, 16 + tlv.payload.len() as u64);
            assert_eq!(
                tlv.payload,
                norito::encode_canonical(&address.subject_id()).unwrap()
            );
            let bytes = ivm::pointer_abi::encode_tlv(tlv.type_id, tlv.payload).unwrap();
            assert_eq!(bytes.len(), 158);
            output.write_all(address.as_str().as_bytes()).unwrap();
            output.write_all(&gas.to_le_bytes()).unwrap();
            output.write_all(&bytes).unwrap();
        }
    }

    let address = ContractAddress::derive(&net, &authority, 7, 0u64.into()).unwrap();
    let mut image = contract_artifact();
    let return_words = image.split_off(image.len() - 16);
    // Call the deployed-only syscall, save the returned pointer in r5, then return Unit.
    image.extend((0x62000000 | call).to_le_bytes());
    image.extend(0x20050a00u32.to_le_bytes());
    image.extend(return_words);
    let verified =
        ivm::verify_contract_artifact_for_profile(&image, ivm::IvmProfileId::BASELINE_ABI_V1)
            .unwrap();
    let key = KeyPair::from_seed(vec![9; 32], Algorithm::Ed25519);
    let budget = iroha_allocation::AllocationBudget::new(10_485_760);
    let _scratch = budget.try_reserve_bytes(8_388_608).unwrap();
    let ctx = norito::core::DecodeBudgetContext::try_new_owned(
        norito::DecodeLimits::new(16_384, 1_048_576, 16_384, 8_388_608, 256),
        &budget,
    )
    .unwrap();
    let signed = verified.manifest.try_signed(&ctx, 1_048_576, &key).unwrap();
    let manifest = signed.signature_payload_bytes(&ctx, 1_048_576).unwrap();
    let witness = signed.provenance.as_ref().unwrap();
    let execute = |gas: u64| {
        let mut host = WsvHost::new_with_subject(MockWorldStateView::new(), authority.clone());
        host.bind_contract_runtime_context(authority.clone(), address.clone(), "run".into())
            .unwrap();
        let mut vm = IVM::new(1_000_000);
        vm.set_host(host);
        vm.memory.set_heap_max_limit(256).unwrap();
        vm.memory.set_heap_limit(256).unwrap();
        vm.set_gas_limit(gas);
        vm.load_program_for_profile(&image, ivm::IvmProfileId::BASELINE_ABI_V1)
            .unwrap();
        vm.select_entrypoint("run").unwrap();
        let returned = vm.run();
        if returned.is_ok() {
            assert_eq!(vm.public_call_result_word(0).unwrap(), 0);
            assert_eq!(
                vm.validate_tlv(vm.register(5)).unwrap().payload,
                norito::encode_canonical(&address.subject_id()).unwrap()
            );
        }
        (returned, gas - vm.remaining_gas())
    };
    let (success, gas) = execute(1_000_000);
    success.unwrap();
    let (exact, spent) = execute(gas);
    exact.unwrap();
    assert_eq!(spent, gas);
    assert!(matches!(
        execute(gas - 1).0,
        Err(ivm::VMError::Trap(ivm::VmTrap::OutOfGas))
    ));
    for number in [image.len() as u64, manifest.len() as u64, gas] {
        output.write_all(&number.to_le_bytes()).unwrap();
    }
    for bytes in [
        &image[..],
        &manifest[..],
        witness.signer.to_bytes().1,
        witness.signature.payload(),
        ivm::contract_code_hash(&image).as_ref(),
        address.as_str().as_bytes(),
        &norito::encode_canonical(&address.subject_id()).unwrap(),
    ] {
        output.write_all(bytes).unwrap();
    }
}
