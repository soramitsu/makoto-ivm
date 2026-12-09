//! Item-3 measurement of the heaviest general State call. `emit` writes the
//! signed case for the Makoto bench; `N` runs the call N times in the Rust
//! IVM with the WsvHost state ABI and prints the remaining gas of the last.
mod general_programs;
use general_programs::*;
use ivm::IvmProfileId;
use std::io::Write;

fn main() {
    let mode = std::env::args().nth(1).expect("emit or an iteration count");
    let original = contract_artifact();
    let (program, ops, world) = main_program();
    let image = program.image(&original, &ops);
    let keys = iroha_crypto::KeyPair::from_seed(vec![7; 32], iroha_crypto::Algorithm::Ed25519);
    if mode == "emit" {
        let signed = sign(&image, &keys);
        let rows = openings(&program, &["alpha", "beta", "gamma"], &world);
        let hash = ivm::contract_code_hash(&image);
        let mut out = std::io::stdout().lock();
        for f in [image.len() as u64, signed.frame.len() as u64, 100_000, 4096, 8_388_608, rows.len() as u64, 0] {
            out.write_all(&f.to_le_bytes()).unwrap();
        }
        for v in [&image, &signed.frame, &signed.public, &signed.signature, &hash.as_ref().to_vec(), &rows] {
            out.write_all(v).unwrap();
        }
        return;
    }
    use ivm::host::IVMHost;
    use ivm::mock_wsv::{MockWorldStateView, WsvHost, contract_state_path};
    let n: usize = mode.parse().unwrap();
    let authority = iroha_data_model::account::AccountId::new(keys.public_key().clone());
    let address = ADDRESS.parse().unwrap();
    let opened: Vec<_> = world
        .iter()
        .map(|(k, v)| (contract_state_path(&address, &k.parse().unwrap()).unwrap(), v.clone()))
        .collect();
    let mut last = 0;
    for _ in 0..n {
        let mut state = MockWorldStateView::new();
        for (path, value) in &opened {
            state.sc_set(path.as_ref(), value.clone()).unwrap();
        }
        let mut ledger = WsvHost::new_with_subject(state, authority.clone());
        ledger
            .bind_contract_runtime_context(authority.clone(), address.clone(), "run".into())
            .unwrap();
        ledger.begin_tx(&ivm::parallel::StateAccessSet::new()).unwrap();
        let mut vm = ivm::IVM::new(100);
        vm.set_host(ledger);
        vm.memory.set_heap_max_limit(256).unwrap();
        vm.memory.set_heap_limit(256).unwrap();
        vm.set_gas_limit(100_000);
        vm.load_program_for_profile(&image, IvmProfileId::BASELINE_ABI_V1)
            .unwrap();
        vm.select_entrypoint("run").unwrap();
        vm.run().unwrap();
        last = vm.remaining_gas();
    }
    println!("{last}");
}
