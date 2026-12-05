//! Execute baseline bytecode against Iroha's production CoreHost without applying State.
use iroha_core::smartcontracts::ivm::host::{CoreHost, HostOutputLimits};
use iroha_data_model::{
    account::AccountId,
    isi::SetParameter,
    parameter::{Parameter, SmartContractParameter},
};
use ivm::{IVM, IvmProfileId, ProgramMetadata, VMError, VmTrap, error::HostOutputResource};
use std::io::{self, Write};

fn sample(op: u64, calls: u64, depth: u64, gas: u64, items: u64, bytes: u64) -> [u64; 20] {
    let key = "ed012059C8A4DA1EBB5380F74ABA51F502714652FDCCE9611FAFB9904E4A3C4D382774"
        .parse()
        .unwrap();
    let mut host = CoreHost::new(AccountId::new(key));
    host.restrict_output_limits(HostOutputLimits::new(items, bytes));
    let profile = IvmProfileId::BASELINE_ABI_V1;
    let mut image = ProgramMetadata::default().encode_for_profile(profile, 0);
    let instruction =
        ((op as u32) << 24) | ivm::syscalls::SYSCALL_SET_SMARTCONTRACT_EXECUTION_DEPTH;
    for _ in 0..calls {
        image.extend(instruction.to_le_bytes());
    }
    image.extend(0x4900_0000_u32.to_le_bytes());
    let mut vm = IVM::new(100);
    vm.load_program_for_profile(&image, profile).unwrap();
    vm.set_register(10, depth);
    vm.set_register(11, 0x1234);
    vm.set_gas_limit(gas);
    let (stop, attempted, limit) = match vm.run_with_host(&mut host) {
        Ok(()) => (0, 0, 0),
        Err(VMError::Trap(VmTrap::OutOfGas)) => (1, 0, 0),
        Err(VMError::Trap(VmTrap::HostOutputBudgetExceeded {
            resource,
            attempted,
            limit,
        })) => {
            let tag = match resource {
                HostOutputResource::Items => 2,
                HostOutputResource::Bytes => 3,
            };
            (tag, attempted, limit)
        }
        other => panic!("unmapped depth syscall outcome {other:?}"),
    };
    let retained = (host.retained_output_items(), host.retained_output_bytes());
    let records = host.drain_instructions().unwrap();
    let mut depths = [0; 2];
    for (i, record) in records.iter().enumerate() {
        let set = record
            .as_any()
            .downcast_ref::<SetParameter>()
            .expect("expected SetParameter");
        let Parameter::SmartContract(SmartContractParameter::ExecutionDepth(depth)) = set.inner()
        else {
            panic!("wrong parameter in drained record: {set:?}");
        };
        depths[i] = u64::from(*depth);
    }
    [
        op,
        calls,
        depth,
        gas,
        items,
        bytes,
        stop,
        attempted,
        limit,
        vm.pc(),
        vm.remaining_gas(),
        vm.get_cycle_count(),
        vm.register(10),
        vm.register(11),
        retained.0,
        retained.1,
        records.len() as u64,
        depths[0],
        depths[1],
        u64::from(stop == 0),
    ]
}

fn main() -> io::Result<()> {
    const FUNDED: u64 = 100_000;
    let empty = sample(0x60, 0, 1, FUNDED, 10, 10_000);
    let single = sample(0x60, 1, 1, FUNDED, 10, 10_000);
    let zero = sample(0x60, 1, 0, FUNDED, 10, 10_000);
    assert_eq!(single[6], 0);
    assert_eq!(single[14], 1);
    let halt = FUNDED - empty[10];
    let call = empty[10] - single[10];
    let noop = empty[10] - zero[10];
    let item_bytes = single[15];
    eprintln!(
        "Rust metering: HALT {halt}, SCALL plus nonzero depth host {call}, SCALL plus zero depth host {noop}, retained bytes per record {item_bytes}"
    );
    let mut out = io::stdout().lock();
    let mut count = 0;
    let mut emit = |op, calls, depth, gas, cap_items, cap_bytes| -> io::Result<()> {
        let row = sample(op, calls, depth, gas, cap_items, cap_bytes);
        for word in row {
            out.write_all(&word.to_le_bytes())?;
        }
        count += 1;
        Ok(())
    };
    for op in [0x60, 0x62] {
        for gas in [0, halt + 1] {
            emit(op, 0, 5, gas, 0, 0)?;
        }
        for depth in [0, 1, 254, 255, 256, u64::MAX] {
            let step = if depth == 0 { noop } else { call };
            for calls in [1, 2] {
                let needed = calls * step;
                for gas in [0, 4, 5, needed - 1, needed, needed + halt + 1, FUNDED] {
                    emit(op, calls, depth, gas, 2, 2 * item_bytes)?;
                }
            }
        }
        for (items, bytes) in [
            (0, 0),
            (0, item_bytes),
            (1, 0),
            (1, item_bytes - 1),
            (1, item_bytes),
            (1, 2 * item_bytes),
            (2, item_bytes + 1),
            (2, 2 * item_bytes - 1),
            (2, 2 * item_bytes),
        ] {
            for calls in [1, 2] {
                for depth in [0, 256] {
                    emit(op, calls, depth, FUNDED, items, bytes)?;
                }
            }
        }
        emit(op, 1, 1, call - 1, 0, 0)?;
        emit(op, 2, 1, 2 * call - 1, 1, item_bytes)?;
    }
    eprintln!("{count} Rust CoreHost depth cases");
    Ok(())
}
