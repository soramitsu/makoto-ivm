//! Resolve public inputs through the stock ledger CoreHost parameter API.
use iroha_core::smartcontracts::ivm::host::CoreHost;
use iroha_data_model::{
    account::AccountId,
    parameter::{CustomParameter, Parameter, Parameters, system::ivm_metadata},
    prelude::Json,
};
use ivm::pointer_abi::{PointerType, encode_tlv};
use std::sync::Arc;

pub(super) fn configured(mode: u64) -> CoreHost {
    let key = "ed012059C8A4DA1EBB5380F74ABA51F502714652FDCCE9611FAFB9904E4A3C4D382774"
        .parse()
        .unwrap();
    let authority = AccountId::new(key);
    let mut host = if mode == 2 {
        CoreHost::with_accounts_and_args(
            authority.clone(),
            Arc::new(vec![authority]),
            r#"{"count":"7"}"#.parse().unwrap(),
        )
    } else {
        CoreHost::new(authority)
    };
    let blob = encode_tlv(PointerType::Blob, b"hello").unwrap();
    let hex = blob.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut records = Vec::new();
    for (name, base, unit) in [
        ("alpha", 7, 3),
        ("costly", u64::MAX, 2),
        ("free", 0, 0),
        ("trigger_event_json", 16, 1),
    ] {
        records.push(format!(r#"{{"gas_base":{base},"gas_per_byte":{unit},"name":"{name}","tlv_hex":"{hex}","type_id":6}}"#));
    }
    records.push(r#"{"name":"broken","tlv_hex":"00","type_id":6}"#.to_string());
    let registry: Json = format!("[{}]", records.join(",")).parse().unwrap();
    let custom = CustomParameter::new(ivm_metadata::public_inputs_id(), registry);
    let mut params = Parameters::default();
    params.set_parameter(Parameter::Custom(custom));
    host.set_public_inputs_from_parameters(&params);
    host
}

