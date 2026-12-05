//! Produce canonical witness records for all five outer query variants.
use iroha_data_model::query::{
    QueryItemKind, QueryOutput, QueryOutputBatchBox, QueryRequest, QueryResponse, SingularQueryBox,
    SingularQueryOutputBox,
    json_wrappers::{QueryRequestJson, QueryWithParamsJson, query_request_from_json},
    parameters::{ForwardCursor, QueryParams},
    prelude::FindParameters,
};
use ivm::schema_registry::{DefaultRegistry, SchemaRegistry};

fn record<T: norito::NoritoSerialize>(name: &str, record: &T) {
    let data = norito::encode_canonical(record).unwrap();
    let json = DefaultRegistry::new().decode_to_json(name, &data).unwrap();
    let text = String::from_utf8(json).unwrap();
    assert!(text.starts_with("{\"kind\":") && text.contains(",\"content\":"));
    println!(
        "{name}\t{text}\t{}",
        data.iter().map(|x| format!("{x:02x}")).collect::<String>()
    );
}

fn main() {
    record(
        "QueryRequest",
        &QueryRequest::Singular(SingularQueryBox::FindParameters(FindParameters)),
    );
    let start = QueryRequestJson::Start(QueryWithParamsJson {
        params: QueryParams::default(),
        item_kind: QueryItemKind::Domain,
        query_payload_b64: String::new(),
        predicate_b64: String::new(),
        selector_b64: String::new(),
    });
    record("QueryRequest", &query_request_from_json(start).unwrap());
    record(
        "QueryRequest",
        &QueryRequest::Continue(ForwardCursor {
            query: "opaque".to_owned(),
            cursor: 42.try_into().unwrap(),
            gas_budget: Some(123),
        }),
    );
    record(
        "QueryResponse",
        &QueryResponse::Singular(SingularQueryOutputBox::DomainIds(Vec::new())),
    );
    record(
        "QueryResponse",
        &QueryResponse::Iterable(QueryOutput::new(
            QueryOutputBatchBox::String(vec!["alpha".to_owned()]).into(),
            0,
            None,
        )),
    );
}
