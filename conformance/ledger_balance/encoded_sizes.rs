//! Independently measure the query source and framed response of an Ed25519 global holding.
use iroha_data_model::{
    prelude::{AccountId, Asset, AssetDefinitionId, AssetId},
    query::{QueryResponse, SingularQueryOutputBox},
};
use std::io::{self, BufRead};
fn main() {
    let key = AccountId::new(
        "ed012059C8A4DA1EBB5380F74ABA51F502714652FDCCE9611FAFB9904E4A3C4D382774"
            .parse()
            .unwrap(),
    );
    let id = AssetDefinitionId::from_uuid_bytes([
        1, 2, 3, 4, 5, 6, 0x47, 8, 0x89, 10, 11, 12, 13, 14, 15, 16,
    ])
    .unwrap();
    for text in io::stdin().lock().lines() {
        let value: iroha_data_model::prelude::Quantity = text.unwrap().parse().unwrap();
        let out =
            SingularQueryOutputBox::Asset(Asset::new(AssetId::of(id.clone(), key.clone()), value));
        let mut bytes = vec![];
        norito::core::serialize_to_writer(&out, &mut bytes).unwrap();
        let reply = QueryResponse::Singular(out);
        println!(
            "{} {}",
            bytes.len(),
            norito::to_bytes(&reply).unwrap().len()
        );
    }
}
