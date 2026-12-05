use iroha_data_model::smart_contract::ContractAddress;
use ivm::mock_wsv::contract_state_path;
use std::io::{self, Read, Write};

fn main() {
    let mut packet = Vec::new();
    io::stdin().read_to_end(&mut packet).unwrap();
    let mut rows = packet.as_slice();
    let mut out = io::BufWriter::new(io::stdout().lock());
    while !rows.is_empty() {
        let length = u32::from_le_bytes(rows[..4].try_into().unwrap()) as usize;
        let addr: ContractAddress = std::str::from_utf8(&rows[4..64]).unwrap().parse().unwrap();
        let text = &rows[64..64 + length];
        let key = std::str::from_utf8(text)
            .ok()
            .and_then(|s| s.parse().ok())
            .and_then(|path| contract_state_path(&addr, &path).ok());
        let encoded = key.as_ref().map_or("", |key| key.as_ref()).as_bytes();
        out.write_all(&(encoded.len() as u32).to_le_bytes())
            .unwrap();
        out.write_all(encoded).unwrap();
        rows = &rows[64 + length..];
    }
}
