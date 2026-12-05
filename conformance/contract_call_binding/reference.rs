//! Compare the stock canonical callee binding decoder and its unforgeable artifact hash.
use iroha_crypto::Hash;
use ivm_abi::contract_call::ContractCallBindingV1;
use std::io::{self, Write};
fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut count = 0;
    let mut emit = |bytes: &[u8]| -> io::Result<()> {
        let result = ContractCallBindingV1::from_bytes(bytes).ok();
        out.write_all(&(bytes.len() as u16).to_le_bytes())?;
        out.write_all(bytes)?;
        out.write_all(&[u8::from(result.is_some())])?;
        if let Some(binding) = result {
            out.write_all(binding.code_hash.as_ref())?;
            out.write_all(&binding.entrypoint.to_le_bytes())?;
        }
        count += 1;
        Ok(())
    };
    for (tag, ordinal) in [(0u8, 0), (1, 1), (127, 255), (128, 65536), (255, u32::MAX)] {
        let value = ContractCallBindingV1 { code_hash: Hash::new([tag;32]), entrypoint: ordinal };
        let bytes = value.to_bytes().unwrap();
        emit(&bytes)?;
        for end in 0..bytes.len() { emit(&bytes[..end])?; }
        for i in 0..bytes.len() {
            let mut damaged = bytes.clone();
            damaged[i] ^= 1;
            emit(&damaged)?;
        }
        for pos in [40, 42, 72, 73, 74] {
            let mut reframed = bytes.clone();
            reframed[pos] ^= 1;
            let crc = norito::core::crc64_fallback(&reframed[40..]);
            reframed[31..39].copy_from_slice(&crc.to_le_bytes());
            emit(&reframed)?;
        }
        for size in [1, 128 - bytes.len(), 129 - bytes.len()] {
            let mut extended = bytes.clone();
            extended.resize(bytes.len()+size, 0);
            emit(&extended)?;
        }
    }
    out.write_all(&u16::MAX.to_le_bytes())?;
    eprintln!("{count}");
    Ok(())
}
