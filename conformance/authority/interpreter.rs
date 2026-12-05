//! Run the same signed authority corpus through the reference interpreter.
use makoto_interp::{Interpreter, Limits};
use std::{error::Error, io, path::PathBuf};
fn main() -> Result<(), Box<dyn Error>> {
    let path = PathBuf::from(std::env::args_os().nth(1).ok_or("missing package")?);
    let checked = kamotsu::load(&path).map_err(|diagnostics| format!("{diagnostics:?}"))?;
    let vm = Interpreter::new(checked.program())?.with_limits(Limits {
        max_steps: 1_500_000_000,
        ..Limits::default()
    });
    let finished = vm.run_entry_with_io(&mut io::stdin(), &mut io::stdout())?;
    if finished.exit_status != Some(0) || !finished.run.contracts_ok() {
        return Err(format!("interpreter result {:?}", finished.run.outcome).into());
    }
    Ok(())
}
