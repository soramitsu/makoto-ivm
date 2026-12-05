# Protected root stack reservations

A signed baseline Unit entry carries its root stack reservation in the callable's `frame_bytes` field. Admission checks the exact four-byte little-endian encoding, 16-byte alignment and inclusive 4 MiB maximum. `contract_binding::select_root` publishes the size after it verifies the signed manifest, selected entry and original executable hash.

Root entry allocates the normal argument and result tables first. If the reservation exceeds the instance's configured stack, execution stops with `Stage::StackOutOfBounds` before installing the protected return link or charging the frame fee. Heap allocation, descriptor registers and gas already consumed by table setup remain observable.

On entry r31 is the original stack top and r1 contains the protected outer return PC. For a Unit result the bitmap fee is `frame_bytes / 8 + 1` gas. A single debit covers the frame and its result word. A failed debit preserves both registers and starts no guest instruction.

The straight-line runner accepts unchanged r31 and an owned result allocation. For nonzero frames it also protects r12 from guest reassignment, so stores through r12 remain confined to the result allocation. Stack-acquiring prologues, guest access to frame-local storage and nested calls require further execution support.

Run `conformance/compare_contracts.py --root-frames` for the zero-argument cases and `--arguments` for prepared Boolean arguments. The Rust reference uses the original callable verifier, frame descriptor and call-gas equations in `ivm_abi/src/call.rs`, `ivm/src/call_frame.rs`, `ivm/src/call_runtime.rs` and `ivm/src/call_gas.rs`.
