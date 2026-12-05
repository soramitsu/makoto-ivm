# Baseline Int comparisons and scalar projections

The six comparisons at `0x01010a` through `0x01010f` read the canonical signed `IntValueV1` operands at r10 and r11, in that order. They compare the mathematical integers and replace r10 with zero or one. They preserve r11, including when both registers point to the same envelope. The input domain is −2⁵¹¹ through 2⁵¹¹−1. An operand may come from an indexed literal start, INPUT or allocated HEAP.

`INT_TO_I64` (`0x010102`) and `INT_TO_U64` (`0x010103`) decode r10 first. They then require zero in r11, r12 and r13 and accept a failure mode of zero or one in r14. A nonzero reserved register wins over an invalid failure mode. Successful conversion writes the exact 64-bit word to r10 and clears r11. For an out-of-range value, mode zero traps with `InexactConversion` (7). Mode one returns zero in r10 and 7 in r11 and completes as a recoverable failure. Pointer, register and gas faults preserve the input registers.

Each call debits 384 gas for entry after the instruction fee. Each operand then incurs the following debits in order.

| Phase | Gas | Checks following the debit |
| --- | ---: | --- |
| Pointer header | 7 | Provenance, known type, Int type ID, version 1 and the 108-byte frame limit. |
| Pointer envelope | Frame length | Reserve the bounded snapshot. |
| Payload hash | 32 + frame length | Verify the full guest extent and authenticate the entire frame against the supplied Iroha hash. |
| Norito decode | 4 × max(1, ceil(frame length / 8)) | Fixed-layout header, Int schema, exact length and CRC64. |
| Canonical validation | 4 × max(1, ceil(body length / 8)) | Exact body length and a minimal signed little-endian mantissa of up to 64 bytes. Zero has an empty mantissa. |

Arithmetic costs four gas per logical 64-bit magnitude limb. Comparisons use the greater operand count. Projections use the input count even if the eventual result is out of range. Zero occupies one limb. An unaffordable phase records its tag and leaves its own fee uncharged. The invocation's `staged` record retains the completed debits, any exhausted phase and the pointer or numeric fault tag. Missing caller-supplied backing is a local deferral. It preserves guest gas and registers so that a caller can supply the missing window and retry.

The executable differential uses `conformance/int_comparisons/compare.py` for standalone guest programs and `conformance/compare_contracts.py --int-comparisons` for signed contract entries. The standalone Rust oracle checks both observable registers, preservation of r12–r14, PC, cycles, remaining gas, completion, per-phase gas and unchanged resident memory. The signed harness checks the protected return, registers, memory and metering through the contract execution entry.
