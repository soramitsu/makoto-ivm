# Iroha Virtual Machine in Makoto

This Kamotsu library implements instruction fetch, opcode gas prices and the public scalar component of the Iroha Virtual Machine. Its executable conformance suite compares the Makoto code with the Rust IVM in the Iroha checkout under test.

| Module | Behavior |
| --- | --- |
| `instruction_fetch` | Read a four-byte little-endian instruction inside an initialized code extent. Invalid alignment and bounds retain the original low 32 bits of the fault address. |
| `instruction_gas` | Return the opcode price for the selected baseline or C10 profile. Baseline vector prices scale with the supplied logical vector length. Unknown opcodes and zero-price opcodes have distinct results. |
| `public_scalar` | Decode the ordered source registers and apply all 31 operations of the C10 public scalar packet. Handles register aliases, r0, signed 14-bit immediates, wrapping arithmetic and high-word multiplication. A rejected word preserves the caller's register file. |

The execution host owns artifact admission, privacy tags, gas debiting, control flow, memory, syscalls and the authenticated profile selection. Call the scalar component only with admitted C10 instructions and public source values. Baseline scalar execution and complete contract execution are open work.

Place the independent packages in sibling directories using the [Kamotsu library catalog](https://github.com/soramitsu/makoto/pull/2). Run the package and Rust comparisons from this directory. Supply the actual Rust IVM rlib for the revision being compared.

```sh
kamotsu --package . fmt --check
kamotsu --package . test --native
python3 conformance/compare.py --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB"
```

The Rust reference exercises all primary opcode bytes for operand classification and gas, eight code extents with aligned, unaligned and large program counters, and execution of 372 small programs through the C10 engine. Each scalar program compares the original inputs and four observable registers after execution.
