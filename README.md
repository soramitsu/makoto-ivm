# Iroha Virtual Machine in Makoto

This Kamotsu library implements instruction fetch, opcode gas prices, public scalar C10 instructions and standalone scalar execution for baseline ABI v1 of the Iroha Virtual Machine. Its executable conformance suite compares the Makoto code with the Rust IVM in the Iroha checkout under test.

| Module | Behavior |
| --- | --- |
| `instruction_fetch` | Read a four-byte little-endian instruction inside an initialized code extent. Invalid alignment and bounds retain the original low 32 bits of the fault address. |
| `instruction_gas` | Return the opcode price for the selected baseline or C10 profile. Baseline vector prices scale with the supplied logical vector length. Unknown opcodes and zero-price opcodes have distinct results. |
| `public_scalar` | Decode the ordered source registers and apply all 31 operations of the C10 public scalar packet. Handles register aliases, r0, signed 14-bit immediates, wrapping arithmetic and high-word multiplication. A rejected word preserves the caller's register file. |
| `baseline_run` | Execute admitted standalone baseline scalar code using all 256 registers, its own gas and completed-cycle counters, branches, jumps and HALT. A caller can resume execution at a bounded time-slice boundary. |

`baseline_run` implements the 42 baseline integer arithmetic and comparison opcodes, six signed and unsigned conditional branches, `JAL`, `JR`, `JALR`, `JMP`, `GETGAS` and `HALT`. The baseline word uses 8-bit register indices and its own immediates. The runner shares decoded public arithmetic with the C10 module. It preserves the price and completed-cycle distinction for arithmetic faults, cycle limits and gas exhaustion.

The caller owns authenticated profile selection, artifact admission and the contract calling convention. The public standalone runner hands memory, vector and cryptographic instructions, `JALS`, and allowed host syscalls back to their execution owners before debiting them. It identifies unknown baseline syscalls using `ivm_abi::baseline_surface`. Private registers, ZK execution, contract child-call accounting and the complete baseline `abi.v1` host profile remain outside this library's qualified surface.

Place the independent packages in sibling directories using the [Kamotsu library catalog](https://github.com/soramitsu/makoto/pull/2). Run the package and Rust comparisons from this directory. Supply the actual Rust IVM rlib for the revision being compared.

```sh
kamotsu --package . fmt --check
kamotsu --package . test --native
python3 conformance/compare.py --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB"
python3 conformance/compare_baseline.py --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB"
```

The Rust reference exercises all primary opcode bytes for operand classification and gas, eight code extents with aligned, unaligned and large program counters, and execution of 372 small programs through the C10 engine. Each scalar program compares the original inputs and four observable registers after execution.

The baseline suite runs 582 independently generated programs against the Rust baseline engine and both Makoto backends. Each case checks the stop reason, byte PC, unspent gas, completed cycles and six registers. Cases exercise arithmetic on boundary values, overlapping source and destination registers, high register numbers, backward loops, indirect jump alignment, arithmetic faults, step and gas exhaustion, and a program without a terminating HALT.
