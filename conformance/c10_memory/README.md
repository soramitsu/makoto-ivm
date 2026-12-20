# C10 public word memory

The test-only Rust adapter runs 93 ordinary C10 ABI V1 programs through
`IVM::run` at `a1fce15b3107a013076970f0cba0b91b6e4fe681`. There are 35
successful executions and 58 traps. The checked Makoto driver compares
all 32 registers, PC, gas, cycle count, stack top, output cursor, ten
post-execution memory probes, and the trap class and address.

The cases cover code and input permissions, heap and stack boundaries,
output gaps and overwrites, aliasing, r0, signed displacement limits,
address wraparound, misalignment, and gas exhaustion before a fault or
after a valid store. The driver supplies the scalar instruction loop and
charges instruction_gas prices. This suite does not exercise contracts,
call frames, private memory tags or host calls.

Run from the library checkout with the node toolchain and BLST prefix
configured. Replay requires only the checked-in compressed observations.

```sh
python3 conformance/c10_memory/check.py --kamotsu "$KAMOTSU"
```

To regenerate the observations in memory and compare both implementations
and the stored fixture, pass the Rust library from the pinned build. Use the
same rustc version that produced the rlib.

```sh
RUSTUP_TOOLCHAIN=1.99.1 python3 conformance/c10_memory/check.py \
    --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB"
```

Add `--write-fixture` to persist a regenerated stream after the pinned
SHA-256 and all Makoto comparisons pass.
