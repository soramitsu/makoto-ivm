# Public baseline register-vector conformance

The Rust oracle loads each complete program through the ordinary baseline IVM and
records its stop, invalid-length detail, byte PC, cycles, remaining gas, current
vector length and every scalar register. The Makoto driver starts from the same
seeded registers, loads the original image through `baseline_run::run_image`,
executes one instruction, then resumes the same invocation to check vector state
across a time slice.

The 211 programs cover the six vector ALU instructions, SETVL, both PAR markers
and AES encryption and decryption rounds. Cases exercise full and partial groups
across widths 1 through 64, paired 32-bit halves for VADD64, masked rotations,
source/destination aliasing, AES register pairs at either end of the file,
ignored writes to register zero, and fault priority at gas and cycle limits.
All tests use public execution.

```sh
python3 conformance/vector/compare.py --kamotsu /path/to/kamotsu \
  --ivm-rlib /path/to/libivm-HASH.rlib --rustc /path/to/matching/rustc
```
