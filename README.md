# Iroha Virtual Machine in Makoto

The baseline AESENC and AESDEC opcodes call the independent [Makoto AES library](https://github.com/soramitsu/makoto-aes). AESDEC undoes the forward round with its original key.

This Kamotsu library implements instruction fetch, opcode gas prices, standalone C10 and baseline ABI v1 execution, and signed C10 Unit, Boolean and Int calls of the Iroha Virtual Machine. Its executable conformance suite compares the Makoto code with the Rust IVM in the Iroha checkout under test.

| Module | Behavior |
| --- | --- |
| `instruction_fetch` | Read a four-byte little-endian instruction inside an initialized code extent. Invalid alignment and bounds retain the original low 32 bits of the fault address. |
| `instruction_gas` | Return the opcode price for the selected baseline or C10 profile. Baseline vector prices scale with the supplied logical vector length. Unknown opcodes and zero-price opcodes have distinct results. |
| `public_scalar` | Decode the ordered source registers and apply all 31 operations of the C10 public scalar packet. Handles register aliases, r0, signed 14-bit immediates, wrapping arithmetic and high-word multiplication. A rejected word preserves the caller's register file. |
| `c10_run` | Admit complete public images, execute 32-register programs in resumable slices and enforce single-frame return integrity for signed public Unit, Boolean and Int entries. |
| `c10_memory` | Derive the stack top and apply the C10 register and displacement rules for aligned LOAD64 and STORE64. |
| `c10_default` | Dispatch standalone host calls alongside the shared numeric, codec and memory services. Track transfer batches and in-memory carrier values, meter requests and write Merkle paths. |
| `c10_summary` | Encode the public execution summary and compute register and memory roots and paths from the pre-call state. |
| `baseline_run` | Execute admitted standalone baseline scalar code using all 256 registers, its own gas and completed-cycle counters, branches, jumps and HALT. A caller can resume execution at a bounded time-slice boundary. |
| `baseline_image` | Validate the original standalone baseline header and indexed literal directory, then resolve exact pointer starts and integer bits. |
| `baseline_host` | Run standalone default-host `ALLOC`, `GROW_HEAP`, `TLV_LEN`, `INPUT_PUBLISH_TLV` and `COMMIT_OUTPUT` as ordinary baseline host instructions. Verify public signatures using the three stock schemes. |
| `baseline_memory` | Execute 64-bit and vector-mode 128-bit scalar loads and stores with aligned little-endian operands. The guest has read-only code and input, bounded heap and stack, and a readable append-only output region. |

`baseline_run` implements the 42 baseline integer arithmetic and comparison opcodes, six signed and unsigned conditional branches, `JAL`, `JR`, `JALR`, `JMP`, `GETGAS` and `HALT`. The baseline word uses 8-bit register indices and its own immediates. The runner shares decoded public arithmetic with the C10 module. It preserves the price and completed-cycle distinction for arithmetic faults, cycle limits and gas exhaustion.

The caller selects the authenticated profile. The protected public Unit entry below owns its limited calling convention.

Use `baseline_run::start_with_memory` and `run_with_memory` to initialize the stack-top register and execute guest memory instructions. The construction gas selects the stock stack size. `baseline_memory::layout` maps the entire heap, input, output and stack into caller-owned bytes. `windowed_layout` supports a retained image with selected resident ranges. A missing local window returns `BackingUnavailable` with the PC, gas, cycles and output cursor intact so a caller can supply the bytes and resume. Guest permission and alignment faults charge the stock instruction price.

`baseline_run::run_with_host` accepts the executable words of a separately admitted public standalone image without a literal section. It checks all static syscall numbers against the generic-program policy, including words after a HALT. Each supported `SCALL` and extended `SYSTEM` pays its instruction price and reserves the default host's fee. `ALLOC` and `GROW_HEAP` enforce the instance ceiling. Typed data must originate in INPUT or the allocated part of HEAP. `TLV_LEN` authenticates the entire pointer envelope. `INPUT_PUBLISH_TLV` preserves an already owned pointer after authentication. `COMMIT_OUTPUT` copies the complete append prefix into a separate host buffer. An unaffordable commit preserves the previous publication. These are standalone host outputs. Durable contract State and ledger transaction publication require the contract executor.

`baseline_run::run_image` accepts the complete original public standalone baseline image. The guest PC begins after its validated literal section. `LDLIT` exposes an exact authenticated pointer-envelope start and `LDI64` returns scalar bits. The generic loader checks syscall admission before matching indexed opcode kinds, including unreachable words. `LOAD64` can read the guest code and literal region. `INPUT_PUBLISH_TLV` copies an indexed literal to the next aligned INPUT allocation, spilling to an owned HEAP allocation when INPUT is full. `TLV_LEN` authenticates the exact envelope start. Supply the same immutable image on each time slice. A mutable invocation's preallocated INPUT prefix is recorded by `baseline_host::reserve_input`. Standalone execution accepts public scalar and vector mode. The original vector length and SETVL changes determine opcode prices and register layout. The deployed-contract entry uses the signed manifest API below.


The public scalar-only entry point continues handing off memory words. The full-image API executes indexed literals and the public vector and cryptographic instructions listed below. Standalone `JALS` writes the return address to r1 and branches by its signed 24-bit word displacement. The deployed contract executor requires validated child frames for this operation. The runner identifies unknown baseline syscalls using `ivm_abi::baseline_surface`. Private registers, ZK execution, nested contract call frames, child-call accounting and the complete baseline `abi.v1` host profile remain outside this library's qualified surface.

Place the independent packages in sibling directories using the [Kamotsu library catalog](https://github.com/soramitsu/makoto/pull/2). Run the package and Rust comparisons from this directory. Supply the actual Rust IVM rlib for the revision being compared and use the Rust toolchain that built it.

```sh
kamotsu --package . fmt --check
kamotsu --package . test --native
python3 conformance/compare.py --kamotsu "$KAMOTSU"
python3 conformance/compare.py --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB" --write-fixture
```

The first comparison replays the 2,740 C10 cases pinned to Rust `a1fce15b3107a013076970f0cba0b91b6e4fe681`. The second regenerates the stream from a matching `ivm` build. Omit `--write-fixture` to compare the regenerated bytes with the checked-in corpus. Each price is checked against the ordinary, lifecycle and generic carrier profiles.

The archived baseline suite needs a Rust build with the historical baseline engine. For those comparisons set `IVM_RLIB` to its library.

```sh
python3 conformance/compare.py --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB" --legacy-baseline
python3 conformance/compare_baseline.py --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB"
python3 conformance/compare_baseline.py --memory --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB"
python3 conformance/compare_baseline.py --host --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB"
```

The Rust reference exercises all primary opcode bytes for operand classification and gas, eight code extents with aligned, unaligned and large program counters, and execution of 372 small programs through the C10 engine. Each scalar program compares the original inputs and four observable registers after execution.

The baseline suite runs 582 independently generated programs against the Rust baseline engine and both Makoto backends. Each case checks the stop reason, byte PC, unspent gas, completed cycles and six registers. Cases exercise arithmetic on boundary values, overlapping source and destination registers, high register numbers, backward loops, indirect jump alignment, arithmetic faults, step and gas exhaustion, and a program without a terminating HALT.

The memory corpus runs 218 admitted programs through the stock Rust baseline. It compares the stop reason, exact fault address, PC, gas, cycles, seven registers, output cursor and eleven memory reads. Cases cover signed offset wrap, writable and read-only region ends, output holes and rewinds, gas and cycle faults, register overlap, vector mode and the 4 MiB stack ceiling. Checked-native Makoto runs the corpus with both fully resident and windowed memory. The reference interpreter runs the same programs with the same initial contents in resident windows.

The host comparison uses Rust's baseline program loader and the installed `DefaultHost`. It records admission, execution, registers, PC, gas, cycles, allocation cursor, active heap limit, and each byte in the guest and independently committed host outputs. Cases include the full 32 KiB output, successive successful and failed commits, inaccessible and digest-invalid pointers, and denied static calls after HALT.

Standalone `EXIT` preserves the status word in r10 and halts. `ABORT` halts with `AssertionFailed`. For both the 8-bit SCALL and the 24-bit SYSTEM encodings, each call costs five instruction gas plus sixteen host gas. On success the PC advances four bytes, one cycle retires, and the next instruction stays unexecuted. An unfunded host charge leaves the PC and cycle count at the call with only the instruction gas debited.

The literal differential passes original full images through Rust's generic baseline loader and default host. It compares admission, indexed registers, PC, fuel, cycles, allocation cursors and every resident INPUT and HEAP byte after running the same image in Makoto. Cases include an empty blob, an opaque nominal payload, unreachable invalid references, conflicting admission errors, the exact 65,536-byte INPUT capacity, the first oversized envelope and a rejected HEAP spill. The interpreter accepts caller-owned slices through its normal function API, including the full-capacity cases.

```sh
python3 conformance/compare_literals.py --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB" \
  --compiler-deps "$MAKOTO_RELEASE_DEPS"
```

The signature differential executes original Rust programs using the stock `VERIFY_SIGNATURE` syscall (`0xfc`). It compares Ed25519, compressed secp256k1 and ML-DSA-65 on original, changed and malformed inputs from literal, INPUT and HEAP storage. Makoto reads the complete message in place. It validates all three Blob headers before reserving the stock fee of 64 plus the message, signature and public key lengths. A digest mismatch in writable guest memory consumes the reservation. Add `--signatures` to the literal comparison command above to run these 207 cases.

The public baseline also executes the `ED25519VERIFY`, `ECDSAVERIFY` and `DILITHIUMVERIFY` instructions. They read the public key from the destination register, and the message and signature from the two source registers. Each instruction charges its fixed opcode price. Three structurally valid version-one operands add their payload lengths, including repeated addresses. A malformed operand or a failed signature yields zero in the destination register. Run the direct-instruction corpus with `--signature-opcodes`.

## C10 execution

`c10_run::load` accepts the current ABI V1 or GenericCarrier profile from trusted context. `start` binds the gas, stack and trace limit. Use the original immutable image and the same zero-initialized backing and publication buffers across all slices of `run`. A terminal trap remains terminal. A local workspace refusal leaves the instruction unretired. A public trace bound covers the padded cycle count and does not provide private-input handling or proof generation.

`public_call` authenticates the manifest against a trusted signer and registered code hash. The typed entry points are `unit`, `boolean` and `integer`. Public Unit, Boolean and Int entries can take one to sixteen parameters in any mix of Boolean and Int. Unit and Boolean entries may also take no arguments. Each parameterized call needs the complete signed argument record. `prepare` checks schema, arity, atom types, canonical bytes and the preparation gas bound before execution.

The VM allocates a read-only table of little-endian argument words followed by a write-only result word. A Boolean occupies one word. Each Int word points to a separate authenticated TLV in INPUT. The VM aligns each allocation to eight bytes and charges pointer validation in declaration order, including when two values are equal. The root frame may read a stack word only after initializing it. A return must restore the original stack pointer, link target, result pointer and count. Read `returned_unit`, `returned_bool` or `returned_int` after termination. The last returns the guest pointer and all eight sign-extended limbs. A branch to HALT cannot manufacture a result.

Protected C10 calls admit one public entry without nested calls. A stateless Unit result accepts the same argument table as Bool and Int. Bind optional review metadata to the signed coordinates returned by `argument_schema` and to the actual record before execution. A nonzero Unit result produces DecodeError at the protected return. The standalone signed worker has no ledger access. A deployed Unit entry can use an address-scoped Int, Decimal, Quantity, Bool, String, Bytes, Name or Unit record. Bind the tag returned by `state_tag` with `baseline_host::bind_record`, including for absent values. Recover the final record with `baseline_host::write_record`. The typed Int and Decimal writers exercise all numeric calls from 0x10100 through 0x1011a and 0x10120 through 0x10130. Use `deployed_call` and `state_slot` to locate the logical key and authenticate its physical World row. An unbound row defers execution. A reader needs the payload length for a present row. `STATE_HAS` sets r10 to the presence bit. `STATE_LEN` sets r10 to the length and r11 to the presence bit.

A deployed Unit writer with one Boolean slot can receive up to sixteen Bool or Int arguments. In Rust `ledger-cross-owners-typed` the first writer receives (true, −2) and the second receives (2¹²⁸, true). Each call gets its own read-only argument table and aligned INPUT prefix. Prepare a fresh copy of the admitted executable with the invocation’s signed record and gas budget. The Rust `block-argument-write` guest at `21e0223ace` reads the record, opens the slot, stages its new value and returns a nonzero Unit word for a rejected approval. The first absent-slot call costs 483 gas. Reopening its 88-byte frame costs 571, including when the invalid return at byte 56 requires the caller to discard the write.

Use `c10_run::bind_current_context` on each fresh deployed writer once its address and State openings are bound. Supply the verified block height and the signed transaction creation time. For ordinary calls both `CURRENT_TIME_MS` and `SYSVAR_BLOCK_TIME_MS` return the latter. The two authority calls expose the signer. The contract subject uses the protocol commitment of the active address. Each returns a fresh AccountId pointer wrapping a 98-byte canonical frame. The address and selected entrypoint return Blob pointers. Protected code that references any of these services defers without its authenticated context. See Iroha `2426856b92`, `block-clock` and `block-identity`.

If `needs_balance` is set, call `bind_current_balance` after binding the caller. Supply the signer's authenticated Global fee holding. Use `add_current_balance` for up to two other Global definitions held by the signer. Supply `None` only for proven absence. Each invocation sees effects applied by earlier calls in its batch and fees retained from earlier signatures. Its own queued operations and the fee for the current signature are still pending. The Rust `ledger-cross-owners-balance-business` batch reads 1,000 in the first invocation and 1,004 in the next.

Each invocation can also read up to three distinct Global definitions per foreign account, for up to 128 accounts. The ledger owner proves the signer's read access and supplies each authenticated holding with `bind_foreign_balance`. Use `deny_current_balance` for each proven refusal. The first binding on each account fixes its decision until the invocation ends or the primary binding changes. A signer can have access to one recipient and be denied access to another in the same invocation. Both paths preserve the signer returned by `GET_AUTHORITY`. A valid pair without an authenticated decision defers execution.

The VM validates both typed operands and preflights one query item before charging the full reservation for a denial. The present holding in Iroha `ca0cf479d4` costs 1,670 host gas. Iroha `c1ae1d6d06` checks both sides of the 1,000 gas minimum and the one-item reservation, plus one gas short of the final charge.

For two to sixteen current scalar declarations or a Boolean-key map, `state_group` identifies the signed directory. Set the contract address and use `baseline_host::bind_current_states` with the complete verified opening in physical path order. One output budget covers the entire group. A failure after the first mutation restores every original. The typed rejection guests also exercise Quantity conversion from Int, Quantity subtraction and the distinction between InvalidAddress and WrongType.

When `writes_state` is true for a single key, bind the original KRV1 record or authenticated absence and both output limits. The invocation can use `STATE_GET`, `STATE_SET`, `STATE_DEL` and `STATE_COUNT`. Bind the complete authenticated text prefix with `baseline_host::bind_scalar_prefix` before enumeration. COUNT charges for every examined position, including lexical neighbours and staged deletions. It counts the exact live key and live slash descendants. Reads see staged changes across slices. Replacing a pending write at the same physical path replaces its output reservation. Publish the closing record only after success. A fault rolls back the entire invocation, including any earlier deletion, and retains the gas already charged. `state_fault_at` reports the executable offset for a state fault. Use `state_failure` to distinguish a malformed record or result from a missing protected result. A missing result maps to the executor admission error for a protected control-flow violation. ABORT reports the successor offset. Division by zero retains numeric tag 3. A signed cycle limit can stop a public trace before the next instruction.

Signed programs with Int arguments or results can publish an input TLV, compare signed values and invoke checked Int negation, addition, subtraction, multiplication, division and remainder. Use `numeric_at` for the faulting executable offset and `machine.host.staged.fault_tag` for the original numeric discriminant. A recovered status continues execution. The following services apply to standalone programs.

### C10 default host

The loader checks the selected profile before dispatch. ABI V1 shares allocation, TLV transport, output publication, numeric, JSON, digest and signature services with the baseline implementation. C10 applies its own dispatch rules. For example, the standalone host can check the typed inputs of an account or NFT operation and accept a transfer batch with at least one entry. These calls leave the ledger unchanged. Ledger-backed queries and writes require a separate host with authenticated State.

A funded `SCALL` costs five gas before the host quote. A failed quote adds no charge. Calls that reserve the available balance can consume that reservation on a guest fault. An unbound service can trap with `Failure::NotImplemented` after its quote. Inspect `machine.host.fault` on `Stop::HostFault`.

A local `Stop::Unavailable` leaves PC, gas and cycles at the call. For example, `JSON_GET_NFT_ID` defers DNS labels requiring IDNA. The standalone host also defers compressed SM2 points, potentially valid proof archives, AXT descriptor installation and general typed State schemas.

C10 `VALUE_ENCODE` reads an AccountId as a 98-byte fixed Norito frame. Its 50-byte commitment can identify a single key, a multisignature policy or a protocol account. The canonical return record retains the complete pointer envelope. A retired embedded controller fails decoding after the leaf charge. `VALUE_TO_STRING` rejects the AccountId schema before table traversal.

### In-memory generic carrier

`C10GenericCarrier` admits `ALLOC`, `INPUT_PUBLISH_TLV`, `STATE_GET`, `STATE_SET` and `STATE_DEL`. Each invocation starts with an empty map and retains up to 16 live canonical StatePaths across slices. Keys and values use authenticated `NoritoBytes` envelopes. A set borrows both from immutable literals or INPUT. A set backed by writable HEAP or a seventeenth live key returns `Stop::Unavailable`. A read returns zero for a missing path or publishes a fresh envelope for the saved bytes. Deletion frees the slot. This map has no durable storage or ledger authority.

### Public summary and Merkle paths

For an untraced public program, `EXECUTION_SUMMARY` (`0xf4`) returns a pointer in r10 to a 506-byte `NoritoBytes` envelope containing the 467-byte compact Norito v1 summary. It records completed cycles and gas after the five-gas debit, before charging the 595-gas service or publishing the result. Publication uses the next eight-byte-aligned INPUT slot or spills to HEAP. The summary binds the complete artifact, the 32 public registers, logical memory, the full OUTPUT region and the empty trace logs. Memory includes the loaded code and literals, HEAP, INPUT, OUTPUT, zero-filled gaps and the stack up to the gas-derived limit. Proof generation and summaries with tracing enabled remain outside this path.

`GET_MERKLE_PATH` and `GET_MERKLE_COMPACT` select a 32-byte memory chunk by address. `GET_REGISTER_MERKLE_COMPACT` selects a register. Each uses the state before the call writes any bytes. Siblings run from leaf to root. A missing sibling occupies 32 zero bytes. A compact depth cap of zero requests the full path. A shorter cap also limits the optional root to the selected subtree. Each write obeys ordinary memory permissions and OUTPUT append rules.

From the node checkout, run `python3 -B tools/c10/compare.py --peer "$peer"` with the checked peer, then repeat with `--values` and `--host` separately. The suites compare admission, status, PC, gas, cycles and all registers against Rust `a1fce15b31`. Guest loads also check returned bytes. Regenerating the host fixture checks syscall coverage against both Rust profile inventories. A rejected operand exercises that refusal only. See `tools/c10/README.md` for regeneration and signed entry comparisons.

## Signed public contract execution

`contract_run::run` authenticates the complete baseline artifact, manifest and public selector against the registered artifact hash and admitted Ed25519 signer. It supports one public, zero-argument Kotoage entry with a Unit result and complete empty access hints. The caller supplies fresh VM memory, the authenticated registration and signer identity. The runner loads indexed literals, allocates the protected result word, meters root entry, executes straight-line public instructions, tracks initialization by the actual store address, checks the return table and installs the protected outer return PC.

Signed entries can call `ALLOC`, `GROW_HEAP`, `TLV_LEN`, `INPUT_PUBLISH_TLV`, `VERIFY_SIGNATURE` and the stock SM3, SHA-256, SHA3-256, BLAKE2b-256, Keccak-256 and Iroha hash syscalls. The entry can also execute the three direct single-signature instructions. Each digest returns the stock allocated Blob envelope. The byte-value syscalls compare authenticated typed pointers (`TLV_EQ`), validate strict UTF-8 (`UTF8_VALIDATE`), concatenate two bounded Blobs (`BLOB_CONCAT`) and publish a fresh NoritoBytes carrier (`NORMALIZE_NORITO_BYTES`). Their comparisons include null pointers, duplicate pointers, indexed literals and writable VM allocations. Failed calls preserve allocations and distinguish the stock fixed fee from the reserve-all gas policy. The signed guest corpus includes 100 byte-value cases checked against the stock Rust IVM. The admission check rejects `COMMIT_OUTPUT` because this entry declares a complete empty access set and that syscall has dynamic access. A contract requiring a ledger host such as `VERIFY_PROOF` returns `RequiresHost` before root execution. Other signatures, control flow, result types and authority-dependent operations need their own execution support.

Compare the original stock `contract_execution_header_binding` contract and the newly signed variants, including gas boundaries, root return errors and changed credentials.

```sh
python3 conformance/compare_contracts.py --iroha "$IROHA" --ivm-rlib "$IVM_RLIB" --kamotsu "$KAMOTSU"
```

Pass `--compiler-deps` and `--compiler-rustc` to compare the same originals in the reference interpreter.

## Pointer transport and Name decoding

Both original baseline images and signed public entries support three additional calls.

* `NAME_DECODE` follows the ledger CoreHost. It validates a complete canonical Name in a NoritoBytes carrier, publishes a typed Name and refunds unused output gas. A null input returns null after the normal reservation.
* `POINTER_TO_NORITO` preserves the complete authenticated envelope, including its type and digest, in a new NoritoBytes value.
* `POINTER_FROM_NORITO` checks the inner envelope and the full unsigned selector. Zero is a wildcard. Other selectors must identify a registered type, even for a null pointer. Int, Decimal and Quantity reject null and require their exact canonical numeric domains. The specific numeric pointer fault remains available in `host.codec_fault_tag` separately from any earlier staged arithmetic receipt.

Use a Rust build including the selector fix in `7de12884f2`. Earlier Rust builds accepted unknown or over-wide selectors for null. The generic comparison exercises 584 cases against CoreHost and checks the transport pair against DefaultHost too. The signed comparison covers 110 executions, including reservation boundaries and rejected inputs.

```sh
python3 conformance/int_operands/codecs.py --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB"
python3 conformance/compare_contracts.py --pointer-codecs --kamotsu "$KAMOTSU" --iroha "$IROHA" --ivm-rlib "$IVM_RLIB"
python3 conformance/prove_pointer_transport.py --kamotsu "$KAMOTSU"
```

The proof command checks the production `pointer_transport` module in isolation. Lean and Saniwa discharge 94 obligations covering the selector predicates, bounds, termination, exact output bytes and preservation outside the destination for literal and overlapping copies. The copy theorems assume the caller supplied valid ranges. The execution comparisons exercise authentication, reservation and publication at the call sites.

For the deployed check, generate the Rust `makoto_certified_world_execution` example with `--contract-pointer-state` (introduced in `921789cbf4`) and run the node's `tools/check_contract_state.py` against the result. The guest constructs the ledger read path solely from the decoded and transported Name. The successor with insufficient gas stops at Name decoding.

## Public vector and hash instructions

The ordinary `baseline_run::run_image` entry executes `SETVL`, the six vector ALU operations, both parallel markers and single AES encryption and decryption rounds over public registers. It also executes `SHA256BLOCK`, `SHA3BLOCK` and `BLAKE2S` using the sibling SHA-2, Keccak and BLAKE2 packages. Unaligned memory reads and writes retain guest permission checks and atomic output append semantics. The declared logical vector width ranges from 1 to 64. Every time slice resumes with the same width, gas, registers and byte PC. The protected contract entry continues to have its own bytecode policy.

The Rust oracle loads each original under the baseline engine in `crates/ivm/src/ivm/baseline.rs`. The AES substitution tables follow `crates/ivm/src/aes.rs`. The public register suite runs 211 original Rust programs and compares six machine fields and all 256 registers. The hash suite runs 138 original programs and also checks 1,024 guest bytes. Both use the independent Rust IVM for results, including gas and fault cases.

```sh
python3 conformance/vector/compare.py --ivm-rlib "$IVM_RLIB" --kamotsu "$KAMOTSU"
python3 conformance/crypto/compare.py --ivm-rlib "$IVM_RLIB" --kamotsu "$KAMOTSU"
```

The prepared-record route `contract_run::run_with_arguments` accepts original signed Unit-returning Kotoage entries with one to sixteen public Boolean fields and a matching canonical Norito argument record. Field names have a 64-byte local cap and must belong to the common source declaration vocabulary. The runtime compares the manifest, parameter descriptors, recursive schema and compact CALL schema, binds the record to the exact framed schema hash, and prepays the stock decode and materialization fee. Prefix LOAD64 instructions can read the declared argument slots. The owned result word, stack and return link retain their protected-call checks.

Run `conformance/compare_contracts.py --arguments` with the same Iroha, stock IVM rlib and Kamotsu paths as the zero-argument signed-contract suite. Add `--compiler-deps` to perform the same comparison in the Makoto reference interpreter.

The invocation owner binds block height and deterministic time in milliseconds with `baseline_host::set_block_context`. Signed contracts and standalone programs read these values via `SYSVAR_BLOCK_HEIGHT`, `SYSVAR_BLOCK_TIME_MS` and `CURRENT_TIME_MS`. Each scalar read reserves 16 gas in addition to the instruction price. An unset context supplies zero for both fields.

For an authenticated single-Ed25519 caller, `baseline_host::set_ed25519_authority` binds the signed key before execution. `GET_AUTHORITY` and `SYSVAR_AUTHORITY` each allocate a separate host-owned TLV containing the complete canonical domainless AccountId frame. Both reserve 135 gas plus the instruction price for this controller. The signed differential compares both handles with a typed account literal, checks the exact gas boundary, and exercises a different valid caller. [Authority conformance](conformance/authority/compare.py)


## SM4 authenticated encryption host calls

A signed baseline contract or generic image can call `SM4_CCM_SEAL` and `SM4_CCM_OPEN` with ordinary Blob pointers in r10–r13 and the tag selector in r14. The host charges 64 plus the AAD and data byte lengths. It authenticates both writable guest memory and admitted literal data before allocating the result. Sealing appends the selected tag to the ciphertext. Opening returns a plaintext Blob after successful authentication. Invalid key, nonce, tag width or authentication returns zero. Invalid pointer envelopes raise the stock fault. The registry and access checks for an invoking ledger remain with the contract execution owner.

Run `conformance/compare_literals.py --sm4-ccm` and `conformance/compare_contracts.py --sm4-ccm` with the compiler and stock IVM paths from the preceding sections to compare both Makoto backends against original Rust programs.

`SM4_GCM_SEAL` and `SM4_GCM_OPEN` use a 12-byte nonce and 16-byte tag. Both modes use the same Blob and gas rules. GCM ignores the CCM tag selector in r14. The host authenticates every supplied tag byte before releasing plaintext. Run both comparison commands with `--sm4-gcm` to replay the GCM controls and their complete guest results.

## Chain identity in the baseline host

Bind the invoking ledger's canonical display label with `baseline_host::set_chain_id`. The setter accepts the complete Rust `ChainId` grammar through 128 ASCII bytes. An invalid input clears the binding. `SYSVAR_CHAIN_ID` (`0x010020`) allocates a fresh authenticated Blob containing the exact bytes and charges 16 gas plus the label length in addition to its instruction price. A standalone invocation without a label returns zero and charges 16 gas. A registered contract using this call requires a bound ledger label before it can execute.

Run `python3 conformance/chain_id/compare.py --ivm-rlib /path/to/libivm.rlib --kamotsu /path/to/kamotsu` to compare 80 original Rust executions, including the complete resident memory, funded and unfunded calls, and input-arena spill into the heap. Use `--chain-id` with `conformance/compare_contracts.py` to compare the signed contract entries.

## Decimal calls

The standalone and signed baseline runners execute all 17 Decimal calls
(`0x10120` through `0x10130`). They decode the nominal V1 operands in
register order and charge each validation, arithmetic, normalization and
publication step before doing its work. Exact division classifies the reduced
denominator, distinguishing repeating results from scale overflow. The fused
multiply/divide operation retains the full intermediate and rounds once.
The public result must fit the signed 512-bit domain at a canonical scale
from zero through 28. Comparisons preserve r11.

```sh
python3 conformance/int_operands/decimals.py --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB"
python3 conformance/compare_contracts.py --decimal-family --iroha "$IROHA_TREE" --ivm-rlib "$IVM_RLIB" --kamotsu "$KAMOTSU"
python3 conformance/prove_scalar_overlay.py --decimal-round --kamotsu "$KAMOTSU"
```

The standalone comparison runs each operation on Rust CoreHost and DefaultHost,
checks the original result allocation and every metering phase, and walks
backward through representative executions using Rust's unspent gas. It
replays each discovered funding boundary at the exact amount and one gas
below it. The signed comparison includes incorrect nominal types. The eight
isolated proof goals cover the increment decision for all seven signed rounding
directions and rejection of an unknown direction by that predicate.

## Scalar-to-Int constructors

`INT_FROM_I64` and `INT_FROM_U64` accept the complete signed and unsigned 64-bit domains at `r10`. Success publishes an authenticated `IntValueV1` pointer in `r10` and clears `r11`. A staged gas refusal preserves the registers and exposes the failed phase through `host.staged.exhausted_phase`. Completed entry, arithmetic and output-serialization charges remain observable in `host.staged`. Both ordinary baseline programs and registered signed contracts use these calls.

Run `conformance/int_words/compare.py --ivm-rlib /path/to/libivm.rlib --kamotsu /path/to/kamotsu` for byte, register, staged-gas and allocator comparisons with Rust. `conformance/compare_contracts.py --int-words` exercises registered signed entries with the same operations.


### Deployed address and entrypoint

A ledger can supply its authenticated contract address with `baseline_host::set_contract_address`. The signed-entry dispatcher binds the selector from the selected manifest. Contracts can then use `SYSVAR_CONTRACT_ADDRESS` and `SYSVAR_ENTRYPOINT`. Each call publishes a fresh pointer-ABI Blob containing the exact text and charges 16 gas plus the byte length. Standalone generic programs retain the Rust generic syscall policy.

Run `conformance/deployed_identity/compare.py` with the four-validator registered-identity corpus to exercise the full returned TLVs, gas boundary and binding checks through both Makoto backends.

### Deployed contract subject

`SYSVAR_CONTRACT_SUBJECT` returns the immutable account derived from the currently bound contract address. The registered entry receives a fresh 158-byte AccountId TLV and pays 135 host gas in addition to the instruction fee. The protected entry requires a deployed address and selected entrypoint. Cached public derivations are scoped to the exact address binding.

The stock comparison in `conformance/contract_subject` checks the complete canonical account bytes across six addresses and repeated calls. It also executes a signed protected entry with its exact funded budget and one unit less. The complete frozen `abi.v1` profile remains under implementation.

The baseline runtime executes `INT_TO_I64`, `INT_TO_U64` and all six signed integer comparisons through the frozen ABI v1 dispatcher. Each operand must be an eligible code literal or an owned public INPUT or HEAP envelope. The runtime debits the entry, pointer header, envelope, payload hash, Norito structure, canonical value and arithmetic separately. The first unpaid stage determines the reported trap. Narrowing preserves the source on fatal failure, returns the scalar bits on success, or returns zero in r10 and the inexact-conversion tag in r11 under the recoverable failure mode. Comparisons write the boolean in r10 and preserve r11.

Run `conformance/int_operands/compare.py --ivm-rlib RLIB --kamotsu KAMOTSU` with the pinned Rust toolchain and native library search paths. The checker runs identical original baseline images with an indexed integer literal on Rust CoreHost, Rust DefaultHost, checked Makoto and its interpreter. It compares registers, program counter, remaining gas, retired cycles, completion type and all nine phase charges, and verifies that operand bytes remain unchanged.

Checked `INT_NEG`, `INT_ADD` and `INT_SUB` operate on the signed 512-bit domain. Arithmetic overflow traps or returns its numeric fault tag according to r14. A successful computation charges the signed-width probe and serialization, then publishes an authenticated canonical Int into INPUT or the spill HEAP. The comparison covers the complete envelope, both allocation cursors, signed carry boundaries and insufficient space after fully charged serialization.

`INT_MUL`, `INT_DIV` and `INT_REM` use the same checked dispatcher. The VM resolves a zero divisor after validating both arguments and the mode, before charging arithmetic. Division truncates toward zero. Both division and remainder validate the quotient, so the minimum integer divided by −1 reports overflow for either call. The original-image differential also checks all sign combinations, multi-limb products and divisions, and funding at every phase boundary.

`INT_WRAP_NEG`, `INT_WRAP_ADD`, `INT_WRAP_SUB` and `INT_WRAP_MUL` pay for the full mathematical intermediate, then for reduction modulo 2^512, before serializing its signed representative. The failure-mode register is ignored. The original-image comparison covers exact funding before and after reduction, both signed boundaries and result pointers in both arenas.

The integer syscall range `0x10100`–`0x1011a` includes all 27 frozen ABI v1 integer calls. `INT_ISQRT`, `INT_ABS`, `INT_MIN`, `INT_MAX`, `INT_DIV_CEIL`, `INT_GCD` and `INT_MEAN` debit their individual logical arithmetic steps before computing. GCD takes absolute values before Euclidean division, square root uses the original Newton iteration, and mean divides the unreduced sum toward zero. The signed final range check follows all intermediate work.

Registered signed entries with complete empty access declarations run the same 27 integer calls through the protected dispatcher. `conformance/compare_contracts.py --int-family` checks the original manifest, literal pointer table, result registers, cycles, gas and memory on success and refused execution.

`STATE_PATH_FROM_NAME` (0x010037) converts a canonical `Name` literal or guest
pointer to `NoritoBytes` containing the complete canonical `StatePath` frame.
Preparation reserves 16 plus the input length plus 310 gas. A successful call
pays 16 plus both actual frame lengths. Both standalone and signed protected
invocations use the same implementation. The generic differential also checks
guest-published inputs, heap spill and refusal before publication.

Run `conformance/compare_literals.py --state-path` and
`conformance/compare_contracts.py --state-path` with the original Rust and
compiler paths documented above. `lean conformance/StatePathGas.lean` checks the
frame and escrow bounds at the compact length transition.

### Durable scalars

A deployed public Unit entry can query `STATE_HAS` and `STATE_LEN` for one
declared scalar. The ledger owner authenticates its address, row and original
value length against the predecessor World before installing them with
`baseline_host::bind_scalar`. The guest must supply a canonical StatePath for
that exact declaration. A wildcard hint does not widen the installed scope.
A present row can satisfy HAS from its commitment alone. LEN needs the original
payload length and sets r11 to distinguish an empty value from absence. Changing
the address or failing to bind the row clears prior observations.

Run `conformance/compare_contracts.py --state-reads` with the same paths as
the other protected-entry comparisons. It exercises the stock signed projection
and WsvHost on absent, empty and nonempty values, including type and name
disagreement, path errors and gas exhaustion. The peer's certified Worker
comparison supplies a separate end-to-end check of the deployed gas receipt.
`kamotsu --package . prove --item baseline_host::scalar_word` checks the word
projection and size bound. The World opening and scoped key live in
`iroha_core::contract_state_rows`.

For Int, Decimal, Quantity, Bool, String, bytes, Name and Unit the ledger owner
can additionally install the authenticated KRV1 original with
`baseline_host::bind_record`. The tag must match the signed embedded type.
For a current single-key writer use `baseline_host::bind_current_record`
instead. This accepts a 2,048-byte framed record, the same bound as a current
group. The historical binding retains its 1,024-byte limit. An authenticated
value beyond the local capacity defers execution. In Iroha `7c60ceff30` a
1,918-byte Blob fills the current frame. The World adds an eight-byte length.
The Boolean convenience entry is `baseline_host::bind_bool_record`. Pass an empty
range for proved absence. A stored false requires its complete record. GET reads
the staged value. SET and DEL require a matching signed write hint and the same
address-scoped declaration as reads. A wildcard covers only this installed row.
After a successful protected return, `scalar_changed` reports even a write that
restores the opening value. Use `scalar_present` and `write_record` to
publish the resulting row or deletion in the caller's transaction. Every failed
execution discards its staged mutations. The caller owns World authentication,
outer transaction rollback and publication.

Install the authenticated per-invocation item and byte caps with
`baseline_host::set_output_limits` before entering the signed guest. A rejected
reservation leaves the executing PC and gas visible after rollback. Encode
`HostOutputItemsExceeded` as fault kind 25 and `HostOutputBytesExceeded` as 26.
The retained counters report committed effects only after a protected return.
See `src/host_output.spec.mkt` for the reservation sizes and limits.
`python3 conformance/prove_scalar_overlay.py --kamotsu PATH --host-output`
checks refusal priority and the publication decision.

Run `conformance/compare_contracts.py --state-writes` with the same Rust and
Kamotsu paths. The native comparison checks the signed projection, machine and
memory, and every closing record against the transactional Rust WsvHost. It
includes absent, false and true openings, staged reads, deletions, replacements,
malformed records, short gas, early exit and re-signed hint substitution.
`python3 conformance/prove_scalar_overlay.py --kamotsu PATH` replays the
production journal's staging and rollback obligations in isolation.

### General contract State

Current C10 accepts up to sixteen declared scalars, or one Boolean-key
map with scalar values. Build both logical map paths with
`state_page::append_key`, then authenticate the corresponding originals
in physical order. Current groups allow 2,048 bytes per framed value. A read-only Boolean map uses `c10_run::map_reader` and the verified prefix to count or page through the inventory. Every occurrence in an atomic batch has a fresh host
and output meter. The execution owner retains the original transaction
opening for rollback until the final invocation completes.

The current C10 owner calls `baseline_host::bind_current_states` after
authenticating every original against its World. Preserve nonempty
malformed records until a guest GET charges for the read and reports
DecodeError. A failed invocation preserves every byte of the opening.
The historical reader still requires a decodable original.

A historical entry whose CNTR declares two to eight scalar record states runs with
up to eight owner-opened slots. Call `baseline_host::bind_states` after
`set_contract_address` with one row per opened state, in strictly
increasing byte order of the logical path (see `src/baseline_host.spec.mkt`
and `src/state_slots.spec.mkt`). Admission requires every read or write
hint to be the wildcard or `state:<declared name>`
(`contract_binding::declared`). The hints decide admission only, as in
CoreHost: GET, SET and DEL may then touch any opened slot in any order.
SET and DEL of a path whose first segment is `ValidationFeeRewards` or
`ValidationFeeConversion` trap PermissionDenied, declared or not. Each
first touch reserves one item and the entry bytes of
`src/state_reserve.spec.mkt`, a later write replaces only that entry, and
any trap discards every slot. After a protected return, iterate
`general_count`, `general_changed` and `write_general` to publish the
touched rows and tombstones in iroha_core overlay order. A declared state
that was not opened stops with the local `Failure::UnopenedState` before any
charge; open it and run again. HAS, LEN and COUNT run on the slots (COUNT
with the text-prefix inventory from `bind_state_prefix`). A slot may be an
entry of a declared `StateMap` with an Int, Decimal, Quantity, Bool,
String, Bytes or Name key, and `BUILD_PATH_KEY_NORITO` builds typed entry
paths. SCAN, STATE_MAP_KEY_AT, COUNT on a map base and nested calls
remain outside this profile.

`python3 conformance/compare_general_state.py --iroha RUST --ivm-rlib IVM_RLIB
--core-rlib IROHA_CORE_RLIB --kamotsu PATH` runs generated signed contracts
through the production `iroha_core` CoreHost (built with the
`iroha-core-tests` feature, which provides the reference binding hook) and
the checked-native Makoto driver in `conformance/general_state`. It
compares status, PC, gas, registers, retained items and bytes, the drained
journal in order and the INPUT region. The WsvHost mock is reported as a
diagnostic control only. Add `--suite order` for the State check-order cases of
`conformance/state_order.rs`: every check of the ordered list at
`record_call` in `src/baseline_host.spec.mkt` alone and in every pair that
can apply to one GET, SET, DEL, HAS, LEN or COUNT, single-slot and general
(`--suite order-query` runs only HAS, LEN and COUNT). The generator
predicts the first failing check from that list and reports every case where
CoreHost disagrees, so the list is itself compared with Rust; cases where
Makoto stops locally are pinned. `--suite hints` compares entry hint shapes
(state:delta, state:beta/x, write-only, another state's name, ledger keys)
with Rust's artifact verifier, general and single-slot, with partial
openings. `--suite traps` compares the cycle bound
(with the pipeline header policy applied), CONTRACT_ABORT descriptor frames,
registers and gas, and records what Rust reports for a declared error type.
`--suite contract` pins the local refusals of openings that break the
bind_states contract (undeclared, wrong record type, reused binding); every
suite also checks that nothing is published before a protected return and
that a short buffer reports the record length.
`python3 conformance/prove_scalar_overlay.py
--kamotsu PATH --state-reserve` replays the reservation proofs.
`conformance/bench_general_state.py` times the heaviest of these calls in
the checked Makoto build (`conformance/general_bench`) against the release
Rust IVM, alternating processes; see its docstring for the arguments.

For a certified comparison, build the Rust `iroha_core` example
`makoto_certified_world_execution` with features `dev-tools,iroha-core-tests`.
Run it with `WRITE_DIR --contract-state-write`, `CLEAR_DIR --contract-state-clear`
and `RESERVED_DIR --contract-state-reserved`. Generate the exact and short
ledger caps with `EXACT_DIR --contract-output-exact` and
`SHORT_DIR --contract-output-short`. The first two fixtures also compare
production and diagnostic host quotations and provisional writes. Then run
`python3 conformance/compare_certified_scalar.py --kamotsu PATH WRITE_DIR CLEAR_DIR RESERVED_DIR EXACT_DIR SHORT_DIR`.
The Rust Worker deploys at height two, executes two funded calls and checks the
typed failure at the first underfunded SET after a provisional deletion. A
separate deployment reads a native-owned underscore namespace, then receives
`PermissionDenied` on deletion. The native comparison reopens the signed guest under its deployment address and
checks the decision, charged gas, code-relative failure offset, exact record
and the scalar table changes extracted from consecutive Worker Worlds. The
peer owns the remaining World changes and the executed block encoding.


### Durable enumeration

The ledger owner supplies the complete visible, address-scoped text-prefix
range, ordered by relative UTF-8 key. Merge transaction positions first and
retain tombstones. Each row carries a presence byte, a big-endian two-byte
length and the relative key bytes. The host checks order, scope and the
selected declaration. The ledger authenticates completeness and visibility.

Use `bind_scalar_prefix` after `bind_scalar` for scalar COUNT, or
`bind_bool_map` for a read-only Boolean-key map with scalar values. COUNT
charges for every examined physical position, including lexical neighbours
and deletions. It returns only live exact keys and slash descendants. Staged
scalar updates replace the exact position. A committed mutation requires a
fresh inventory before another invocation can enumerate.

SCAN resumes strictly after the last examined key in the current map. Its
cursor binds the physical namespace, declaration, map schema, key schema and
canonical key. Full pages carry a cursor even at the final position. The
Boolean domain has at most two positions. Both possible keys are checked
against the canonical KRV1 bytes, ordered by the encoded path. The contract
must supply a limit of 1 through 64 and zero reserved registers.

Run the signed comparisons with a Rust `ivm` build whose diagnostic WsvHost
uses the same physical cursor namespace as the ledger.

```sh
for suite in state-records state-count state-scan; do
    python3 conformance/compare_contracts.py --iroha "$IROHA_TREE" --ivm-rlib "$IVM_RLIB" --kamotsu "$KAMOTSU" "--$suite"
done
python3 conformance/prove_scalar_overlay.py --kamotsu "$KAMOTSU" --state-walk
```

The comparisons check signed execution, faults, gas, registers, mapped memory
and scalar closing originals. The isolated walk proofs cover merged-position
accounting and the decision to skip, examine, emit or continue. The peer must
supply its own authenticated range before these calls are eligible there.

### Canonical JSON

The standalone and signed dispatchers share JSON_ENCODE, JSON_DECODE,
JSON_OBJECT, JSON_SET_I64 and the JSON_GET_JSON, GET_NAME, GET_BLOB_HEX,
GET_NFT_ID, GET_ASSET_DEFINITION_ID, GET_STRING, GET_BOOL, GET_INT,
GET_DECIMAL and GET_QUANTITY selectors. NFT identifiers require the
canonical name$domain.dataspace spelling. A punycode A-label stops with
the local `Failure::NeedsIdna` deferral, leaving PC and gas at the call.
Rust accepts canonical A-labels and traps DecodeError on invalid ones.
Literal admission and runtime reopening use the same Norito frame and
canonical JSON checks. Object keys are ordered by decoded UTF-8. A selected
subtree retains its exact canonical bytes, including escaped controls,
binary64 exponents and JSON null. Missing fields return the inactive option.
A present field of the wrong type traps. Numeric getters parse canonical
decimal strings and produce the requested nominal frame.

Run `conformance/int_operands/json_values.py` with `--kamotsu` and
`--ivm-rlib` for the program comparison and `compare_contracts.py --json-values`
with the usual signed-entry arguments for the contract comparison.
`conformance/compare_dispatch.py --kamotsu PATH` checks every inventory row
against the executable dispatcher.

### Quantity and queued registrations

All 17 Quantity calls share the staged numeric meter. The input domain is
nonnegative, ratios publish Decimal, and subtraction underflow has its own
arithmetic status. Run `conformance/int_operands/quantities.py` with the
Decimal comparison arguments and `compare_contracts.py --quantity-family`
with the signed contract arguments. The `--state-scan` suite also checks
BUILD_PATH_KEY_NORITO with a declared Boolean map and typed key originals.

The ledger owner can opt in to REGISTER_ACCOUNT using
`baseline_host::enable_registrations` before a protected invocation. The
signed entry must declare the global write hint. A successful return exposes
`instruction_count` compact InstructionBox payloads through
`write_instruction`. Preserve order and duplicates when applying the queue
under the authenticated effect authority. Roll back the entire transaction
on any instruction refusal. The current owner accepts single Ed25519
controllers and at most 32 queued instructions. A larger local workspace
requirement defers execution. Each registration retains 238 bytes, including
the 174-byte instruction. The ledger host checks its bounded serialization
sink before the item counter. The signed comparison uses
`compare_contracts.py --registrations --core-rlib PATH` with the matching
Iroha core and IVM builds. It checks exact payload bytes, both resource faults,
the disabled owner and rollback after a successful enqueue.

### Asset identifiers and balances

JSON_GET_ASSET_DEFINITION_ID validates the text identifier and publishes
the compact UUIDv4 frame. GET_ACCOUNT_BALANCE takes an AccountId and that
definition frame. Before each protected call the ledger owner must
authenticate one global account and definition, the caller's query permission,
and either the holding with its ledger-time projection or proof of absence.
Pass this decision to `baseline_host::bind_global_balance`. A missing holding
returns zero. A denied query faults. A different pair requires another
opening. The signed entry needs a wildcard read or write hint. The binding
expires on return or rollback. Run `compare_contracts.py --balances --core-rlib PATH`
with matching Iroha core and IVM builds for the signed query comparison.

### Ordered ledger operations

A protected writer with ledger write access can request up to 32 positive
quantities in one invocation. The same queue accepts mints, burns and
scoped transfers in any order, with each operation retaining its original
quantity and scale. The source defaults to the signer. Use
`bind_current_holder` for an authenticated deployer's business holding.
Each transfer keeps its own Global definition and recipient, even if
later instructions reuse or overwrite the same guest pointers.

After `bind_current_context`, use `c10_run::bind_current_transfer` to bind
the selected Global definition when `needs_transfer` is true. If the fee
currency is distinct, `bind_current_secondary` can then bind its definition
for explicit guest burns. Finally, `bind_current_additional` can bind
another business definition for mints, burns and transfers. All definitions
must be distinct and bound before the first slice. The host defers a transfer or mint
on the separate fee currency. The holding for
`GET_ACCOUNT_BALANCE` is bound independently by `bind_current_balance`.
Reads observe the authenticated opening throughout the call. A balance
query binding alone never enables a burn or transfer.

After a valid Unit return, enumerate positions from zero up to
`movement_count` in order. At each index `movement_kind` returns the raw
syscall number (0x22 mint, 0x23 burn, 0x2c scoped transfer), and
`movement_at` returns the quantity. `movement_secondary` is true only for
a published burn of the separate fee currency. `movement_additional` is
true for each movement of the additional business asset. For each
transfer, `movement_recipient_at` returns the 50-byte account commitment
at that index. Mints and burns have no recipient.
Hidden and absent entries report kind zero and no quantity. A failed call
discards all instructions and provisional State changes. The peer checks
the deployed subject's authority for each operation and definition, applies
each instruction to the preceding result for that holding, then charges
the final fee separately from any guest burn.

The Rust `ledger-mixed` guest requests a mint of 30, a transfer of 17 and
a burn of 9. Their retained sizes are 241, 305 and 241 bytes. Together
with the 227-byte State write the guest needs 1,014 bytes. A cap of
1,013 bytes traps on the final burn. The `ledger-other` guest uses a
second definition while the signer pays in the original fee currency.

The transfer and supply accessors below expose a queue only when all
instructions have the same kind and use the primary definition, with a
single recipient for transfers. `movement_recipient` can also return a
common primary transfer destination in a queue with mints or burns. It
returns no destination if recipients differ or a transfer uses the
additional definition.

### Current deployed asset transfers

A C10 State writer with a wildcard write hint can queue up to 32
positive `TRANSFER_ASSET_SCOPED` (0x2c) calls from its authenticated
signer to one or more recipients. When `c10_run::needs_transfer` is true,
bind the invocation context and call `bind_current_transfer` with the
authenticated transparent Global definition before the first slice.
A nonzero r14 must name a valid DataSpaceId even though Global transfers
use the same scope with or without it.

Each call checks argument types before reserving 180 gas. It retains one
item and the compact InstructionBox size plus 64 bytes. Success returns
zero in r10, so the guest reloads its source pointer before a second call.
A fault preserves the input pointer. The host checks the byte and item
limits before deferring a zero amount or a 33rd instruction. A deferred
call retains no additional output or charge.

For a returned queue of primary transfers to one account, read
`transfer_count`, the recipient's original
50-byte account commitment from `transfer_recipient` and each exact
quantity by zero-based `transfer_at`. The singleton accessor
`current_transfer` returns an amount only when the queue has one entry.
The peer checks the contract subject's permission, recipient and holdings.
It applies the transfers in order, recording each balance transition and
its events separately. A refused debit rolls back the entire queue and
the State writes. The syscall gas remains charged.

The Rust `ledger-transfer` and `ledger-transfer-ds` histories exercise
omitted scope and dataspace 7. The `-return` case uses the syscall output
as the protected Unit result. The `-fail`, `-denied`, `-items` and
`-bytes` variants cover an invalid Unit return, missing authorization and
the item and byte limits respectively. In `ledger-pair`, transfers of 30
and 17 each take 305 bytes after a 227-byte Boolean State write.
`ledger-pair-bytes` limits the guest to 836 bytes, one short of the
second transfer. In `ledger-overdraw`, the VM queues 600000 then 500000
and the ledger rejects the second debit during settlement.

### Current deployed mint and burn

A different account for a supply change, an unbound movement definition,
a zero quantity or a 33rd instruction defers locally.

`MINT_ASSET` and `BURN_ASSET` check the account, definition and quantity
headers before reserving 150 gas each. A successful call clears r10 and
retains one instruction against the same output limits as State writes.
For example, amounts of 30 and 17 each retain 241 bytes. Together with
a 227-byte Boolean State write they fit exactly in 709 bytes. At 708 bytes
the second call faults and both instructions and the State write roll back.
An in-call balance query still sees the opening holding.

After a valid Unit return, use `supply_count` and zero-based `supply_at`
to read each amount in order. `supply_mint` identifies a nonempty mint
queue. `current_supply` returns an amount only for a singleton. Transfer
accessors omit supply instructions. The ledger owner checks the contract's
authority, applies each change in order and commits all holding, supply
and State changes atomically.

### Typed utility calls

In the historical profile, VALUE_TO_STRING renders all six public scalar kinds from a single aligned
word in owned HEAP. VALUE_ENCODE binds that same domain, canonical Json,
Blob and Single Ed25519 AccountId leaves to the exact schema and retains
the canonical atom in a return record. Another account controller stops
with the local `Failure::UnsupportedController` deferral. Both calls
currently bound pointer payloads to 32 KiB. Input and output reservations
use the same metering order as the Rust host. An underfunded 32-unit
base traps before malformed operand headers are read. This rule also
applies to BLOB_CONCAT and UTF8_VALIDATE.

DECODE_ARGUMENT_RECORD verifies one to sixteen named Boolean fields,
the schema hash and ordered atoms. An empty field list traps DecodeError
after the full quote, as in Rust. It funds the full raw syscall quote
before opening either payload. Successful materialization publishes
one contiguous public table, returns its address and width, and refunds
unused gas. Larger and composite schemas require the general decoder.
A protected invocation uses a separate public allocation for the table.
The original result word remains write-only until return.

Run `conformance/int_operands/value_records.py` with `--kamotsu` and
`--ivm-rlib` and `compare_contracts.py --entry-values` with the signed
comparison arguments. The comparisons require the Rust base-gas fix.

JSON_BUILD opens the compact construction tape before reading the public
word table. Arrays and objects may contain the six scalar kinds above.
It reads operands in schema order and sorts object keys only for output.
The caller keeps the gas below the 16-unit minimum on reservation failure.
Once funded, a guest trap consumes the reserved balance. Success refunds
the excess over schema, source, word, edge and result charges. This path
uses 32 KiB each for schema and leaf text. Larger originals and aggregate
State value leaves defer. The framed decoder spends one nesting level on
the Json wrapper. A leaf inside 31 arrays round-trips. A 32nd wrapper
traps before publication. The depth comparison requires the corresponding
Rust constructor correction. The entry comparisons above also exercise this
constructor, including duplicate keys and reordered nested objects.

JSON_GET_ACCOUNT_ID and JSON_SET_ACCOUNT_ID require the ledger owner to
bind the I105 network discriminator using `baseline_host::set_account_network`.
They support canonical Single Ed25519 accounts. Other controllers and
ambiguous address errors defer. The JSON comparisons bind network 753.

The ABI inventory counts callable numbers. Check each dispatch decision
against that table with `conformance/compare_dispatch.py --kamotsu PATH`.
The table records the narrower schemas and owner inputs needed for
execution. Enrollment also requires complete host and execution profiles.
