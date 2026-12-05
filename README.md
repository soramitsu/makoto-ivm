# Iroha Virtual Machine in Makoto

The [baseline host coverage table](docs/abi-v1-coverage.md) lists every Rust syscall and pointer type, its comparison evidence and the remaining work before a peer can advertise `abi.v1`.

The public baseline runner executes `EXIT` and `ABORT`. Both charge the opcode and a 16-gas host fee, advance PC and complete a cycle. `EXIT` preserves r10. `ABORT` reports `AssertionFailed`. An early `EXIT` in a protected invocation also fails its unfinished return. `Machine.fault_syscall` contains the original number on an unknown or generic-policy syscall rejection.

For a generic ledger invocation with a transaction-authenticated Ed25519 authority, use `baseline_host::start_ledger` with the effective retained-output item and byte limits. `SET_SMARTCONTRACT_EXECUTION_DEPTH` yields `Stop::InstructionReady` for a nonzero depth. Move the validated `SetExecutionDepth` record from `ledger_instruction::take(&mut host.ledger)` to the transaction's pending instructions and resume the same machine and host. Re-entry before extraction returns the same stop. The record contains the original authority and the depth clamped to 255. Apply the ordered records through the ledger executor after successful transaction completion. Discard the pending list on failure. The runner charges cumulative output limits across every handoff.

## Pure host families

`pure_host::classify` selects the host family for a syscall number and `pure_host::call` dispatches it from the original operand registers. The same classification decides signed-entry admission and generic execution.

| Family | Modules | Behavior |
| --- | --- | --- |
| Numeric | `numeric_dispatch`, `int_arithmetic`, `decimal_host`, `decimal_math`, `numeric_wide`, `numeric_reader`, `numeric_host`, `int_operand` | The 51 signed 512-bit Int, Decimal and Quantity operations with Rust's nine staged gas phases, failure order and result encoding. Full-width arithmetic uses 64-bit limbs. |
| Typed data | `typed_data`, `json_codec`, `json_getter`, `json_set`, `canonical_json`, `json_number`, `exact_decimal_text`, `name_host`, `name_frame`, `nfc_tables`, `idna_tables`, `nft_getter`, `asset_getter`, `schema_info`, `schema_record`, `schema_codec`, `query_cursor` | Canonical JSON frames and getters, `JSON_SET_I64`, `JSON_OBJECT`, pointer/Norito conversion, Name and StatePath normalization (ICU NFC and UTS 46 tables reproduced from the pinned Rust data, see `LICENSE-UNICODE`), the schema registry and its conversions. |
| Scalar text | `scalar_text`, `value_graph`, `descriptor_names`, `descriptor_unicode` | `VALUE_TO_STRING` for the six scalar leaves after validating the entrypoint value descriptor graph. |
| Diagnostics and proofs | `debug_host`, `sm2_host`, `register_merkle`, `register_tree`, `memory_merkle`, `public_input_host`, `proof_host` | `DEBUG_PRINT`, `DEBUG_LOG`, `SM2_VERIFY`, register and memory Merkle proofs, named public inputs including the CoreHost trigger event, and the standalone `VERIFY_PROOF` refusal. |

## Ledger handoff

Generic ledger invocations start with `baseline_host::start_ledger`. `MINT_ASSET` and `BURN_ASSET` (`ledger_supply`) and `TRANSFER_ASSET_SCOPED` (`ledger_transfer`) validate their nominal pointers in register order, charge the CoreHost quote and stop with `Stop::InstructionReady`. Take the validated record with `ledger_instruction::take_asset` or `take_transfer` and retain it until the transaction succeeds. Account operands use the single-Ed25519 controller; other controllers suspend before guest state changes. `account_frame_cache` keeps two decoded account frames per invocation and compares every byte on a hit. A scoped transfer reads the effective definition policy through `ledger_policy`: an attached view without an answer suspends with the requested definition ID, and the owner binds the authenticated answer and resumes.

`GET_ACCOUNT_BALANCE` (`ledger_balance`, `balance_query`) reserves all remaining gas with a minimum of 1,000. After both operands are authenticated, `balance_query::requested` names the exact holder, definition, authority and reserved gas. The owner answers with the World lookup decision and value, and the guest receives the stock Quantity or failure.

`state_namespace::resolve` builds a deployed contract's durable key `sc/<marked Iroha hash of its address>/` before a canonical logical StatePath and enforces the 16 KiB path bound. The state syscalls themselves still need the overlay. `protected_call::target` decodes a canonical `ContractCallBindingV1` and `bind_unit` authenticates a single-entry Unit callee; child execution is not yet implemented.

The baseline AESENC and AESDEC opcodes call the independent [Makoto AES library](https://github.com/soramitsu/makoto-aes). AESDEC undoes the forward round with its original key.

This Kamotsu library implements instruction fetch, opcode gas prices, public scalar C10 instructions and standalone scalar and memory execution for baseline ABI v1 of the Iroha Virtual Machine. Its executable conformance suite compares the Makoto code with the Rust IVM in the Iroha checkout under test.

| Module | Behavior |
| --- | --- |
| `instruction_fetch` | Read a four-byte little-endian instruction inside an initialized code extent. Invalid alignment and bounds retain the original low 32 bits of the fault address. |
| `instruction_gas` | Return the opcode price for the selected baseline or C10 profile. Baseline vector prices scale with the supplied logical vector length. Unknown opcodes and zero-price opcodes have distinct results. |
| `public_scalar` | Decode the ordered source registers and apply all 31 operations of the C10 public scalar packet. Handles register aliases, r0, signed 14-bit immediates, wrapping arithmetic and high-word multiplication. A rejected word preserves the caller's register file. |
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
python3 conformance/compare.py --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB"
python3 conformance/compare_baseline.py --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB"
python3 conformance/compare_baseline.py --memory --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB"
python3 conformance/compare_baseline.py --host --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB"
```

The Rust reference exercises all primary opcode bytes for operand classification and gas, eight code extents with aligned, unaligned and large program counters, and execution of 372 small programs through the C10 engine. Each scalar program compares the original inputs and four observable registers after execution.

The baseline suite runs 582 independently generated programs against the Rust baseline engine and both Makoto backends. Each case checks the stop reason, byte PC, unspent gas, completed cycles and six registers. Cases exercise arithmetic on boundary values, overlapping source and destination registers, high register numbers, backward loops, indirect jump alignment, arithmetic faults, step and gas exhaustion, and a program without a terminating HALT.

The memory corpus runs 218 admitted programs through the stock Rust baseline. It compares the stop reason, exact fault address, PC, gas, cycles, seven registers, output cursor and eleven memory reads. Cases cover signed offset wrap, writable and read-only region ends, output holes and rewinds, gas and cycle faults, register overlap, vector mode and the 4 MiB stack ceiling. Checked-native Makoto runs the corpus with both fully resident and windowed memory. The reference interpreter runs the same programs with the same initial contents in resident windows.

The host comparison uses Rust's baseline program loader and the installed `DefaultHost`. It records admission, execution, registers, PC, gas, cycles, allocation cursor, active heap limit, and each byte in the guest and independently committed host outputs. Cases include the full 32 KiB output, successive successful and failed commits, inaccessible and digest-invalid pointers, and denied static calls after HALT.

The literal differential passes original full images through Rust's generic baseline loader and default host. It compares admission, indexed registers, PC, fuel, cycles, allocation cursors and every resident INPUT and HEAP byte after running the same image in Makoto. Cases include an empty blob, an opaque nominal payload, unreachable invalid references, conflicting admission errors, the exact 65,536-byte INPUT capacity, the first oversized envelope and a rejected HEAP spill. The interpreter accepts caller-owned slices through its normal function API, including the full-capacity cases.

```sh
python3 conformance/compare_literals.py --kamotsu "$KAMOTSU" --ivm-rlib "$IVM_RLIB" \
  --compiler-deps "$MAKOTO_RELEASE_DEPS"
```

The signature differential executes original Rust programs using the stock `VERIFY_SIGNATURE` syscall (`0xfc`). It compares Ed25519, compressed secp256k1 and ML-DSA-65 on original, changed and malformed inputs from literal, INPUT and HEAP storage. Makoto reads the complete message in place. It validates all three Blob headers before reserving the stock fee of 64 plus the message, signature and public key lengths. A digest mismatch in writable guest memory consumes the reservation. Add `--signatures` to the literal comparison command above to run these 207 cases.

The public baseline also executes the `ED25519VERIFY`, `ECDSAVERIFY` and `DILITHIUMVERIFY` instructions. They read the public key from the destination register, and the message and signature from the two source registers. Each instruction charges its fixed opcode price. Three structurally valid version-one operands add their payload lengths, including repeated addresses. A malformed operand or a failed signature yields zero in the destination register. Run the direct-instruction corpus with `--signature-opcodes`.

The digest comparison exercises SM3, SHA-256, SHA3-256, BLAKE2b-256, Keccak-256 and Iroha Hash with both `SCALL` and `SYSTEM`. Add `--digests` to the literal comparison command to replay 252 Rust executions. The cases compare the output Blob, remaining gas and memory for literal, INPUT and HEAP sources, rejected pointers and exhausted result storage.

## Signed public contract execution

`contract_run::run` authenticates the complete baseline artifact, manifest and public selector against the registered artifact hash and admitted Ed25519 signer. It supports one public, zero-argument Kotoage entry with a Unit result and an empty key catalog. The entry must sign complete, empty access hints, so it may reach only the registered no-access syscalls of `ivm_abi::baseline_surface::public_empty_entry_allows`; a reachable `CALL_CONTRACT` is refused before the VM changes, as in Rust. Admission models Rust's absent and explicitly incomplete hints but does not admit them until they are compared. The caller supplies fresh VM memory, the authenticated registration and signer identity. The runner loads indexed literals, allocates the protected result word, meters root entry, executes straight-line public instructions, tracks initialization by the actual store address, checks the return table and installs the protected outer return PC.

Signed entries can call `ALLOC`, `GROW_HEAP`, `TLV_LEN`, `INPUT_PUBLISH_TLV`, `VERIFY_SIGNATURE` and the stock SM3, SHA-256, SHA3-256, BLAKE2b-256, Keccak-256 and Iroha hash syscalls. The entry can also execute the three direct single-signature instructions. Each digest returns the stock allocated Blob envelope. The byte-value syscalls compare authenticated typed pointers (`TLV_EQ`), validate strict UTF-8 (`UTF8_VALIDATE`), concatenate two bounded Blobs (`BLOB_CONCAT`) and publish a fresh NoritoBytes carrier (`NORMALIZE_NORITO_BYTES`). Their comparisons include null pointers, duplicate pointers, indexed literals and writable VM allocations. Failed calls preserve allocations and distinguish the stock fixed fee from the reserve-all gas policy. The signed guest corpus includes 100 byte-value cases checked against the stock Rust IVM. The admission check rejects `COMMIT_OUTPUT` because this entry declares a complete empty access set and that syscall has dynamic access. A contract requiring a ledger host such as `VERIFY_PROOF` returns `RequiresHost` before root execution. Other signatures, control flow, result types and authority-dependent operations need their own execution support.

Compare the original stock `contract_execution_header_binding` contract and the newly signed variants, including gas boundaries, root return errors and changed credentials.

```sh
python3 conformance/compare_contracts.py --iroha "$IROHA" --ivm-rlib "$IVM_RLIB" --kamotsu "$KAMOTSU"
```

Pass `--compiler-deps` and `--compiler-rustc` to compare the same originals in the reference interpreter.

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

## Scalar-to-Int constructors

`INT_FROM_I64` and `INT_FROM_U64` accept the complete signed and unsigned 64-bit domains at `r10`. Success publishes an authenticated `IntValueV1` pointer in `r10` and clears `r11`. A staged gas refusal preserves the registers and exposes the failed phase through `host.staged.exhausted_phase`. Completed entry, arithmetic and output-serialization charges remain observable in `host.staged`. Both ordinary baseline programs and registered signed contracts use these calls.

Run `conformance/int_words/compare.py --ivm-rlib /path/to/libivm.rlib --kamotsu /path/to/kamotsu` for byte, register, staged-gas and allocator comparisons with Rust. `conformance/compare_contracts.py --int-words` exercises registered signed entries with the same operations.


### Deployed address and entrypoint

A ledger can supply its authenticated contract address with `baseline_host::set_contract_address`. The signed-entry dispatcher binds the selector from the selected manifest. Contracts can then use `SYSVAR_CONTRACT_ADDRESS` and `SYSVAR_ENTRYPOINT`. Each call publishes a fresh pointer-ABI Blob containing the exact text and charges 16 gas plus the byte length. Standalone generic programs retain the Rust generic syscall policy.

Run `conformance/deployed_identity/compare.py` with the four-validator registered-identity corpus to exercise the full returned TLVs, gas boundary and binding checks through both Makoto backends.
