# Baseline IVM host coverage (`abi.v1`)

243 syscalls appear in the Rust baseline. 115 have differential execution evidence at the scope given below and 128 are open. 18 of 18 pointer types have differential evidence for ID, envelope and policy. The peer still requires the open host semantics and contract execution paths before declaring this profile.

The syscall IDs and names come from the metadata behind Rust's `abi_syscall_list()`. The generic column applies its separate `GENERIC_PROGRAM_DENIED_SYSCALLS_V1` list. Both generic and deployed programs reject unassigned IDs. The pointer table follows `ABI_V1_POINTER_TYPES`. Generation checks both tables against Rust's golden tests. Admission of a number alone provides no execution evidence. SCALL uses the low eight bits and SYSTEM uses 24. Extended IDs can execute only through SYSTEM. Both instruction forms for all 243 assignments were independently run through the real loader and VM at four gas units, including the low-byte aliases. [Opcode executions][opcodes]

## Syscalls

| ID | Rust name | Generic program allowed | State | Evidence or remaining work |
| --- | --- | --- | --- | --- |
| `0x000000` | `DEBUG_PRINT` | Yes | Compared with Rust | 420 stock executions, including both encodings, public words, accepted and rejected TLVs, precise fees and unchanged guest state. [Diagnostics][diag] |
| `0x000001` | `EXIT` | Yes | Compared with Rust | Generic termination and the unfinished protected return. Both encodings, gas boundaries, PC, cycles and preserved r10. [Host corpus][host], [signed termination][contracts] |
| `0x000002` | `ABORT` | Yes | Compared with Rust | Generic termination and the unfinished protected return. Both encodings, gas boundaries, PC, cycles and preserved r10. [Host corpus][host], [signed termination][contracts] |
| `0x000003` | `DEBUG_LOG` | Yes | Compared with Rust | 420 stock executions, including both encodings, public words, accepted and rejected TLVs, precise fees and unchanged guest state. [Diagnostics][diag] |
| `0x000004` | `CONTRACT_ABORT` | Yes | Open | Requires admitted signed error type and message tables plus the nominal abort record. Current signed entry binding accepts empty catalogs. [Contract admission][admission] |
| `0x000010` | `REGISTER_DOMAIN` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000011` | `UNREGISTER_DOMAIN` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000012` | `TRANSFER_DOMAIN` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000013` | `REGISTER_ACCOUNT` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000014` | `UNREGISTER_ACCOUNT` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000015` | `REGISTER_PEER` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000016` | `UNREGISTER_PEER` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000017` | `ADD_SIGNATORY` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000018` | `REMOVE_SIGNATORY` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000019` | `SET_ACCOUNT_QUORUM` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x00001A` | `SET_ACCOUNT_DETAIL` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000020` | `REGISTER_ASSET` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000021` | `UNREGISTER_ASSET` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000022` | `MINT_ASSET` | Yes | Open | 392 generic production CoreHost executions matched typed native instructions, quote and output-budget faults. Other account controllers and deployed permission checks remain open. [Supply instructions][supply] |
| `0x000023` | `BURN_ASSET` | Yes | Open | 392 generic production CoreHost executions matched typed native instructions, quote and output-budget faults. Other account controllers and deployed permission checks remain open. [Supply instructions][supply] |
| `0x000024` | `TRANSFER_V1` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000025` | `NFT_MINT_ASSET` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000026` | `NFT_TRANSFER_ASSET` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000027` | `NFT_SET_METADATA` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000028` | `NFT_BURN_ASSET` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000029` | `TRANSFER_V1_BATCH_BEGIN` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x00002A` | `TRANSFER_V1_BATCH_END` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x00002B` | `TRANSFER_V1_BATCH_APPLY` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x00002C` | `TRANSFER_ASSET_SCOPED` | Yes | Open | 514 generic production CoreHost executions matched both encodings, four definition-policy contexts, explicit, zero, maximal and missing data space operands, malformed operands, gas and output-limit boundaries and the drained typed instructions. Other account controllers and deployed permission checks remain open. [Scoped transfers][transfer] |
| `0x000030` | `CREATE_ROLE` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000031` | `DELETE_ROLE` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000032` | `GRANT_ROLE` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000033` | `REVOKE_ROLE` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000034` | `GRANT_PERMISSION` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000035` | `REVOKE_PERMISSION` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000036` | `GRANT_CONTRACT_PERMISSION` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000037` | `REVOKE_CONTRACT_PERMISSION` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000040` | `CREATE_TRIGGER` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000041` | `REMOVE_TRIGGER` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000042` | `SET_TRIGGER_ENABLED` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000043` | `DEACTIVATE_CONTRACT_INSTANCE` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000044` | `REMOVE_SMART_CONTRACT_BYTES` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000045` | `REGISTER_SMART_CONTRACT_CODE` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000046` | `REGISTER_SMART_CONTRACT_BYTES` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000047` | `ACTIVATE_CONTRACT_INSTANCE` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000050` | `STATE_GET` | No | Open | The contract key namespace matched 202 pinned Rust WSV derivations, 122 accepted and 80 rejected. Declared-key checks, overlay reads and writes, rollback and metering remain open. [Namespace derivations][namespace] |
| `0x000051` | `STATE_SET` | No | Open | The contract key namespace matched 202 pinned Rust WSV derivations, 122 accepted and 80 rejected. Declared-key checks, overlay reads and writes, rollback and metering remain open. [Namespace derivations][namespace] |
| `0x000052` | `STATE_DEL` | No | Open | The contract key namespace matched 202 pinned Rust WSV derivations, 122 accepted and 80 rejected. Declared-key checks, overlay reads and writes, rollback and metering remain open. [Namespace derivations][namespace] |
| `0x000056` | `BUILD_PATH_KEY_NORITO` | Yes | Open | Requires the authenticated declared StateMap key schema and canonical key/path or scan-page validation. |
| `0x000057` | `JSON_ENCODE` | Yes | Compared with Rust | 1,056 stock CoreHost executions over canonical compact JSON, malformed frames, pointer provenance, fee boundaries, overlap and allocation failures. [JSON codecs][json] |
| `0x000058` | `JSON_DECODE` | Yes | Compared with Rust | 1,056 stock CoreHost executions over canonical compact JSON, malformed frames, pointer provenance, fee boundaries, overlap and allocation failures. [JSON codecs][json] |
| `0x000059` | `SCHEMA_ENCODE` | Yes | Open | 616 stock executions matched Order, Trade, query continuation and refusals. Remaining QueryRequest and QueryResponse input converters require implementation. [Typed data][typed] |
| `0x00005A` | `SCHEMA_DECODE` | Yes | Compared with Rust | 772 production CoreHost executions over the six registered type names including every query outer variant, unknown names, distinct quote/operand failures and both encodings. [Typed data][typed], [query witnesses][query-witness] |
| `0x00005B` | `SCHEMA_INFO` | Yes | Compared with Rust | 246 CoreHost executions against the stock registry, covering its registered lookups, unknown names, fees and output memory. [Schema cases][typed] |
| `0x00005C` | `NAME_DECODE` | Yes | Compared with Rust | 282 CoreHost executions with stock ICU NFC, malformed names or frames, exact fees and output allocation. [Typed data][typed] |
| `0x00005D` | `POINTER_TO_NORITO` | Yes | Compared with Rust | 1,628 CoreHost executions across all 18 admitted nominal pointer types, strict numeric frames, invalid type or range, allocator effects and gas. [Typed data][typed] |
| `0x00005E` | `POINTER_FROM_NORITO` | Yes | Compared with Rust | 1,628 CoreHost executions across all 18 admitted nominal pointer types, strict numeric frames, invalid type or range, allocator effects and gas. [Typed data][typed] |
| `0x00005F` | `TLV_EQ` | Yes | Compared with Rust | Signed byte-value cases, including invalid operands and gas. [Value corpus][contracts] |
| `0x000060` | `ZK_VOTE_VERIFY_BALLOT` | Yes | Open | Requires the configured proof envelope, verifier-key registry, gas schedule, resource limits and verified result context. |
| `0x000061` | `ZK_VOTE_VERIFY_TALLY` | Yes | Open | Requires the configured proof envelope, verifier-key registry, gas schedule, resource limits and verified result context. |
| `0x000062` | `ZK_ROOTS_GET` | Yes | Open | Requires epoch, root or election state supplied by the node; the standalone fallback alone cannot qualify the row. |
| `0x000063` | `ZK_VOTE_GET_TALLY` | Yes | Open | Requires epoch, root or election state supplied by the node; the standalone fallback alone cannot qualify the row. |
| `0x000064` | `ZK_VERIFY_BATCH` | Yes | Open | Requires the configured proof envelope, verifier-key registry, gas schedule, resource limits and verified result context. |
| `0x000066` | `VRF_VERIFY` | Yes | Open | Requires the canonical request, bound network identity, two BLS group variants and metered response/status publication. |
| `0x000067` | `VRF_VERIFY_BATCH` | Yes | Open | Requires the canonical request, bound network identity, two BLS group variants and metered response/status publication. |
| `0x000077` | `TLV_LEN` | Yes | Compared with Rust | Owned memory, indexed literals, memory faults and fee boundaries. [Host corpus][host], [literal corpus][literals] |
| `0x000079` | `JSON_GET_JSON` | Yes | Compared with Rust | Matched missing, valid and type-invalid fields, canonical conversions, nullable result handles, gas boundaries and memory faults, including partial publication on failed handle allocation. [Typed data][typed] |
| `0x00007A` | `JSON_GET_NAME` | Yes | Compared with Rust | Matched missing, valid and type-invalid fields, canonical conversions, nullable result handles, gas boundaries and memory faults, including partial publication on failed handle allocation. [Typed data][typed] |
| `0x00007B` | `JSON_GET_ACCOUNT_ID` | Yes | Open | Canonical I105 display and decoding require the configured chain discriminator and all valid single-key and multisignature controllers. The existing model helper covers single Ed25519. |
| `0x00007C` | `JSON_GET_NFT_ID` | Yes | Compared with Rust | 316 stock CoreHost executions for canonical NFT identifiers, Unicode business names and UTS 46 domain labels, Option allocation, failed operands and gas. [Typed data][typed] |
| `0x00007D` | `JSON_GET_BLOB_HEX` | Yes | Compared with Rust | Matched missing, valid and type-invalid fields, canonical conversions, nullable result handles, gas boundaries and memory faults, including partial publication on failed handle allocation. [Typed data][typed] |
| `0x00007E` | `VRF_EPOCH_SEED` | Yes | Open | Requires epoch, root or election state supplied by the node; the standalone fallback alone cannot qualify the row. |
| `0x000080` | `JSON_GET_ASSET_DEFINITION_ID` | Yes | Compared with Rust | Matched missing, valid and type-invalid fields, canonical conversions, nullable result handles, gas boundaries and memory faults, including partial publication on failed handle allocation. [Typed data][typed] |
| `0x000081` | `JSON_OBJECT` | Yes | Compared with Rust | 70 CoreHost executions with allocator exhaustion, exact gas, both encodings and preserved memory. [Typed data][typed] |
| `0x000082` | `JSON_SET_I64` | Yes | Compared with Rust | 260 CoreHost executions over canonical Json/Name, signed word limits, fee boundaries, memory faults and output allocation. [Typed data][typed] |
| `0x000083` | `JSON_SET_ACCOUNT_ID` | Yes | Open | Canonical I105 display and decoding require the configured chain discriminator and all valid single-key and multisignature controllers. The existing model helper covers single Ed25519. |
| `0x000090` | `SM3_HASH` | Yes | Compared with Rust | 42 Rust executions per algorithm. Both encodings, inaccessible or corrupt operands, exact gas, allocator and digest bytes. [Digest cases][digests] |
| `0x000091` | `SM2_VERIFY` | Yes | Compared with Rust | 276 stock executions with three SEC1 forms, default and explicit identities, success, rejection, pointer faults and gas boundaries. [SM2 cases][sm2] |
| `0x000092` | `SM4_GCM_SEAL` | Yes | Compared with Rust | Blob provenance, bad input, tag authentication and gas. [GCM cases][aead] |
| `0x000093` | `SM4_GCM_OPEN` | Yes | Compared with Rust | Blob provenance, bad input, tag authentication and gas. [GCM cases][aead] |
| `0x000094` | `SM4_CCM_SEAL` | Yes | Compared with Rust | Blob provenance, bad input, tag authentication and gas. [CCM cases][aead] |
| `0x000095` | `SM4_CCM_OPEN` | Yes | Compared with Rust | Blob provenance, bad input, tag authentication and gas. [CCM cases][aead] |
| `0x000096` | `SHA256_HASH` | Yes | Compared with Rust | 42 Rust executions per algorithm. Both encodings, inaccessible or corrupt operands, exact gas, allocator and digest bytes. [Digest cases][digests] |
| `0x000097` | `SHA3_HASH` | Yes | Compared with Rust | 42 Rust executions per algorithm. Both encodings, inaccessible or corrupt operands, exact gas, allocator and digest bytes. [Digest cases][digests] |
| `0x000098` | `BLAKE2B256_HASH` | Yes | Compared with Rust | 42 Rust executions per algorithm. Both encodings, inaccessible or corrupt operands, exact gas, allocator and digest bytes. [Digest cases][digests] |
| `0x000099` | `KECCAK256_HASH` | Yes | Compared with Rust | 42 Rust executions per algorithm. Both encodings, inaccessible or corrupt operands, exact gas, allocator and digest bytes. [Digest cases][digests] |
| `0x00009A` | `IROHA_HASH` | Yes | Compared with Rust | 42 Rust executions per algorithm. Both encodings, inaccessible or corrupt operands, exact gas, allocator and digest bytes. [Digest cases][digests] |
| `0x0000A0` | `SMARTCONTRACT_EXECUTE_INSTRUCTION` | No | Open | Missing baseline operation-tag validation, original attachment custody and metered instruction handoff. |
| `0x0000A1` | `SMARTCONTRACT_EXECUTE_QUERY` | Yes | Open | Missing metered ledger lookup and result encoding. |
| `0x0000A2` | `CREATE_NFTS_FOR_ALL_USERS` | Yes | Open | Requires ledger effects, transaction or contract binding, and execution metering. |
| `0x0000A3` | `SET_SMARTCONTRACT_EXECUTION_DEPTH` | Yes | Open | 248 generic CoreHost comparisons cover instruction records, gas and output limits. Contract subject and entrypoint authorization, and other account controllers, remain open. [Ledger depth cases][depth] |
| `0x0000A4` | `GET_AUTHORITY` | Yes | Open | The single-Ed25519 binding matches Rust. Other AccountId controllers need encoding and gas comparison. [Authority corpus][authority] |
| `0x0000A5` | `SUBSCRIPTION_BILL` | Yes | Open | Requires ledger effects, transaction or contract binding, and execution metering. |
| `0x0000A6` | `SUBSCRIPTION_RECORD_USAGE` | Yes | Open | Requires ledger effects, transaction or contract binding, and execution metering. |
| `0x0000A7` | `RESOLVE_ACCOUNT_ALIAS` | Yes | Open | Missing metered ledger lookup and result encoding. |
| `0x0000A8` | `CURRENT_TIME_MS` | Yes | Compared with Rust | Default and bound block context, both encodings where applicable, and low gas. [Clock corpus][clock] |
| `0x0000A9` | `CALL_CONTRACT` | No | Open | Root frame reservation and entry gas match Rust. Canonical ContractCallBindingV1 decoding matches the pinned ABI, and a signed entry with complete empty access hints that reaches CALL_CONTRACT is refused before the VM changes. Descriptor quoting, child binding, frame memory, child gas, rollback and result transfer remain open. [Root frame cases][frames], [binding decoding][call-binding], [access admission][access], [signed refusals][contracts] |
| `0x0000AA` | `EMIT_CONTRACT_EVENT` | No | Open | Requires ledger effects, transaction or contract binding, and execution metering. |
| `0x0000B0` | `AXT_BEGIN` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000B1` | `AXT_TOUCH` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000B2` | `AXT_COMMIT` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000B3` | `VERIFY_DS_PROOF` | Yes | Open | Requires the AXT data-space binding and its proof policy. |
| `0x0000B5` | `AXT_STAGE_ANCHORED_SPEND` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000B8` | `ESCROW_OPEN_OFFER` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000B9` | `ESCROW_ACCEPT` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000BA` | `ESCROW_MARK_PAYMENT_SENT` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000BB` | `ESCROW_RELEASE` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000BC` | `ESCROW_CANCEL` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000BD` | `ESCROW_OPEN_DISPUTE` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000BE` | `ESCROW_RESOLVE_DISPUTE` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000C0` | `SORACLOUD_READ_COMMITTED_STATE` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000C1` | `SORACLOUD_EMIT_STATE_MUTATION` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000C2` | `SORACLOUD_EMIT_MAILBOX_MESSAGE` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000C3` | `SORACLOUD_APPEND_JOURNAL` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000C4` | `SORACLOUD_PUBLISH_CHECKPOINT` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000C8` | `SORACLOUD_READ_CONFIG` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000C9` | `SORACLOUD_READ_SECRET_ENVELOPE` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000E0` | `INPUT_PUBLISH_TLV` | Yes | Compared with Rust | Owned memory, indexed literals, memory faults and fee boundaries. [Host corpus][host], [literal corpus][literals] |
| `0x0000F0` | `ALLOC` | Yes | Compared with Rust | Standalone DefaultHost, including allocation and output limits. [Host corpus][host] |
| `0x0000F1` | `GET_PUBLIC_INPUT` | Yes | Compared with Rust | 772 executions across the standalone registry, production CoreHost and signed entrypoints. Includes exact TLVs, reserved trigger arguments, both encodings, fees and failures. [CoreHost public inputs][core-input], [signed invocation][signed-input] |
| `0x0000F4` | `EXECUTION_SUMMARY` | Yes | Open | Requires the baseline trace commitments, counters and serialized execution report from the running VM. |
| `0x0000F5` | `GROW_HEAP` | Yes | Compared with Rust | Standalone DefaultHost, including allocation and output limits. [Host corpus][host] |
| `0x0000F6` | `VERIFY_PROOF` | Yes | Open | 436 standalone DefaultHost executions matched quoting, gas, pointer faults and the funded NotImplemented result. Node verification requires the authenticated envelope, policy, namespace, key, parameters and instance spans. [Standalone executions][standalone-proof], [signed delegation][contracts] |
| `0x0000F7` | `GET_MERKLE_PATH` | Yes | Compared with Rust | 54 full-path and 162 compact guest executions over real image and memory leaves, partial stores, fee boundaries and both encodings. [Memory proof cases][memory-path] |
| `0x0000F8` | `PRIVATE_NUMERIC_VALCOM` | Yes | Open | Requires private register/memory tags, ZK-mode admission, typed private records and witness commitments. |
| `0x0000F9` | `GET_ACCOUNT_BALANCE` | Yes | Open | 330 generic production CoreHost executions over a real ledger view matched the exact lookup request, a host without a ledger view, present, absent and undecodable balances, the 1,000-unit minimum reserve, result publication, malformed operands and gas boundaries. Other account controllers and deployed entries remain open. [Balance lookups][balance] |
| `0x0000FA` | `GET_MERKLE_COMPACT` | Yes | Compared with Rust | 54 full-path and 162 compact guest executions over real image and memory leaves, partial stores, fee boundaries and both encodings. [Memory proof cases][memory-path] |
| `0x0000FC` | `VERIFY_SIGNATURE` | Yes | Compared with Rust | Ed25519, secp256k1 and ML-DSA-65, including changed messages, malformed operands and gas. [Signature corpus][signatures] |
| `0x0000FD` | `GET_PRIVATE_INPUT` | Yes | Open | Requires private register/memory tags, ZK-mode admission, typed private records and witness commitments. |
| `0x0000FE` | `COMMIT_OUTPUT` | Yes | Compared with Rust | Standalone DefaultHost, including allocation and output limits. [Host corpus][host] |
| `0x0000FF` | `GET_REGISTER_MERKLE_COMPACT` | Yes | Compared with Rust | 366 stock executions of full and truncated SHA-256 register proofs, invalid indices, partial memory writes, aliases and exact fees. [Register proof cases][register-path] |
| `0x010000` | `QUERY_EXECUTE_NORITO` | Yes | Open | Missing metered ledger lookup and result encoding. |
| `0x010001` | `CORE_QUERY_GET` | Yes | Open | Missing metered ledger lookup and result encoding. |
| `0x010002` | `CORE_QUERY_PAGE` | Yes | Open | Missing metered ledger lookup and result encoding. |
| `0x010006` | `QUERY_GET_PARAMETER` | Yes | Open | Missing metered ledger lookup and result encoding. |
| `0x010007` | `QUERY_GET_CONTRACT_MANIFEST` | Yes | Open | Missing metered ledger lookup and result encoding. |
| `0x010008` | `QUERY_GET_CONTRACT_INSTANCE` | Yes | Open | Missing metered ledger lookup and result encoding. |
| `0x010020` | `SYSVAR_CHAIN_ID` | Yes | Compared with Rust | Bound and absent labels, output allocation, spill and gas. [Chain ID corpus][chain] |
| `0x010021` | `SYSVAR_BLOCK_HEIGHT` | Yes | Compared with Rust | Default and bound block context, both encodings where applicable, and low gas. [Clock corpus][clock] |
| `0x010022` | `SYSVAR_BLOCK_TIME_MS` | Yes | Compared with Rust | Default and bound block context, both encodings where applicable, and low gas. [Clock corpus][clock] |
| `0x010023` | `SYSVAR_AUTHORITY` | Yes | Open | The single-Ed25519 binding matches Rust. Other AccountId controllers need encoding and gas comparison. [Authority corpus][authority] |
| `0x010024` | `SYSVAR_CONTRACT_ADDRESS` | No | Compared with Rust | Ledger-bound address, foreign and absent bindings, full returned Blob and gas. [Deployed identity corpus][identity] |
| `0x010025` | `SYSVAR_ENTRYPOINT` | No | Open | The selected entrypoint matches for the registered fixture. The host stores up to 64 selector bytes. Longer admitted names need support or a proven Rust bound. [Deployed identity corpus][identity] |
| `0x010026` | `DECODE_ARGUMENT_RECORD` | Yes | Open | Root entry binds prepared Boolean records. The explicit syscall and its general schema decoder need dispatch and comparison. [Prepared argument corpus][arguments] |
| `0x010027` | `SYSVAR_CONTRACT_SUBJECT` | No | Open | Requires the ledger-bound contract subject, canonical controller encoding and signed-context comparison. |
| `0x010028` | `NORMALIZE_NORITO_BYTES` | Yes | Compared with Rust | Signed byte-value cases, including invalid operands and gas. [Value corpus][contracts] |
| `0x010031` | `STATE_HAS` | No | Open | The contract key namespace matched 202 pinned Rust WSV derivations, 122 accepted and 80 rejected. Declared-key checks, overlay reads and writes, rollback and metering remain open. [Namespace derivations][namespace] |
| `0x010032` | `STATE_LEN` | No | Open | The contract key namespace matched 202 pinned Rust WSV derivations, 122 accepted and 80 rejected. Declared-key checks, overlay reads and writes, rollback and metering remain open. [Namespace derivations][namespace] |
| `0x010033` | `STATE_COUNT` | No | Open | The contract key namespace matched 202 pinned Rust WSV derivations, 122 accepted and 80 rejected. Declared-key checks, overlay reads and writes, rollback and metering remain open. [Namespace derivations][namespace] |
| `0x010034` | `STATE_MAP_KEY_AT` | Yes | Open | Requires the authenticated declared StateMap key schema and canonical key/path or scan-page validation. |
| `0x010035` | `STATE_VALUE_ENCODE` | Yes | Open | Requires the schema-bound atom codec, active sum and list layouts, graph materialization, and allocation preflight. |
| `0x010036` | `STATE_VALUE_DECODE` | Yes | Open | Requires the schema-bound atom codec, active sum and list layouts, graph materialization, and allocation preflight. |
| `0x010037` | `STATE_PATH_FROM_NAME` | Yes | Compared with Rust | 282 CoreHost executions with stock ICU NFC, malformed names or frames, exact fees and output allocation. [Typed data][typed] |
| `0x010038` | `STATE_SCAN` | No | Open | The contract key namespace matched 202 pinned Rust WSV derivations, 122 accepted and 80 rejected. Declared-key checks, overlay reads and writes, rollback and metering remain open. [Namespace derivations][namespace] |
| `0x01004E` | `JSON_BUILD` | Yes | Open | Requires the schema and word-table walker, including active sums, nested lists, exact pointer values, and canonical object output. |
| `0x010050` | `VALUE_ENCODE` | Yes | Open | Requires canonical entrypoint value-schema decoding, graph traversal, and checked publication of the typed record. |
| `0x010051` | `BLOB_CONCAT` | Yes | Compared with Rust | Signed byte-value cases, including invalid operands and gas. [Value corpus][contracts] |
| `0x010052` | `UTF8_VALIDATE` | Yes | Compared with Rust | Signed byte-value cases, including invalid operands and gas. [Value corpus][contracts] |
| `0x010053` | `VALUE_TO_STRING` | Yes | Open | 636 stock CoreHost executions matched: 185 renderings, failures, gas and descriptor size and depth boundaries, and 451 descriptor graphs with nominal enum/error layouts, named products and cursor key schemas. The node's funded capture under an allocation budget is not yet compared. [Scalar cases][scalar], [descriptor cases][descriptors] |
| `0x010100` | `INT_FROM_I64` | Yes | Compared with Rust | Signed and unsigned words, output allocation, stage exhaustion and memory. [Int constructors][constructors] |
| `0x010101` | `INT_FROM_U64` | Yes | Compared with Rust | Signed and unsigned words, output allocation, stage exhaustion and memory. [Int constructors][constructors] |
| `0x010102` | `INT_TO_I64` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x010103` | `INT_TO_U64` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x010104` | `INT_NEG` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010105` | `INT_ADD` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010106` | `INT_SUB` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010107` | `INT_MUL` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010108` | `INT_DIV` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010109` | `INT_REM` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01010A` | `INT_EQ` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x01010B` | `INT_NE` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x01010C` | `INT_LT` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x01010D` | `INT_LE` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x01010E` | `INT_GT` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x01010F` | `INT_GE` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x010110` | `INT_WRAP_NEG` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010111` | `INT_WRAP_ADD` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010112` | `INT_WRAP_SUB` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010113` | `INT_WRAP_MUL` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010114` | `INT_ISQRT` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010115` | `INT_ABS` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010116` | `INT_MIN` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010117` | `INT_MAX` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010118` | `INT_DIV_CEIL` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010119` | `INT_GCD` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01011A` | `INT_MEAN` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010120` | `DECIMAL_FROM_INT` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010121` | `DECIMAL_NEG` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010122` | `DECIMAL_ADD` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010123` | `DECIMAL_SUB` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010124` | `DECIMAL_MUL` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010125` | `DECIMAL_DIV_EXACT` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010126` | `DECIMAL_DIV_ROUND` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010127` | `DECIMAL_EQ` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010128` | `DECIMAL_NE` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010129` | `DECIMAL_LT` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01012A` | `DECIMAL_LE` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01012B` | `DECIMAL_GT` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01012C` | `DECIMAL_GE` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01012D` | `DECIMAL_TO_INT_EXACT` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01012E` | `DECIMAL_TO_INT_TRUNC` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01012F` | `DECIMAL_TO_INT_ROUND` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010130` | `DECIMAL_MUL_DIV_ROUND` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010140` | `QUANTITY_FROM_INT` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010141` | `QUANTITY_FROM_DECIMAL` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010142` | `QUANTITY_TO_DECIMAL` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010143` | `QUANTITY_ADD` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010144` | `QUANTITY_SUB` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010145` | `QUANTITY_MUL_DECIMAL` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010146` | `QUANTITY_DIV_DECIMAL_EXACT` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010147` | `QUANTITY_DIV_DECIMAL_ROUND` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010148` | `QUANTITY_RATIO_EXACT` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010149` | `QUANTITY_RATIO_ROUND` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01014A` | `QUANTITY_EQ` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01014B` | `QUANTITY_NE` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01014C` | `QUANTITY_LT` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01014D` | `QUANTITY_LE` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01014E` | `QUANTITY_GT` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x01014F` | `QUANTITY_GE` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010150` | `QUANTITY_MUL_DIV_ROUND` | Yes | Compared with Rust | Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes] |
| `0x010160` | `JSON_GET_INT` | Yes | Compared with Rust | Matched missing, valid and type-invalid fields, canonical conversions, nullable result handles, gas boundaries and memory faults, including partial publication on failed handle allocation. [Typed data][typed] |
| `0x010161` | `JSON_GET_DECIMAL` | Yes | Compared with Rust | Matched missing, valid and type-invalid fields, canonical conversions, nullable result handles, gas boundaries and memory faults, including partial publication on failed handle allocation. [Typed data][typed] |
| `0x010162` | `JSON_GET_QUANTITY` | Yes | Compared with Rust | Matched missing, valid and type-invalid fields, canonical conversions, nullable result handles, gas boundaries and memory faults, including partial publication on failed handle allocation. [Typed data][typed] |
| `0x010166` | `JSON_GET_STRING` | Yes | Compared with Rust | Matched missing, valid and type-invalid fields, canonical conversions, nullable result handles, gas boundaries and memory faults, including partial publication on failed handle allocation. [Typed data][typed] |
| `0x010167` | `JSON_GET_BOOL` | Yes | Compared with Rust | Matched missing, valid and type-invalid fields, canonical conversions, nullable result handles, gas boundaries and memory faults, including partial publication on failed handle allocation. [Typed data][typed] |
| `0x010200` | `SET_ASSET_TRANSFER_AVAILABILITY` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010201` | `SET_ASSET_TRANSFER_DAILY_LIMIT` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010202` | `SET_ASSET_HOLDING_LIMIT` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010210` | `ACCOUNT_RECOVERY_PROPOSE` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010211` | `ACCOUNT_RECOVERY_APPROVE` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010212` | `ACCOUNT_RECOVERY_CANCEL` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010213` | `ACCOUNT_RECOVERY_FINALIZE` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010220` | `ASSET_LOCK_OPEN` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010221` | `ASSET_LOCK_DRAWDOWN` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010222` | `ASSET_LOCK_CANCEL` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010223` | `ASSET_LOCK_EXPIRE` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010224` | `ASSET_UID_HOLDING_QUOTE` | No | Open | Missing metered ledger lookup and result encoding. |
| `0x010225` | `TRANSFER_TO_LINKED_FI` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010226` | `ASSET_LOCK_DRAWDOWN_WATERFALL` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010227` | `ASSET_LOCK_CANCEL_WATERFALL` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010228` | `ASSET_LOCK_EXPIRE_WATERFALL` | No | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x010229` | `ASSET_FI_LINK_REVISION` | No | Open | Missing metered ledger lookup and result encoding. |
| `0x01022A` | `ASSET_SAME_UID` | No | Open | Missing metered ledger lookup and result encoding. |

## Pointer types

The common envelope records a big-endian type and length, version 1, payload and marked Iroha digest. The Rust comparison exercises all assigned IDs and rejection of malformed envelopes and unassigned IDs. Payload interpretation belongs to the consuming syscall. VM memory provenance and gas are covered by the host and literal execution suites. [Host corpus][host], [literal corpus][literals]

| ID | Rust name | Envelope and type policy | Evidence | Deployable literal payload |
| --- | --- | --- | --- | --- |
| `0x0001` | `AccountId` | Compared with Rust | [Pointer envelope corpus][pointers] | Open for other controllers. Single Ed25519 compared. [Artifact cases][admission] |
| `0x0002` | `AssetDefinitionId` | Compared with Rust | [Pointer envelope corpus][pointers] | Open. The deployable literal verifier still defers this structured payload. |
| `0x0003` | `Name` | Compared with Rust | [Pointer envelope corpus][pointers] | Open. The deployable literal verifier still defers this structured payload. |
| `0x0004` | `Json` | Compared with Rust | [Pointer envelope corpus][pointers] | Open. The deployable literal verifier still defers this structured payload. |
| `0x0005` | `NftId` | Compared with Rust | [Pointer envelope corpus][pointers] | Open. The deployable literal verifier still defers this structured payload. |
| `0x0006` | `Blob` | Compared with Rust | [Pointer envelope corpus][pointers] | Opaque bytes. [Artifact cases][admission] |
| `0x0007` | `AssetId` | Compared with Rust | [Pointer envelope corpus][pointers] | Open. The deployable literal verifier still defers this structured payload. |
| `0x0008` | `DomainId` | Compared with Rust | [Pointer envelope corpus][pointers] | Open. The deployable literal verifier still defers this structured payload. |
| `0x0009` | `NoritoBytes` | Compared with Rust | [Pointer envelope corpus][pointers] | Opaque bytes. [Artifact cases][admission] |
| `0x000A` | `DataSpaceId` | Compared with Rust | [Pointer envelope corpus][pointers] | Canonical typed payload compared. [Artifact cases][admission] |
| `0x000B` | `AxtDescriptor` | Compared with Rust | [Pointer envelope corpus][pointers] | Open. The deployable literal verifier still defers this structured payload. |
| `0x000D` | `ProofBlob` | Compared with Rust | [Pointer envelope corpus][pointers] | Open. The deployable literal verifier still defers this structured payload. |
| `0x000E` | `SoracloudRequest` | Compared with Rust | [Pointer envelope corpus][pointers] | Open. The deployable literal verifier still defers this structured payload. |
| `0x000F` | `SoracloudResponse` | Compared with Rust | [Pointer envelope corpus][pointers] | Open. The deployable literal verifier still defers this structured payload. |
| `0x0010` | `Quantity` | Compared with Rust | [Pointer envelope corpus][pointers] | Canonical typed payload compared. [Artifact cases][admission] |
| `0x0011` | `Int` | Compared with Rust | [Pointer envelope corpus][pointers] | Canonical typed payload compared. [Artifact cases][admission] |
| `0x0012` | `Decimal` | Compared with Rust | [Pointer envelope corpus][pointers] | Canonical typed payload compared. [Artifact cases][admission] |
| `0x0013` | `AxtAnchoredSpendV1` | Compared with Rust | [Pointer envelope corpus][pointers] | Open. The deployable literal verifier still defers this structured payload. |

## Reproduction

Run from the Makoto `ivm` package. Omit `--check` to regenerate this file.

```sh
python3 conformance/abi_v1_coverage.py --iroha /path/to/iroha --check
```

[opcodes]: ../conformance/opcode_aliases/compare.py
[public-input]: ../conformance/public_input_cases.rs
[diag]: ../conformance/debug_cases.rs
[sm2]: ../conformance/sm2_cases.rs
[json]: ../conformance/typed_data/json_codec_cases.py
[numerics]: ../conformance/numeric/compare.py
[typed]: ../conformance/typed_data/compare.py
[register-path]: ../conformance/register_merkle_cases.rs
[query-witness]: ../conformance/typed_data/query_registry_fixtures.rs
[supply]: ../conformance/ledger_supply/compare.py
[core-input]: ../conformance/core_input_cases.rs
[signed-input]: ../conformance/contracts.rs
[memory-path]: ../conformance/memory_merkle_cases.rs
[standalone-proof]: ../conformance/standalone_proof_cases.rs
[host]: ../conformance/host.rs
[literals]: ../conformance/literals.rs
[contracts]: ../conformance/contracts.rs
[clock]: ../conformance/compare_contracts.py
[aead]: ../conformance/sm4_cases.rs
[signatures]: ../conformance/signature_cases.rs
[chain]: ../conformance/chain_id/compare.py
[identity]: ../conformance/deployed_identity/compare.py
[authority]: ../conformance/authority/compare.py
[constructors]: ../conformance/int_words/compare.py
[arguments]: ../conformance/typed_arguments.rs
[pointers]: ../../ivm_abi/conformance/reference.rs
[admission]: ../../ivm_artifact_admission/conformance/reference.rs
[digests]: ../conformance/digest_cases.rs
[int-scalar]: ../conformance/int_comparisons/compare.py
[depth]: ../conformance/ledger_depth/compare.py
[frames]: root-frames.md
[transfer]: ../conformance/ledger_transfer/compare.py
[namespace]: ../conformance/state_namespace/compare.py
[call-binding]: ../conformance/contract_call_binding/compare.py
[access]: ../conformance/entry_access/compare.py
[balance]: ../conformance/ledger_balance/compare.py
[scalar]: ../conformance/typed_data/large/scalar_cases.py
[descriptors]: ../conformance/typed_data/large/descriptor_cases.py
