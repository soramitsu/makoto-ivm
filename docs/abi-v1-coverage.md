# Baseline IVM host coverage (`abi.v1`)

243 syscalls appear in the Rust baseline. 37 have differential execution evidence at the scope given below and 206 are open. 18 of 18 pointer types have differential evidence for ID, envelope and policy. The peer still requires the open host semantics and contract execution paths before declaring this profile.

The syscall IDs and names come from the metadata behind Rust's `abi_syscall_list()`. The generic column applies its separate `GENERIC_PROGRAM_DENIED_SYSCALLS_V1` list. Both generic and deployed programs reject unassigned IDs. The pointer table follows `ABI_V1_POINTER_TYPES`. Generation checks both tables against Rust's golden tests. Admission of a number alone provides no execution evidence.

## Syscalls

| ID | Rust name | Generic program allowed | State | Evidence or remaining work |
| --- | --- | --- | --- | --- |
| `0x000000` | `DEBUG_PRINT` | Yes | Open | Missing host handler and Rust execution comparison. |
| `0x000001` | `EXIT` | Yes | Compared with Rust | Generic termination and the unfinished protected return. Both encodings, gas boundaries, PC, cycles and preserved r10. [Host corpus][host], [signed termination][contracts] |
| `0x000002` | `ABORT` | Yes | Compared with Rust | Generic termination and the unfinished protected return. Both encodings, gas boundaries, PC, cycles and preserved r10. [Host corpus][host], [signed termination][contracts] |
| `0x000003` | `DEBUG_LOG` | Yes | Open | Missing host handler and Rust execution comparison. |
| `0x000004` | `CONTRACT_ABORT` | Yes | Open | Missing host handler and Rust execution comparison. |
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
| `0x000022` | `MINT_ASSET` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000023` | `BURN_ASSET` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000024` | `TRANSFER_V1` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000025` | `NFT_MINT_ASSET` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000026` | `NFT_TRANSFER_ASSET` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000027` | `NFT_SET_METADATA` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000028` | `NFT_BURN_ASSET` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x000029` | `TRANSFER_V1_BATCH_BEGIN` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x00002A` | `TRANSFER_V1_BATCH_END` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x00002B` | `TRANSFER_V1_BATCH_APPLY` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
| `0x00002C` | `TRANSFER_ASSET_SCOPED` | Yes | Open | Missing typed operand validation, gas and ledger operation handoff. |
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
| `0x000050` | `STATE_GET` | No | Open | Missing contract-state namespace, overlay access and metering. |
| `0x000051` | `STATE_SET` | No | Open | Missing contract-state namespace, overlay access and metering. |
| `0x000052` | `STATE_DEL` | No | Open | Missing contract-state namespace, overlay access and metering. |
| `0x000056` | `BUILD_PATH_KEY_NORITO` | Yes | Open | Missing host handler and Rust execution comparison. |
| `0x000057` | `JSON_ENCODE` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x000058` | `JSON_DECODE` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x000059` | `SCHEMA_ENCODE` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x00005A` | `SCHEMA_DECODE` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x00005B` | `SCHEMA_INFO` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x00005C` | `NAME_DECODE` | Yes | Open | Missing host handler and Rust execution comparison. |
| `0x00005D` | `POINTER_TO_NORITO` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x00005E` | `POINTER_FROM_NORITO` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x00005F` | `TLV_EQ` | Yes | Compared with Rust | Signed byte-value cases, including invalid operands and gas. [Value corpus][contracts] |
| `0x000060` | `ZK_VOTE_VERIFY_BALLOT` | Yes | Open | Missing proof or witness host dispatch and metering. |
| `0x000061` | `ZK_VOTE_VERIFY_TALLY` | Yes | Open | Missing proof or witness host dispatch and metering. |
| `0x000062` | `ZK_ROOTS_GET` | Yes | Open | Missing proof or witness host dispatch and metering. |
| `0x000063` | `ZK_VOTE_GET_TALLY` | Yes | Open | Missing proof or witness host dispatch and metering. |
| `0x000064` | `ZK_VERIFY_BATCH` | Yes | Open | Missing proof or witness host dispatch and metering. |
| `0x000066` | `VRF_VERIFY` | Yes | Open | Missing proof or witness host dispatch and metering. |
| `0x000067` | `VRF_VERIFY_BATCH` | Yes | Open | Missing proof or witness host dispatch and metering. |
| `0x000077` | `TLV_LEN` | Yes | Compared with Rust | Owned memory, indexed literals, memory faults and fee boundaries. [Host corpus][host], [literal corpus][literals] |
| `0x000079` | `JSON_GET_JSON` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x00007A` | `JSON_GET_NAME` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x00007B` | `JSON_GET_ACCOUNT_ID` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x00007C` | `JSON_GET_NFT_ID` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x00007D` | `JSON_GET_BLOB_HEX` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x00007E` | `VRF_EPOCH_SEED` | Yes | Open | Missing proof or witness host dispatch and metering. |
| `0x000080` | `JSON_GET_ASSET_DEFINITION_ID` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x000081` | `JSON_OBJECT` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x000082` | `JSON_SET_I64` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x000083` | `JSON_SET_ACCOUNT_ID` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x000090` | `SM3_HASH` | Yes | Compared with Rust | 42 Rust executions per algorithm. Both encodings, inaccessible or corrupt operands, exact gas, allocator and digest bytes. [Digest cases][digests] |
| `0x000091` | `SM2_VERIFY` | Yes | Open | Missing host handler and Rust execution comparison. |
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
| `0x0000A2` | `CREATE_NFTS_FOR_ALL_USERS` | Yes | Open | Missing host handler and Rust execution comparison. |
| `0x0000A3` | `SET_SMARTCONTRACT_EXECUTION_DEPTH` | Yes | Open | 248 generic CoreHost comparisons cover instruction records, gas and output limits. Contract subject and entrypoint authorization, and other account controllers, remain open. [Ledger depth cases][depth] |
| `0x0000A4` | `GET_AUTHORITY` | Yes | Open | The single-Ed25519 binding matches Rust. Other AccountId controllers need encoding and gas comparison. [Authority corpus][authority] |
| `0x0000A5` | `SUBSCRIPTION_BILL` | Yes | Open | Missing host handler and Rust execution comparison. |
| `0x0000A6` | `SUBSCRIPTION_RECORD_USAGE` | Yes | Open | Missing host handler and Rust execution comparison. |
| `0x0000A7` | `RESOLVE_ACCOUNT_ALIAS` | Yes | Open | Missing metered ledger lookup and result encoding. |
| `0x0000A8` | `CURRENT_TIME_MS` | Yes | Compared with Rust | Default and bound block context, both encodings where applicable, and low gas. [Clock corpus][clock] |
| `0x0000A9` | `CALL_CONTRACT` | No | Open | Root frame reservation and entry gas match Rust. Child binding, frame memory, child gas, rollback and result transfer remain open. [Root frame cases][frames] |
| `0x0000AA` | `EMIT_CONTRACT_EVENT` | No | Open | Missing host handler and Rust execution comparison. |
| `0x0000B0` | `AXT_BEGIN` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000B1` | `AXT_TOUCH` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000B2` | `AXT_COMMIT` | Yes | Open | Missing service-specific host dispatch and effect accounting. |
| `0x0000B3` | `VERIFY_DS_PROOF` | Yes | Open | Missing host handler and Rust execution comparison. |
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
| `0x0000F1` | `GET_PUBLIC_INPUT` | Yes | Open | Missing host handler and Rust execution comparison. |
| `0x0000F4` | `EXECUTION_SUMMARY` | Yes | Open | Missing host handler and Rust execution comparison. |
| `0x0000F5` | `GROW_HEAP` | Yes | Compared with Rust | Standalone DefaultHost, including allocation and output limits. [Host corpus][host] |
| `0x0000F6` | `VERIFY_PROOF` | Yes | Open | Missing metered host dispatch to the proof verifier. The signed corpus exercises delegation. [Signed cases][contracts] |
| `0x0000F7` | `GET_MERKLE_PATH` | Yes | Open | Missing host handler and Rust execution comparison. |
| `0x0000F8` | `PRIVATE_NUMERIC_VALCOM` | Yes | Open | Missing proof or witness host dispatch and metering. |
| `0x0000F9` | `GET_ACCOUNT_BALANCE` | Yes | Open | Missing metered ledger lookup and result encoding. |
| `0x0000FA` | `GET_MERKLE_COMPACT` | Yes | Open | Missing host handler and Rust execution comparison. |
| `0x0000FC` | `VERIFY_SIGNATURE` | Yes | Compared with Rust | Ed25519, secp256k1 and ML-DSA-65, including changed messages, malformed operands and gas. [Signature corpus][signatures] |
| `0x0000FD` | `GET_PRIVATE_INPUT` | Yes | Open | Missing proof or witness host dispatch and metering. |
| `0x0000FE` | `COMMIT_OUTPUT` | Yes | Compared with Rust | Standalone DefaultHost, including allocation and output limits. [Host corpus][host] |
| `0x0000FF` | `GET_REGISTER_MERKLE_COMPACT` | Yes | Open | Missing host handler and Rust execution comparison. |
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
| `0x010027` | `SYSVAR_CONTRACT_SUBJECT` | No | Open | Missing host handler and Rust execution comparison. |
| `0x010028` | `NORMALIZE_NORITO_BYTES` | Yes | Compared with Rust | Signed byte-value cases, including invalid operands and gas. [Value corpus][contracts] |
| `0x010031` | `STATE_HAS` | No | Open | Missing contract-state namespace, overlay access and metering. |
| `0x010032` | `STATE_LEN` | No | Open | Missing contract-state namespace, overlay access and metering. |
| `0x010033` | `STATE_COUNT` | No | Open | Missing contract-state namespace, overlay access and metering. |
| `0x010034` | `STATE_MAP_KEY_AT` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x010035` | `STATE_VALUE_ENCODE` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x010036` | `STATE_VALUE_DECODE` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x010037` | `STATE_PATH_FROM_NAME` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x010038` | `STATE_SCAN` | No | Open | Missing contract-state namespace, overlay access and metering. |
| `0x01004E` | `JSON_BUILD` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x010050` | `VALUE_ENCODE` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x010051` | `BLOB_CONCAT` | Yes | Compared with Rust | Signed byte-value cases, including invalid operands and gas. [Value corpus][contracts] |
| `0x010052` | `UTF8_VALIDATE` | Yes | Compared with Rust | Signed byte-value cases, including invalid operands and gas. [Value corpus][contracts] |
| `0x010053` | `VALUE_TO_STRING` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x010100` | `INT_FROM_I64` | Yes | Compared with Rust | Signed and unsigned words, output allocation, stage exhaustion and memory. [Int constructors][constructors] |
| `0x010101` | `INT_FROM_U64` | Yes | Compared with Rust | Signed and unsigned words, output allocation, stage exhaustion and memory. [Int constructors][constructors] |
| `0x010102` | `INT_TO_I64` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x010103` | `INT_TO_U64` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x010104` | `INT_NEG` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010105` | `INT_ADD` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010106` | `INT_SUB` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010107` | `INT_MUL` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010108` | `INT_DIV` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010109` | `INT_REM` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01010A` | `INT_EQ` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x01010B` | `INT_NE` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x01010C` | `INT_LT` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x01010D` | `INT_LE` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x01010E` | `INT_GT` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x01010F` | `INT_GE` | Yes | Compared with Rust | Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts] |
| `0x010110` | `INT_WRAP_NEG` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010111` | `INT_WRAP_ADD` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010112` | `INT_WRAP_SUB` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010113` | `INT_WRAP_MUL` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010114` | `INT_ISQRT` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010115` | `INT_ABS` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010116` | `INT_MIN` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010117` | `INT_MAX` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010118` | `INT_DIV_CEIL` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010119` | `INT_GCD` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01011A` | `INT_MEAN` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010120` | `DECIMAL_FROM_INT` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010121` | `DECIMAL_NEG` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010122` | `DECIMAL_ADD` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010123` | `DECIMAL_SUB` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010124` | `DECIMAL_MUL` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010125` | `DECIMAL_DIV_EXACT` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010126` | `DECIMAL_DIV_ROUND` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010127` | `DECIMAL_EQ` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010128` | `DECIMAL_NE` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010129` | `DECIMAL_LT` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01012A` | `DECIMAL_LE` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01012B` | `DECIMAL_GT` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01012C` | `DECIMAL_GE` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01012D` | `DECIMAL_TO_INT_EXACT` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01012E` | `DECIMAL_TO_INT_TRUNC` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01012F` | `DECIMAL_TO_INT_ROUND` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010130` | `DECIMAL_MUL_DIV_ROUND` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010140` | `QUANTITY_FROM_INT` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010141` | `QUANTITY_FROM_DECIMAL` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010142` | `QUANTITY_TO_DECIMAL` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010143` | `QUANTITY_ADD` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010144` | `QUANTITY_SUB` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010145` | `QUANTITY_MUL_DECIMAL` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010146` | `QUANTITY_DIV_DECIMAL_EXACT` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010147` | `QUANTITY_DIV_DECIMAL_ROUND` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010148` | `QUANTITY_RATIO_EXACT` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010149` | `QUANTITY_RATIO_ROUND` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01014A` | `QUANTITY_EQ` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01014B` | `QUANTITY_NE` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01014C` | `QUANTITY_LT` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01014D` | `QUANTITY_LE` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01014E` | `QUANTITY_GT` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x01014F` | `QUANTITY_GE` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010150` | `QUANTITY_MUL_DIV_ROUND` | Yes | Open | Missing numeric host dispatch and staged gas comparison. |
| `0x010160` | `JSON_GET_INT` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x010161` | `JSON_GET_DECIMAL` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x010162` | `JSON_GET_QUANTITY` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x010166` | `JSON_GET_STRING` | Yes | Open | Missing typed data handler, validation and gas comparison. |
| `0x010167` | `JSON_GET_BOOL` | Yes | Open | Missing typed data handler, validation and gas comparison. |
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
