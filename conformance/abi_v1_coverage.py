"""Generate the baseline host work list from the Rust ABI and its two golden tests."""

import argparse
from collections import Counter
from pathlib import Path
import re


OUTPUT = Path(__file__).resolve().parents[1] / "docs" / "abi-v1-coverage.md"
COMPARED = "Compared with Rust"
OPEN = "Open"

# Qualification is explicit so a new Rust assignment always starts open.
# Each label below is a Markdown reference to a differential in the generated table.
COMPARISONS = {
    "JSON_GET_NFT_ID": "316 stock CoreHost executions for canonical NFT identifiers, Unicode business names and UTS 46 domain labels, Option allocation, failed operands and gas. [Typed data][typed]",
    "NAME_DECODE STATE_PATH_FROM_NAME": "282 CoreHost executions with stock ICU NFC, malformed names or frames, exact fees and output allocation. [Typed data][typed]",
    "JSON_GET_JSON JSON_GET_NAME JSON_GET_BLOB_HEX JSON_GET_STRING JSON_GET_BOOL JSON_GET_INT JSON_GET_DECIMAL JSON_GET_QUANTITY JSON_GET_ASSET_DEFINITION_ID": "Matched missing, valid and type-invalid fields, canonical conversions, nullable result handles, gas boundaries and memory faults, including partial publication on failed handle allocation. [Typed data][typed]",
    "JSON_SET_I64": "260 CoreHost executions over canonical Json/Name, signed word limits, fee boundaries, memory faults and output allocation. [Typed data][typed]",
    "SCHEMA_DECODE": "772 production CoreHost executions over the six registered type names including every query outer variant, unknown names, distinct quote/operand failures and both encodings. [Typed data][typed], [query witnesses][query-witness]",
    "GET_PUBLIC_INPUT": "772 executions across the standalone registry, production CoreHost and signed entrypoints. Includes exact TLVs, reserved trigger arguments, both encodings, fees and failures. [CoreHost public inputs][core-input], [signed invocation][signed-input]",
    "GET_MERKLE_PATH GET_MERKLE_COMPACT": "54 full-path and 162 compact guest executions over real image and memory leaves, partial stores, fee boundaries and both encodings. [Memory proof cases][memory-path]",
    "GET_REGISTER_MERKLE_COMPACT": "366 stock executions of full and truncated SHA-256 register proofs, invalid indices, partial memory writes, aliases and exact fees. [Register proof cases][register-path]",
    "QUANTITY_FROM_INT QUANTITY_FROM_DECIMAL QUANTITY_TO_DECIMAL QUANTITY_ADD QUANTITY_SUB QUANTITY_MUL_DECIMAL QUANTITY_DIV_DECIMAL_EXACT QUANTITY_DIV_DECIMAL_ROUND QUANTITY_RATIO_EXACT QUANTITY_RATIO_ROUND QUANTITY_EQ QUANTITY_NE QUANTITY_LT QUANTITY_LE QUANTITY_GT QUANTITY_GE QUANTITY_MUL_DIV_ROUND": "Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes]",
    "DECIMAL_FROM_INT DECIMAL_NEG DECIMAL_ADD DECIMAL_SUB DECIMAL_MUL DECIMAL_DIV_EXACT DECIMAL_DIV_ROUND DECIMAL_EQ DECIMAL_NE DECIMAL_LT DECIMAL_LE DECIMAL_GT DECIMAL_GE DECIMAL_TO_INT_EXACT DECIMAL_TO_INT_TRUNC DECIMAL_TO_INT_ROUND DECIMAL_MUL_DIV_ROUND": "Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes]",
    "INT_NEG INT_ADD INT_SUB INT_MUL INT_DIV INT_REM INT_WRAP_NEG INT_WRAP_ADD INT_WRAP_SUB INT_WRAP_MUL INT_ISQRT INT_ABS INT_MIN INT_MAX INT_DIV_CEIL INT_GCD INT_MEAN": "Exact full-width operations, staged debits, pointer and numeric fault order, registers and memory. Extended ID via SYSTEM. [Numeric executions][numerics], [SCALL aliases][opcodes]",
    "JSON_OBJECT": "70 CoreHost executions with allocator exhaustion, exact gas, both encodings and preserved memory. [Typed data][typed]",
    "POINTER_TO_NORITO POINTER_FROM_NORITO": "1,628 CoreHost executions across all 18 admitted nominal pointer types, strict numeric frames, invalid type or range, allocator effects and gas. [Typed data][typed]",
    "SCHEMA_INFO": "246 CoreHost executions against the stock registry, covering its registered lookups, unknown names, fees and output memory. [Schema cases][typed]",
    "DEBUG_PRINT DEBUG_LOG": "420 stock executions, including both encodings, public words, accepted and rejected TLVs, precise fees and unchanged guest state. [Diagnostics][diag]",
    "JSON_ENCODE JSON_DECODE": "1,056 stock CoreHost executions over canonical compact JSON, malformed frames, pointer provenance, fee boundaries, overlap and allocation failures. [JSON codecs][json]",
    "SM2_VERIFY": "276 stock executions with three SEC1 forms, default and explicit identities, success, rejection, pointer faults and gas boundaries. [SM2 cases][sm2]",
    "EXIT ABORT": "Generic termination and the unfinished protected return. Both encodings, gas boundaries, PC, cycles and preserved r10. [Host corpus][host], [signed termination][contracts]",
    "INT_EQ INT_NE INT_LT INT_LE INT_GT INT_GE INT_TO_I64 INT_TO_U64": "Public canonical Int operands through 64 bytes, staged gas, memory faults and scalar results. [Standalone numeric cases][int-scalar], [signed cases][contracts]",
    "SM3_HASH SHA256_HASH SHA3_HASH BLAKE2B256_HASH KECCAK256_HASH IROHA_HASH": "42 Rust executions per algorithm. Both encodings, inaccessible or corrupt operands, exact gas, allocator and digest bytes. [Digest cases][digests]",
    "ALLOC GROW_HEAP COMMIT_OUTPUT": "Standalone DefaultHost, including allocation and output limits. [Host corpus][host]",
    "TLV_LEN INPUT_PUBLISH_TLV": "Owned memory, indexed literals, memory faults and fee boundaries. [Host corpus][host], [literal corpus][literals]",
    "CURRENT_TIME_MS SYSVAR_BLOCK_HEIGHT SYSVAR_BLOCK_TIME_MS": "Default and bound block context, both encodings where applicable, and low gas. [Clock corpus][clock]",
    "TLV_EQ UTF8_VALIDATE BLOB_CONCAT NORMALIZE_NORITO_BYTES": "Signed byte-value cases, including invalid operands and gas. [Value corpus][contracts]",
    "SM4_CCM_SEAL SM4_CCM_OPEN": "Blob provenance, bad input, tag authentication and gas. [CCM cases][aead]",
    "SM4_GCM_SEAL SM4_GCM_OPEN": "Blob provenance, bad input, tag authentication and gas. [GCM cases][aead]",
    "VERIFY_SIGNATURE": "Ed25519, secp256k1 and ML-DSA-65, including changed messages, malformed operands and gas. [Signature corpus][signatures]",
    "SYSVAR_CHAIN_ID": "Bound and absent labels, output allocation, spill and gas. [Chain ID corpus][chain]",
    "SYSVAR_CONTRACT_ADDRESS": "Ledger-bound address, foreign and absent bindings, full returned Blob and gas. [Deployed identity corpus][identity]",
    "INT_FROM_I64 INT_FROM_U64": "Signed and unsigned words, output allocation, stage exhaustion and memory. [Int constructors][constructors]",
}

PARTIAL = {
    "MINT_ASSET BURN_ASSET": "392 generic production CoreHost executions matched typed native instructions, quote and output-budget faults. Other account controllers and deployed permission checks remain open. [Supply instructions][supply]",
    "TRANSFER_ASSET_SCOPED": "514 generic production CoreHost executions matched both encodings, four definition-policy contexts, explicit, zero, maximal and missing data space operands, malformed operands, gas and output-limit boundaries and the drained typed instructions. Other account controllers and deployed permission checks remain open. [Scoped transfers][transfer]",
    "GET_ACCOUNT_BALANCE": "330 generic production CoreHost executions over a real ledger view matched the exact lookup request, a host without a ledger view, present, absent and undecodable balances, the 1,000-unit minimum reserve, result publication, malformed operands and gas boundaries. Other account controllers and deployed entries remain open. [Balance lookups][balance]",
    "STATE_GET STATE_SET STATE_DEL STATE_HAS STATE_LEN STATE_COUNT STATE_SCAN": "The contract key namespace matched 202 pinned Rust WSV derivations, 122 accepted and 80 rejected. Declared-key checks, overlay reads and writes, rollback and metering remain open. [Namespace derivations][namespace]",
    "SCHEMA_ENCODE": "616 stock executions matched Order, Trade, query continuation and refusals. Remaining QueryRequest and QueryResponse input converters require implementation. [Typed data][typed]",
    "JSON_GET_ACCOUNT_ID JSON_SET_ACCOUNT_ID": "Canonical I105 display and decoding require the configured chain discriminator and all valid single-key and multisignature controllers. The existing model helper covers single Ed25519.",
    "VALUE_TO_STRING": "636 stock CoreHost executions matched: 185 renderings, failures, gas and descriptor size and depth boundaries, and 451 descriptor graphs with nominal enum/error layouts, named products and cursor key schemas. The node's funded capture under an allocation budget is not yet compared. [Scalar cases][scalar], [descriptor cases][descriptors]",
    "CONTRACT_ABORT": "Requires admitted signed error type and message tables plus the nominal abort record. Current signed entry binding accepts empty catalogs. [Contract admission][admission]",
    "BUILD_PATH_KEY_NORITO STATE_MAP_KEY_AT": "Requires the authenticated declared StateMap key schema and canonical key/path or scan-page validation.",
    "STATE_VALUE_ENCODE STATE_VALUE_DECODE": "Requires the schema-bound atom codec, active sum and list layouts, graph materialization, and allocation preflight.",
    "VALUE_ENCODE": "Requires canonical entrypoint value-schema decoding, graph traversal, and checked publication of the typed record.",
    "JSON_BUILD": "Requires the schema and word-table walker, including active sums, nested lists, exact pointer values, and canonical object output.",
    "CREATE_NFTS_FOR_ALL_USERS SUBSCRIPTION_BILL SUBSCRIPTION_RECORD_USAGE EMIT_CONTRACT_EVENT": "Requires ledger effects, transaction or contract binding, and execution metering.",
    "SYSVAR_CONTRACT_SUBJECT": "Requires the ledger-bound contract subject, canonical controller encoding and signed-context comparison.",
    "GET_PRIVATE_INPUT PRIVATE_NUMERIC_VALCOM": "Requires private register/memory tags, ZK-mode admission, typed private records and witness commitments.",
    "EXECUTION_SUMMARY": "Requires the baseline trace commitments, counters and serialized execution report from the running VM.",
    "VERIFY_DS_PROOF": "Requires the AXT data-space binding and its proof policy.",
    "VRF_EPOCH_SEED ZK_ROOTS_GET ZK_VOTE_GET_TALLY": "Requires epoch, root or election state supplied by the node; the standalone fallback alone cannot qualify the row.",
    "VRF_VERIFY VRF_VERIFY_BATCH": "Requires the canonical request, bound network identity, two BLS group variants and metered response/status publication.",
    "ZK_VOTE_VERIFY_BALLOT ZK_VOTE_VERIFY_TALLY ZK_VERIFY_BATCH": "Requires the configured proof envelope, verifier-key registry, gas schedule, resource limits and verified result context.",
    "GET_AUTHORITY SYSVAR_AUTHORITY": "The single-Ed25519 binding matches Rust. Other AccountId controllers need encoding and gas comparison. [Authority corpus][authority]",
    "SYSVAR_ENTRYPOINT": "The selected entrypoint matches for the registered fixture. The host stores up to 64 selector bytes. Longer admitted names need support or a proven Rust bound. [Deployed identity corpus][identity]",
    "SET_SMARTCONTRACT_EXECUTION_DEPTH": "248 generic CoreHost comparisons cover instruction records, gas and output limits. Contract subject and entrypoint authorization, and other account controllers, remain open. [Ledger depth cases][depth]",
    "DECODE_ARGUMENT_RECORD": "Root entry binds prepared Boolean records. The explicit syscall and its general schema decoder need dispatch and comparison. [Prepared argument corpus][arguments]",
    "CALL_CONTRACT": "Root frame reservation and entry gas match Rust. Canonical ContractCallBindingV1 decoding matches the pinned ABI, and a signed entry with complete empty access hints that reaches CALL_CONTRACT is refused before the VM changes. Descriptor quoting, child binding, frame memory, child gas, rollback and result transfer remain open. [Root frame cases][frames], [binding decoding][call-binding], [access admission][access], [signed refusals][contracts]",
    "SMARTCONTRACT_EXECUTE_INSTRUCTION": "Missing baseline operation-tag validation, original attachment custody and metered instruction handoff.",
    "VERIFY_PROOF": "436 standalone DefaultHost executions matched quoting, gas, pointer faults and the funded NotImplemented result. Node verification requires the authenticated envelope, policy, namespace, key, parameters and instance spans. [Standalone executions][standalone-proof], [signed delegation][contracts]",
}

POINTERS_COMPARED = set("""
    AccountId AssetDefinitionId Name Json NftId Blob AssetId DomainId NoritoBytes DataSpaceId
    AxtDescriptor ProofBlob SoracloudRequest SoracloudResponse Quantity Int Decimal AxtAnchoredSpendV1
""".split())


def array(text, declaration):
    """Read the Rust array initializer, keeping the order selected by the policy."""
    return text.split(declaration, 1)[1].split("= &[", 1)[1].split("];", 1)[0]


def read_surface(iroha):
    abi = iroha / "crates" / "ivm_abi" / "src"
    tests = iroha / "crates" / "ivm" / "tests"
    source = (abi / "syscalls.rs").read_text()
    constants = dict(re.findall(r"pub const SYSCALL_(\w+): u32 = ([0-9a-fA-Fx_]+);", source))
    metadata = array(source, "const ABI_V1_SYSCALL_METADATA:")
    pairs = re.findall(r'\(\s*SYSCALL_(\w+),\s*"(\w+)",?\s*\)', metadata)
    syscalls = [(int(constants[key], 0), name) for key, name in pairs]
    golden = array((tests / "abi_syscall_list_golden.rs").read_text(), "let golden:")
    if [key for key, _ in pairs] != re.findall(r"S::SYSCALL_(\w+),", golden):
        raise ValueError("ABI syscall metadata and Rust golden list differ")
    denied = set(re.findall(r"SYSCALL_(\w+),", array(source, "const GENERIC_PROGRAM_DENIED_SYSCALLS_V1:")))
    denied_ids = {int(constants[key], 0) for key in denied}
    if not denied_ids <= {number for number, _ in syscalls}:
        raise ValueError("generic denylist contains a non-baseline syscall")

    source = (abi / "pointer_abi.rs").read_text()
    enum = source.split("pub enum PointerType {", 1)[1].split("}", 1)[0]
    ids = dict(re.findall(r"(\w+) = (0x[0-9a-fA-F_]+),", enum))
    allowed = re.findall(r"PointerType::(\w+),", array(source, "const ABI_V1_POINTER_TYPES:"))
    pointers = [(int(ids[name], 0), name) for name in allowed]
    golden = array((tests / "pointer_type_ids_golden.rs").read_text(), "let expected:")
    expected = [(int(n, 0), name) for name, n in re.findall(r"\(P::(\w+), (0x[0-9a-fA-F_]+)\)", golden)]
    if pointers != expected:
        raise ValueError("allowed pointer types and Rust golden IDs differ")
    for rows in (syscalls, pointers):
        numbers = [number for number, _ in rows]
        if not rows or numbers != sorted(set(numbers)):
            raise ValueError("Rust numbers must be nonempty, unique and strictly increasing")
    return syscalls, denied_ids, pointers


def open_reason(n, name):
    if 0x10 <= n <= 0x47 or 0x10200 <= n <= 0x1022A and n not in (0x10224, 0x10229, 0x1022A):
        return "Missing typed operand validation, gas and ledger operation handoff."
    if n in (0x50, 0x51, 0x52, 0x10031, 0x10032, 0x10033, 0x10038):
        return "Missing contract-state namespace, overlay access and metering."
    if 0x10100 <= n <= 0x10150:
        return "Missing numeric host dispatch and staged gas comparison."
    if name.startswith(("ZK_", "VRF_")) or name in ("GET_PRIVATE_INPUT", "PRIVATE_NUMERIC_VALCOM"):
        return "Missing proof or witness host dispatch and metering."
    if name.startswith(("SORACLOUD_", "AXT_", "ESCROW_")):
        return "Missing service-specific host dispatch and effect accounting."
    if "QUERY" in name or n in (0xA7, 0xF9, 0x10224, 0x10229, 0x1022A):
        return "Missing metered ledger lookup and result encoding."
    if name.startswith(("JSON_", "SCHEMA_", "VALUE_", "STATE_", "POINTER_")):
        return "Missing typed data handler, validation and gas comparison."
    return "Missing host handler and Rust execution comparison."


def render(iroha):
    syscalls, denied_ids, pointers = read_surface(iroha)
    evidence = {}
    for status, groups in ((COMPARED, COMPARISONS), (OPEN, PARTIAL)):
        for names, note in groups.items():
            for name in names.split():
                if name in evidence:
                    raise ValueError(f"duplicate coverage decision for {name}")
                evidence[name] = (status, note)
    stale = evidence.keys() - {name for _, name in syscalls}
    if stale:
        raise ValueError(f"coverage names absent from the Rust ABI: {sorted(stale)}")
    syscall_rows = []
    counts = Counter()
    for n, name in syscalls:
        status, note = evidence.get(name, (OPEN, open_reason(n, name)))
        counts[status] += 1
        eligible = "No" if n in denied_ids else "Yes"
        syscall_rows.append(f"| `0x{n:06X}` | `{name}` | {eligible} | {status} | {note} |")
    pointer_rows = []
    for n, name in pointers:
        status = COMPARED if name in POINTERS_COMPARED else OPEN
        note = "[Pointer envelope corpus][pointers]" if status == COMPARED else "Missing envelope comparison."
        if name in {"Blob", "NoritoBytes"}:
            payload = "Opaque bytes. [Artifact cases][admission]"
        elif name in {"Int", "Decimal", "Quantity", "DataSpaceId"}:
            payload = "Canonical typed payload compared. [Artifact cases][admission]"
        elif name == "AccountId":
            payload = "Open for other controllers. Single Ed25519 compared. [Artifact cases][admission]"
        else:
            payload = "Open. The deployable literal verifier still defers this structured payload."
        pointer_rows.append(f"| `0x{n:04X}` | `{name}` | {status} | {note} | {payload} |")
    pointer_count = sum(name in POINTERS_COMPARED for _, name in pointers)
    return f"""# Baseline IVM host coverage (`abi.v1`)

{len(syscalls)} syscalls appear in the Rust baseline. {counts[COMPARED]} have differential execution evidence at the scope given below and {counts[OPEN]} are open. {pointer_count} of {len(pointers)} pointer types have differential evidence for ID, envelope and policy. The peer still requires the open host semantics and contract execution paths before declaring this profile.

The syscall IDs and names come from the metadata behind Rust's `abi_syscall_list()`. The generic column applies its separate `GENERIC_PROGRAM_DENIED_SYSCALLS_V1` list. Both generic and deployed programs reject unassigned IDs. The pointer table follows `ABI_V1_POINTER_TYPES`. Generation checks both tables against Rust's golden tests. Admission of a number alone provides no execution evidence. SCALL uses the low eight bits and SYSTEM uses 24. Extended IDs can execute only through SYSTEM. Both instruction forms for all 243 assignments were independently run through the real loader and VM at four gas units, including the low-byte aliases. [Opcode executions][opcodes]

## Syscalls

| ID | Rust name | Generic program allowed | State | Evidence or remaining work |
| --- | --- | --- | --- | --- |
""" + "\n".join(syscall_rows) + """

## Pointer types

The common envelope records a big-endian type and length, version 1, payload and marked Iroha digest. The Rust comparison exercises all assigned IDs and rejection of malformed envelopes and unassigned IDs. Payload interpretation belongs to the consuming syscall. VM memory provenance and gas are covered by the host and literal execution suites. [Host corpus][host], [literal corpus][literals]

| ID | Rust name | Envelope and type policy | Evidence | Deployable literal payload |
| --- | --- | --- | --- | --- |
""" + "\n".join(pointer_rows) + """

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
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iroha", type=Path, required=True, help="Rust reference checkout")
    parser.add_argument("--check", action="store_true", help="compare the checked-in table")
    args = parser.parse_args()
    result = render(args.iroha)
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text() != result:
            raise SystemExit("abi-v1-coverage.md is out of date")
    else:
        OUTPUT.parent.mkdir(exist_ok=True)
        OUTPUT.write_text(result)
    print(result.splitlines()[2])


if __name__ == "__main__":
    main()
