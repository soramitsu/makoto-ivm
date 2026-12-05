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
    "GET_AUTHORITY SYSVAR_AUTHORITY": "The single-Ed25519 binding matches Rust. Other AccountId controllers need encoding and gas comparison. [Authority corpus][authority]",
    "SYSVAR_ENTRYPOINT": "The selected entrypoint matches for the registered fixture. The host stores up to 64 selector bytes. Longer admitted names need support or a proven Rust bound. [Deployed identity corpus][identity]",
    "SET_SMARTCONTRACT_EXECUTION_DEPTH": "248 generic CoreHost comparisons cover instruction records, gas and output limits. Contract subject and entrypoint authorization, and other account controllers, remain open. [Ledger depth cases][depth]",
    "DECODE_ARGUMENT_RECORD": "Root entry binds prepared Boolean records. The explicit syscall and its general schema decoder need dispatch and comparison. [Prepared argument corpus][arguments]",
    "CALL_CONTRACT": "Root frame reservation and entry gas match Rust. Child binding, frame memory, child gas, rollback and result transfer remain open. [Root frame cases][frames]",
    "SMARTCONTRACT_EXECUTE_INSTRUCTION": "Missing baseline operation-tag validation, original attachment custody and metered instruction handoff.",
    "VERIFY_PROOF": "Missing metered host dispatch to the proof verifier. The signed corpus exercises delegation. [Signed cases][contracts]",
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

The syscall IDs and names come from the metadata behind Rust's `abi_syscall_list()`. The generic column applies its separate `GENERIC_PROGRAM_DENIED_SYSCALLS_V1` list. Both generic and deployed programs reject unassigned IDs. The pointer table follows `ABI_V1_POINTER_TYPES`. Generation checks both tables against Rust's golden tests. Admission of a number alone provides no execution evidence.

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
