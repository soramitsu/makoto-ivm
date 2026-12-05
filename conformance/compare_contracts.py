"""Run signed Rust contract artifacts in the Makoto baseline IVM."""
import argparse
import json
from importlib import util
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def dependency_graph(root):
    deps = root.parent
    fingerprints = deps.parent / ".fingerprint"
    chosen = {}
    queue = [root.stem.removeprefix("lib")]
    while queue:
        build = queue.pop()
        name = build.rsplit("-", 1)[0]
        if build in chosen:
            continue
        chosen[build] = name
        fp = fingerprints / build
        record = fp / ("lib-" + name + ".json")
        if not record.is_file():
            continue
        for _, crate, _, stamp in json.loads(record.read_bytes())["deps"]:
            if crate not in {"ivm_abi", "iroha_data_model", "iroha_crypto", "norito", "iroha_allocation"}:
                continue
            stamp_hex = stamp.to_bytes(8, "little").hex()
            for candidate in fingerprints.glob("*/lib-" + crate):
                if candidate.read_text().strip() == stamp_hex:
                    queue.append(candidate.parent.name)
                    break
    return {crate: deps / ("lib" + build + ".rlib") for build, crate in chosen.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iroha", type=Path, required=True)
    parser.add_argument("--ivm-rlib", type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--rustc", default="rustc")
    parser.add_argument("--compiler-deps", type=Path, help="also run the reference interpreter from these compiler rlibs")
    parser.add_argument("--compiler-rustc", default="rustc")
    parser.add_argument("--iroha-core-rlib", type=Path, help="stock ledger host for signed public input tests")
    selected = parser.add_mutually_exclusive_group()
    selected.add_argument("--signed-public-inputs", action="store_true", help="exercise public inputs at authenticated contract entrypoints")
    selected.add_argument("--child-access", action="store_true", help="reject signed empty-access descriptors containing a dynamic child call")
    selected.add_argument("--termination", action="store_true", help="run protected EXIT and ABORT cases")
    selected.add_argument("--sm4-ccm", action="store_true", help="run signed CCM calls and gas controls")
    selected.add_argument("--int-words", action="store_true", help="run signed scalar Int construction and stage-exhaustion controls")
    selected.add_argument("--root-frames", action="store_true", help="compare signed root frame sizes, stack extents and bitmap gas")
    selected.add_argument("--int-comparisons", action="store_true", help="run signed Int comparisons using indexed literal pointers")
    selected.add_argument("--chain-id", action="store_true", help="run signed chain-ID reads and allocation boundaries")
    selected.add_argument("--arguments", action="store_true", help="test signed entries with prepared canonical Boolean records")
    selected.add_argument("--sm4-gcm", action="store_true", help="run signed GCM calls and gas controls")
    args = parser.parse_args()
    root = args.iroha.resolve(strict=True)
    ivm = args.ivm_rlib.resolve(strict=True)
    if args.arguments:
        package = HERE / "arguments"
        binary_name = "typed_argument_cases"
        memory_bytes = 144
    else:
        package = HERE / "contracts"
        binary_name = "contract_cases"
        memory_bytes = 272 if args.signed_public_inputs else 176
    with tempfile.TemporaryDirectory() as temp:
        build = Path(temp)
        if args.arguments:
            combined = HERE / "typed_arguments.rs"
        else:
            fixture = (root / "crates/iroha_core/tests/contract_execution_header_binding.rs").read_text()
            start = fixture.index("fn contract_artifact() -> Vec<u8> {")
            end = fixture.index("\n}", start) + 2
            combined = build / "contracts.rs"
            combined.write_text((HERE / "contracts.rs").read_text() + "\n" + fixture[start:end] + "\n")
        cmd = [args.rustc, "--edition=2024", "-L", f"dependency={ivm.parent}"]
        linked = set()
        if args.signed_public_inputs:
            if args.iroha_core_rlib is None:
                parser.error("--signed-public-inputs requires --iroha-core-rlib")
            spec = util.spec_from_file_location("ledger_depth", HERE / "ledger_depth/compare.py")
            depth = util.module_from_spec(spec)
            spec.loader.exec_module(depth)
            cmd = depth.rust_command(args.iroha_core_rlib.resolve(strict=True), ivm)
            cmd[0] = args.rustc
            cmd.extend(["--cfg", "ledger_inputs"])
            linked = {"ivm", "iroha_core", "iroha_data_model"}
            # Resolve the StatePath type from the exact data-model fingerprint used by this host.
            model = dependency_graph(ivm)["iroha_data_model"]
            stamps = ivm.parent.parent / ".fingerprint"
            for _, name, _, stamp in json.loads((stamps / model.stem[3:] / "lib-iroha_data_model.json").read_bytes())["deps"]:
                if name == "iroha_model_base":
                    fp, = [f for f in stamps.glob("*/lib-" + name) if f.read_text().strip() == stamp.to_bytes(8,"little").hex()]
                    cmd += ["--extern", f"{name}={ivm.parent / ('lib' + fp.parent.name + '.rlib')}"]
            core_context = (HERE / "core_input_context.rs").read_text()
            with combined.open("a") as out:
                out.write("\nmod core_input_context {\n" + core_context + "\n}\n")
        for name, path in dependency_graph(ivm).items():
            if name in linked:
                continue
            cmd += ["--extern", f"{name}={path}"]
        binary = build / "rust-contracts"
        subprocess.run([*cmd, combined, "-o", binary], check=True)
        selection = ["--sm4-ccm"] if args.sm4_ccm else ["--sm4-gcm"] if args.sm4_gcm else []
        if args.child_access:
            selection = ["--child-access"]
        if args.signed_public_inputs:
            selection = ["--signed-public-inputs"]
        if args.int_words:
            selection = ["--int-words"]
        if args.root_frames:
            selection = ["--root-frames"]
        if args.int_comparisons:
            selection = ["--int-comparisons"]
        if args.termination:
            selection = ["--termination"]
        if args.chain_id:
            selection = ["--chain-id"]
        stock = subprocess.run([binary, *selection], capture_output=True)
        if stock.returncode:
            raise ValueError(stock.stderr.decode())
        wanted = int(stock.stderr.splitlines()[-1])
    subprocess.run([args.kamotsu.resolve(strict=True), "--package", package, "build"], check=True)
    actual = subprocess.run([package / "target/debug" / binary_name], input=stock.stdout,
                            capture_output=True, env={**os.environ, "PATH": ""})
    if actual.returncode or actual.stdout.strip() != str(wanted).encode():
        raise ValueError((actual.returncode, actual.stdout, actual.stderr))
    print(f"{wanted} Rust signed contract executions and controls matched checked-native Makoto.", flush=True)
    if args.compiler_deps:
        deps = args.compiler_deps.resolve(strict=True)
        with tempfile.TemporaryDirectory() as temp:
            binary = Path(temp) / "contract-interpreter"
            cmd = [args.compiler_rustc, "--edition=2024", "-O", "-L", f"dependency={deps}"]
            for crate in ["kamotsu", "makoto_core", "makoto_interp"]:
                rlib, = deps.glob(f"lib{crate}-*.rlib")
                cmd += ["--extern", f"{crate}={rlib}"]
            subprocess.run([*cmd, HERE / "contract_interpreter.rs", "-o", binary], check=True)
            result = subprocess.run([binary, package, str(memory_bytes)], input=stock.stdout, capture_output=True)
            if result.returncode or result.stdout.strip() != str(wanted).encode():
                raise ValueError((result.returncode, result.stdout, result.stderr))
            print(f"{wanted} Rust signed contract executions and controls matched the Makoto reference interpreter.")


if __name__ == "__main__":
    main()
