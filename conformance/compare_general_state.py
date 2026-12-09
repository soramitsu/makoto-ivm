"""Compare general contract State with the production iroha_core CoreHost.

Rust generates signed multi-state contracts, runs each case through CoreHost
with a durable World snapshot and output limits, and writes the expected
lines. The checked-native Makoto driver opens the same World as owner
openings and prints its own lines. Kind 0 lines must be identical. Kind 1
lines pin the local UnopenedState deferral (900), kind 2 the local admission
refusal (901), kind 3 a refused opening (902) and kind 4 the slot workspace
deferral (903); each Rust line is reported.
"""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from compare_contracts import dependency_graph  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iroha", type=Path, required=True)
    parser.add_argument("--ivm-rlib", type=Path, required=True)
    parser.add_argument("--core-rlib", type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--rustc", default="rustc")
    parser.add_argument("--keep", type=Path, help="write the Rust binary and case stream here")
    parser.add_argument("--suite", choices=["general", "order", "order-query", "traps", "contract", "hints"], default="general",
                        help="order: the mechanical State check-order cases")
    args = parser.parse_args()
    root = args.iroha.resolve(strict=True)
    ivm = args.ivm_rlib.resolve(strict=True)
    with tempfile.TemporaryDirectory() as temp:
        build = Path(args.keep or temp)
        build.mkdir(parents=True, exist_ok=True)
        fixture = (root / "crates/iroha_core/tests/contract_execution_header_binding.rs").read_text()
        start = fixture.index("fn contract_artifact() -> Vec<u8> {")
        end = fixture.index("\n}", start) + 2
        for module in ("general_programs.rs", "state_order.rs"):
            (build / module).write_bytes((HERE / module).read_bytes())
        source = build / "general_state.rs"
        source.write_text((HERE / "general_state.rs").read_text() + "\n" + fixture[start:end] + "\n")
        cmd = [args.rustc, "--edition=2024", "-L", f"dependency={ivm.parent}"]
        for name, path in dependency_graph(ivm).items():
            cmd += ["--extern", f"{name}={path}"]
        cmd += ["--extern", f"iroha_core={args.core_rlib.resolve(strict=True)}"]
        binary = build / "rust-general-state"
        subprocess.run([*cmd, source, "-o", binary], check=True)
        expected_path = build / "expected.txt"
        stock = subprocess.run([binary, expected_path, args.suite], capture_output=True)
        sys.stderr.write(stock.stderr.decode())
        if stock.returncode:
            raise SystemExit("Rust generator failed")
        (build / "cases.bin").write_bytes(stock.stdout)
        expected = expected_path.read_text().splitlines()
        label_path = expected_path.with_suffix(".labels")
        labels = label_path.read_text().splitlines() if label_path.exists() else []
    package = HERE / "general_state"
    subprocess.run([args.kamotsu.resolve(strict=True), "--package", package, "build"], check=True)
    actual = subprocess.run([package / "target/debug/general_state_cases"], input=stock.stdout,
                            capture_output=True)
    lines = actual.stdout.decode().splitlines()
    if actual.returncode or len(lines) != len(expected):
        raise SystemExit(f"driver exit {actual.returncode}, {len(lines)} of {len(expected)} lines\n"
                         + actual.stderr.decode())
    compared = pinned = 0
    failures = []

    def name(i):
        return f" [{labels[i]}]" if i < len(labels) else ""

    for i, (rust, local) in enumerate(zip(expected, lines)):
        kind = rust.split(" ", 1)[0]
        if kind == "0":
            compared += 1
            if rust != local:
                failures.append(f"case {i + 1}{name(i)}\n  rust   {rust}\n  makoto {local}")
        else:
            pinned += 1
            want = {"1": "900", "2": "901", "3": "902", "4": "903",
                    "5": "904", "6": "905", "7": "906"}[kind]
            if local.split(" ")[1] != want:
                failures.append(f"case {i + 1}{name(i)} expected local {want}\n  rust   {rust}\n  makoto {local}")
            else:
                print(f"pinned case {i + 1}{name(i)}: Makoto {want}; Rust {rust.split(' ', 1)[1]}")
    for line in failures[:20]:
        print(line)
    if args.keep and failures:
        (Path(args.keep) / "failures.txt").write_text("\n".join(failures) + "\n")
    if failures:
        raise SystemExit(f"{len(failures)} of {len(expected)} cases differ")
    print(f"{compared} CoreHost general State cases matched checked-native Makoto "
          f"(status, PC, gas, registers, retained items and bytes, journal, INPUT digest); "
          f"{pinned} local deferrals pinned.")


if __name__ == "__main__":
    main()
