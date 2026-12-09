"""Measure the heaviest general State call in Makoto and in the Rust IVM.

Both sides run the same signed image (three declared states, nine state
operations, World openings for two of them) N times in one process. Rust is
the release IVM with the WsvHost state ABI; Makoto is the checked native build
of conformance/general_bench. The processes alternate, starting side swapped
every sample, and the script reports median CPU (user + system, wait4) and
elapsed time per process and per call, with the load average before and after.
"""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from compare_contracts import dependency_graph  # noqa: E402


def timed(cmd, stdin):
    start = time.perf_counter()
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    proc.stdin.write(stdin)
    proc.stdin.close()
    out = proc.stdout.read()
    _, status, usage = os.wait4(proc.pid, 0)
    elapsed = time.perf_counter() - start
    proc.returncode = os.waitstatus_to_exitcode(status)
    if proc.returncode:
        raise SystemExit(f"{cmd[0]} exited {proc.returncode}")
    return out.strip(), usage.ru_utime + usage.ru_stime, elapsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iroha", type=Path, required=True)
    parser.add_argument("--ivm-rlib", type=Path, required=True, help="release build")
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--rustc", default="rustc")
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--rust-iterations", type=int, required=True)
    parser.add_argument("--makoto-iterations", type=int, required=True)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    ivm = args.ivm_rlib.resolve(strict=True)
    root = args.iroha.resolve(strict=True)
    with tempfile.TemporaryDirectory() as temp:
        build = Path(temp)
        fixture = (root / "crates/iroha_core/tests/contract_execution_header_binding.rs").read_text()
        start = fixture.index("fn contract_artifact() -> Vec<u8> {")
        end = fixture.index("\n}", start) + 2
        (build / "general_programs.rs").write_bytes((HERE / "general_programs.rs").read_bytes())
        source = build / "general_bench.rs"
        source.write_text((HERE / "general_bench.rs").read_text() + "\n" + fixture[start:end] + "\n")
        cmd = [args.rustc, "--edition=2024", "-C", "opt-level=3", "-L", f"dependency={ivm.parent}"]
        for name, path in dependency_graph(ivm).items():
            cmd += ["--extern", f"{name}={path}"]
        rust = build / "rust-bench"
        subprocess.run([*cmd, source, "-o", rust], check=True)
        case = subprocess.run([rust, "emit"], check=True, capture_output=True).stdout
        package = HERE / "general_bench"
        subprocess.run([args.kamotsu.resolve(strict=True), "--package", package, "build"], check=True)
        makoto = package / "target/debug/general_bench"
        r_gas, _, _ = timed([rust, "1"], b"")
        m_gas, _, _ = timed([makoto], (1).to_bytes(8, "little") + case)
        if r_gas != m_gas:
            raise SystemExit(f"remaining gas differs: Rust {r_gas} Makoto {m_gas}")
        rust_cmd = [rust, str(args.rust_iterations)]
        makoto_input = args.makoto_iterations.to_bytes(8, "little") + case
        load_before = os.getloadavg()
        rows = {"rust": [], "makoto": []}
        for i in range(args.samples):
            order = ["rust", "makoto"] if i % 2 == 0 else ["makoto", "rust"]
            for side in order:
                if side == "rust":
                    _, cpu, wall = timed(rust_cmd, b"")
                else:
                    _, cpu, wall = timed([makoto], makoto_input)
                rows[side].append((cpu, wall))
        load_after = os.getloadavg()
    result = {"remaining_gas": int(r_gas), "load_before": load_before, "load_after": load_after,
              "samples": args.samples}
    for side, n in (("rust", args.rust_iterations), ("makoto", args.makoto_iterations)):
        cpu = statistics.median(c for c, _ in rows[side])
        wall = statistics.median(w for _, w in rows[side])
        result[side] = {"iterations": n, "median_cpu_s": cpu, "median_elapsed_s": wall,
                        "cpu_per_call_us": cpu / n * 1e6, "elapsed_per_call_us": wall / n * 1e6,
                        "raw": rows[side]}
        print(f"{side}: {n} calls per process, median CPU {cpu:.4f} s, elapsed {wall:.4f} s, "
              f"{cpu / n * 1e6:.1f} us CPU and {wall / n * 1e6:.1f} us elapsed per call")
    print(f"load average before {load_before}, after {load_after}; remaining gas {int(r_gas)} on both")
    if args.json:
        args.json.write_text(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
