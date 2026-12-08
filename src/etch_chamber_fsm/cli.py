"""Command-line entry point for demo, benchmark, adversarial fuzzing, and HTTP serving."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from typing import Sequence

from etch_chamber_fsm.runtime import ChamberRemediationRuntime
from etch_chamber_fsm.server import create_http_server
from etch_chamber_fsm.step_benchmark import BenchmarkConfig, StepBenchmarkSuite


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="etch-chamber-fsm",
        description="Wafer dry-etch chamber alarm remediation streaming FSM CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo_p = sub.add_parser("demo", help="Run the two-chamber alarm remediation fixture workload")
    demo_p.add_argument("--data-dir", default=None, help="Optional SQLite WAL data directory")

    bench_p = sub.add_parser("bench", help="Run streaming throughput and tracemalloc memory benchmark")
    bench_p.add_argument("--chunks", type=int, default=1500, help="Number of step chunks to process")
    bench_p.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")

    fuzz_p = sub.add_parser("fuzz", help="Run split-invariance and adversarial frame fuzzer")
    fuzz_p.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    fuzz_p.add_argument("--cases", type=int, default=10, help="Number of adversarial fuzz vectors")

    serve_p = sub.add_parser("serve", help="Start the threaded HTTP API server")
    serve_p.add_argument("--host", default="0.0.0.0", help="Bind host")
    serve_p.add_argument("--port", type=int, default=8000, help="Bind port")
    serve_p.add_argument("--data-dir", default=None, help="Optional SQLite WAL data directory")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        if args.data_dir:
            runtime = ChamberRemediationRuntime(data_dir=args.data_dir)
            try:
                result = runtime.run_demo_workload()
            finally:
                runtime.close()
        else:
            with tempfile.TemporaryDirectory(prefix="etch_demo_") as tmpdir:
                runtime = ChamberRemediationRuntime(data_dir=tmpdir)
                try:
                    result = runtime.run_demo_workload()
                finally:
                    runtime.close()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    if args.command == "bench":
        suite = StepBenchmarkSuite(BenchmarkConfig(chunks=args.chunks, seed=args.seed))
        result = suite.run_throughput_benchmark(chunks=args.chunks, seed=args.seed)
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        return 0 if result.bounded_memory_ok else 1

    if args.command == "fuzz":
        suite = StepBenchmarkSuite(BenchmarkConfig(seed=args.seed))
        report = suite.run_adversarial_fuzz(seed=args.seed, cases=args.cases)
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        return 0 if (report.passed_cases == report.total_cases and report.split_invariance_passed) else 1

    if args.command == "serve":
        server = create_http_server(host=args.host, port=args.port, data_dir=args.data_dir)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
            server.runtime.close()
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
