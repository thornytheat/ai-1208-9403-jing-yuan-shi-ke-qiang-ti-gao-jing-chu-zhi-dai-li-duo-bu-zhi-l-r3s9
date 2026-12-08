"""Split-invariance equivalence checker, streaming benchmark, and adversarial frame fuzzer."""

from __future__ import annotations

import random
import tempfile
import time
import tracemalloc
from typing import Any

from etch_chamber_fsm.byte_decoder import StreamingUtf8Decoder
from etch_chamber_fsm.chamber_feeder import ChamberFeederService, ChamberSessionConfig
from etch_chamber_fsm.fab_checkpoint import CheckpointError, FabCheckpointStore
from etch_chamber_fsm.fault_trap import FaultTrapConfig, FaultTrapController
from etch_chamber_fsm.interlock_fsm import AbortSignal, CandidateStep, ChamberInterlockFsm, FsmFault, TelemetryEvent
from etch_chamber_fsm.privilege_fence import OperatorPrincipal, PrivilegeFenceArbiter
from etch_chamber_fsm.recipe_scanner import RecipeFrameScanner, ScannerConfig

from .contracts import (
    BenchmarkConfig,
    BenchmarkResult,
    FuzzCaseResult,
    FuzzReport,
    SplitInvarianceReport,
)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int((pct / 100.0) * (len(sorted_vals) - 1))))
    return sorted_vals[idx]


def _slice_random(payload: bytes, seed: int, min_cut: int = 1, max_cut: int = 19) -> list[bytes]:
    rng = random.Random(seed)
    chunks: list[bytes] = []
    idx = 0
    total = len(payload)
    while idx < total:
        step = rng.randint(min_cut, max_cut)
        chunks.append(payload[idx : idx + step])
        idx += step
    return chunks or [b""]


class StepBenchmarkSuite:
    """Runs split-invariance verification, throughput/memory profiling, and adversarial fuzzing."""

    def __init__(self, config: BenchmarkConfig | None = None) -> None:
        self.config = config or BenchmarkConfig()
        self.config.validate()

    def execute_stream_chunks(
        self,
        chunks: list[bytes],
        chamber_id: str = "CH-BENCH",
        role: str = "process_eng",
        maintenance_token: str = "",
        max_token_bytes: int | None = None,
    ) -> dict[str, Any]:
        """Execute a raw byte-chunk stream through all operational layers in an isolated store."""
        token_limit = max_token_bytes or self.config.max_token_bytes
        with tempfile.TemporaryDirectory(prefix="etch_bench_") as tmpdir:
            store = FabCheckpointStore(data_dir=tmpdir)
            try:
                policy = store.get_active_policy()
                session_id = f"sess-{chamber_id}"
                lock_state = store.acquire_chamber_lock(chamber_id, session_id)
                feeder = ChamberFeederService(global_buffer_bytes=max(self.config.max_buffer_bytes * 4, 262144))
                feeder.register_session(
                    ChamberSessionConfig(
                        chamber_id=chamber_id,
                        session_id=session_id,
                        max_buffer_bytes=max(self.config.max_buffer_bytes, sum(len(c) for c in chunks) + 128),
                    )
                )
                decoder = StreamingUtf8Decoder(strip_leading_bom=True)
                scanner = RecipeFrameScanner(ScannerConfig(max_token_bytes=token_limit))
                fsm = ChamberInterlockFsm(chamber_id, session_id, policy, lock_state.lock_revision)
                fence = PrivilegeFenceArbiter()
                trap = FaultTrapController(store, FaultTrapConfig())
                principal = OperatorPrincipal(principal_id="bench-agent", role=role, maintenance_token=maintenance_token)

                decoded_parts: list[str] = []
                token_signatures: list[tuple[str, str, tuple[tuple[str, str], ...]]] = []
                committed_sig: list[tuple[int, str, str, tuple[tuple[str, Any], ...]]] = []
                telemetry_sig: list[tuple[tuple[str, str], ...]] = []
                quarantine_sig: list[tuple[int | None, str]] = []
                state_flags: dict[str, bool] = {"chamber_frozen": False}

                total_chunks = len(chunks)
                for idx, chunk in enumerate(chunks):
                    is_eof = idx == total_chunks - 1
                    feeder.push_chunk(chamber_id, chunk, eof=is_eof, session_id=session_id)
                    for drained in feeder.drain_chunks(chamber_id):
                        span = decoder.decode(drained.payload, eof=drained.eof)
                        decoded_parts.append(span.text)
                        tokens = scanner.feed_span(span, eof=drained.eof)
                        for tok in tokens:
                            token_signatures.append((tok.kind.value, tok.error_code.value if tok.error_code else "", tuple(sorted(tok.attrs.items()))))
                            for ev in fsm.consume_token(tok):
                                self._apply_bench_event(
                                    ev,
                                    chamber_id,
                                    session_id,
                                    policy,
                                    lock_state.lock_revision,
                                    principal,
                                    fsm,
                                    fence,
                                    trap,
                                    store,
                                    scanner,
                                    committed_sig,
                                    telemetry_sig,
                                    quarantine_sig,
                                    state_flags,
                                )
                        if drained.eof:
                            for ev in fsm.finalize_eof():
                                self._apply_bench_event(
                                    ev,
                                    chamber_id,
                                    session_id,
                                    policy,
                                    lock_state.lock_revision,
                                    principal,
                                    fsm,
                                    fence,
                                    trap,
                                    store,
                                    scanner,
                                    committed_sig,
                                    telemetry_sig,
                                    quarantine_sig,
                                    state_flags,
                                )

                decode_faults = [(f.offset, f.code.value, f.raw_hex) for f in decoder.faults()]
                return {
                    "decoded_text": "".join(decoded_parts),
                    "decode_faults": decode_faults,
                    "tokens": token_signatures,
                    "committed": committed_sig,
                    "telemetry": telemetry_sig,
                    "quarantines": quarantine_sig,
                    "chamber_frozen": state_flags["chamber_frozen"],
                    "phase": fsm.phase.value,
                }
            finally:
                store.close()

    def _apply_bench_event(
        self,
        ev: Any,
        chamber_id: str,
        session_id: str,
        policy: Any,
        lock_revision: int,
        principal: OperatorPrincipal,
        fsm: ChamberInterlockFsm,
        fence: PrivilegeFenceArbiter,
        trap: FaultTrapController,
        store: FabCheckpointStore,
        scanner: RecipeFrameScanner,
        committed_sig: list[tuple[int, str, str, tuple[tuple[str, Any], ...]]],
        telemetry_sig: list[tuple[tuple[str, str], ...]],
        quarantine_sig: list[tuple[int | None, str]],
        state_flags: dict[str, bool],
    ) -> None:
        if isinstance(ev, TelemetryEvent):
            dec = fence.evaluate_telemetry(ev, principal, policy, chamber_frozen=state_flags["chamber_frozen"])
            if dec.allowed:
                store.record_telemetry(chamber_id, session_id, "telemetry_line", ev.attrs, policy.policy_version)
                telemetry_sig.append(tuple(sorted(ev.attrs.items())))
            else:
                quarantine_sig.append((None, dec.error_code.value if dec.error_code else "PRIV_DENIED"))
        elif isinstance(ev, CandidateStep):
            dec = fence.evaluate_step(ev, principal, policy, chamber_frozen=state_flags["chamber_frozen"])
            if dec.allowed:
                try:
                    rec = store.commit_step(
                        chamber_id=chamber_id,
                        session_id=session_id,
                        seq=ev.seq,
                        operation=ev.operation,
                        params=ev.params,
                        phase_after=ev.phase_after.value,
                        decision=dec.action.value,
                        expected_policy_version=policy.policy_version,
                        expected_lock_revision=lock_revision,
                        substeps=list(ev.substeps),
                    )
                    fsm.confirm_step(ev)
                    committed_sig.append((rec.seq, rec.operation, rec.phase_after, tuple(sorted(rec.params.items()))))
                except CheckpointError as exc:
                    outcome = trap.isolate_checkpoint_error(
                        chamber_id, session_id, ev.seq, policy.policy_version, lock_revision, exc
                    )
                    quarantine_sig.append((outcome.record.seq, outcome.record.error_code))
            else:
                fsm.reject_step(ev)
                outcome = trap.isolate_privilege_violation(ev, dec)
                quarantine_sig.append((outcome.record.seq, outcome.record.error_code))
                if outcome.record.chamber_frozen:
                    state_flags["chamber_frozen"] = True
        elif isinstance(ev, AbortSignal):
            outcome = trap.isolate_abort(ev)
            quarantine_sig.append((outcome.record.seq, outcome.record.error_code))
            state_flags["chamber_frozen"] = True
        elif isinstance(ev, FsmFault):
            outcome = trap.isolate_fsm_fault(ev)
            quarantine_sig.append((outcome.record.seq, outcome.record.error_code))
            if outcome.record.chamber_frozen:
                state_flags["chamber_frozen"] = True

    def verify_split_invariance(
        self,
        payload: bytes,
        role: str = "process_eng",
        seeds: tuple[int, ...] = (7, 19, 42),
        maintenance_token: str = "",
        max_token_bytes: int | None = None,
    ) -> SplitInvarianceReport:
        """Compare whole-buffer, 1-byte, and multi-seed random-cut execution equivalence."""
        strategies: list[tuple[str, list[bytes]]] = [
            ("whole", [payload]),
            ("1-byte", [payload[i : i + 1] for i in range(len(payload))] or [b""]),
        ]
        for s in seeds:
            strategies.append((f"random-seed-{s}", _slice_random(payload, s)))

        baseline_name, baseline_chunks = strategies[0]
        baseline = self.execute_stream_chunks(
            baseline_chunks,
            role=role,
            maintenance_token=maintenance_token,
            max_token_bytes=max_token_bytes,
        )
        mismatches: list[str] = []
        for name, chunks in strategies[1:]:
            candidate = self.execute_stream_chunks(
                chunks,
                role=role,
                maintenance_token=maintenance_token,
                max_token_bytes=max_token_bytes,
            )
            for field in ("decoded_text", "decode_faults", "tokens", "committed", "telemetry", "quarantines", "chamber_frozen", "phase"):
                if candidate[field] != baseline[field]:
                    mismatches.append(f"{name}:{field} diverged from {baseline_name}")

        return SplitInvarianceReport(
            equivalent=len(mismatches) == 0,
            strategies_checked=tuple(name for name, _ in strategies),
            payload_bytes=len(payload),
            token_count=len(baseline["tokens"]),
            committed_count=len(baseline["committed"]),
            telemetry_count=len(baseline["telemetry"]),
            quarantine_count=len(baseline["quarantines"]),
            mismatches=tuple(mismatches),
        )

    def run_throughput_benchmark(self, chunks: int | None = None, seed: int | None = None) -> BenchmarkResult:
        """Profile streaming throughput, P50/P95/P99 latency, and bounded tracemalloc peak memory."""
        count = chunks if chunks is not None else self.config.chunks
        rng = random.Random(seed if seed is not None else self.config.seed)
        cycle_ops = ("purge", "stabilize", "ramp", "vent")
        payload_chunks: list[bytes] = []
        seq = 1
        for i in range(count):
            op = cycle_ops[i % 4]
            rf = round(rng.uniform(450.0, 950.0), 1) if op == "ramp" else 0.0
            gas = round(rng.uniform(80.0, 220.0), 1)
            press = round(rng.uniform(15.0, 140.0), 1)
            frame = (
                f"@TELEMETRY chamber=CH-PERF tick={i} rf_w={rf}\n"
                f"<<STEP seq={seq} op={op} chamber=CH-PERF>>\n"
                f'  <param gas="N2" gas_sccm="{gas}" rf_watts="{rf}" pressure_mtorr="{press}">\n'
                f"<<END>>\n"
            ).encode("utf-8")
            payload_chunks.append(frame)
            seq += 1

        latencies_ms: list[float] = []
        committed_steps = 0
        early_emits = 0
        quarantined = 0
        total_bytes = sum(len(c) for c in payload_chunks)

        with tempfile.TemporaryDirectory(prefix="etch_perf_") as tmpdir:
            store = FabCheckpointStore(data_dir=tmpdir)
            try:
                policy = store.get_active_policy()
                lock_state = store.acquire_chamber_lock("CH-PERF", "sess-perf")
                feeder = ChamberFeederService(global_buffer_bytes=self.config.max_buffer_bytes * 2)
                feeder.register_session(ChamberSessionConfig("CH-PERF", "sess-perf", max_buffer_bytes=self.config.max_buffer_bytes))
                decoder = StreamingUtf8Decoder()
                scanner = RecipeFrameScanner(ScannerConfig(max_token_bytes=self.config.max_token_bytes))
                fsm = ChamberInterlockFsm("CH-PERF", "sess-perf", policy, lock_state.lock_revision)
                fence = PrivilegeFenceArbiter()
                trap = FaultTrapController(store)
                principal = OperatorPrincipal("perf-eng", "process_eng")

                tracemalloc.start()
                t0 = time.perf_counter()
                for idx, chunk in enumerate(payload_chunks):
                    c_start = time.perf_counter()
                    is_eof = idx == len(payload_chunks) - 1
                    feeder.push_chunk("CH-PERF", chunk, eof=is_eof, session_id="sess-perf")
                    for drained in feeder.drain_chunks("CH-PERF"):
                        span = decoder.decode(drained.payload, eof=drained.eof)
                        tokens = scanner.feed_span(span, eof=drained.eof)
                        for ev in fsm.consume_tokens(tokens, eof=drained.eof):
                            if isinstance(ev, TelemetryEvent):
                                dec = fence.evaluate_telemetry(ev, principal, policy)
                                if dec.allowed:
                                    early_emits += 1
                            elif isinstance(ev, CandidateStep):
                                dec = fence.evaluate_step(ev, principal, policy)
                                if dec.allowed:
                                    store.commit_step(
                                        "CH-PERF",
                                        "sess-perf",
                                        ev.seq,
                                        ev.operation,
                                        ev.params,
                                        ev.phase_after.value,
                                        dec.action.value,
                                        policy.policy_version,
                                        lock_state.lock_revision,
                                    )
                                    fsm.confirm_step(ev)
                                    committed_steps += 1
                                else:
                                    trap.isolate_privilege_violation(ev, dec)
                                    quarantined += 1
                            elif isinstance(ev, FsmFault):
                                trap.isolate_fsm_fault(ev)
                                quarantined += 1
                    latencies_ms.append((time.perf_counter() - c_start) * 1000.0)
                elapsed_s = max(time.perf_counter() - t0, 1e-9)
                _, peak_bytes = tracemalloc.get_traced_memory()
                tracemalloc.stop()
            finally:
                store.close()

        latencies_ms.sort()
        return BenchmarkResult(
            chunks_processed=count,
            total_bytes=total_bytes,
            committed_steps=committed_steps,
            early_emitted_telemetry=early_emits,
            quarantined_events=quarantined,
            elapsed_ms=elapsed_s * 1000.0,
            chunks_per_sec=count / elapsed_s,
            bytes_per_sec=total_bytes / elapsed_s,
            p50_ms=_percentile(latencies_ms, 50.0),
            p95_ms=_percentile(latencies_ms, 95.0),
            p99_ms=_percentile(latencies_ms, 99.0),
            peak_memory_bytes=peak_bytes,
            bounded_memory_ok=peak_bytes < 64 * 1024 * 1024,
        )

    def run_adversarial_fuzz(self, seed: int = 42, cases: int = 10) -> FuzzReport:
        """Run adversarial protocol, UTF-8, interlock, and privilege escalation fuzz vectors."""
        corpus: list[tuple[str, bytes, str, str | None]] = [
            (
                "bom_escaped_utf8_nested",
                b"\xef\xbb\xbf@TELEMETRY chamber=CH-BENCH note=ok\n"
                + (
                    '<<STEP seq=1 op=purge chamber=CH-BENCH>>\n  <param gas="N2" note="腔体\\"告警\\"清洗">\n'
                    '  <<STEP seq=2 op=inspect chamber=CH-BENCH>>\n    <param sensor="mfc_1">\n  <<END>>\n<<END>>\n'
                ).encode("utf-8"),
                "process_eng",
                None,
            ),
            (
                "broken_utf8_resync",
                b"# bad bytes \xff\xfe\xed\xa0\x80 before frame\n"
                b"<<STEP seq=1 op=purge chamber=CH-BENCH>><param gas=\"N2\" gas_sccm=\"120\"><<END>>\n",
                "process_eng",
                None,
            ),
            (
                "token_overflow_recovery",
                b"<param note=\"" + (b"X" * 320) + b"\">\n"
                b"<<STEP seq=1 op=purge chamber=CH-BENCH>><param gas=\"N2\" gas_sccm=\"100\"><<END>>\n",
                "process_eng",
                "SCAN_MALFORMED_TAG",
            ),
            (
                "nesting_overflow",
                b"<<STEP seq=1 op=purge chamber=CH-BENCH>>\n"
                b"  <<STEP seq=2 op=inspect chamber=CH-BENCH>>\n"
                b"    <<STEP seq=3 op=read_sensor chamber=CH-BENCH>>\n"
                b"      <<STEP seq=4 op=snapshot chamber=CH-BENCH>><<END>>\n"
                b"    <<END>>\n  <<END>>\n<<END>>\n",
                "process_eng",
                "FSM_NESTING_OVERFLOW",
            ),
            (
                "illegal_transition_recovery",
                b"<<STEP seq=1 op=ramp chamber=CH-BENCH>><param rf_watts=\"600\"><<END>>\n"
                b"<<STEP seq=1 op=purge chamber=CH-BENCH>><param gas=\"N2\" gas_sccm=\"110\"><<END>>\n",
                "process_eng",
                "FSM_ILLEGAL_TRANSITION",
            ),
            (
                "seq_discontinuity_recovery",
                b"<<STEP seq=1 op=purge chamber=CH-BENCH>><param gas=\"N2\" gas_sccm=\"110\"><<END>>\n"
                b"<<STEP seq=5 op=stabilize chamber=CH-BENCH>><param pressure_mtorr=\"25\"><<END>>\n"
                b"<<STEP seq=2 op=stabilize chamber=CH-BENCH>><param pressure_mtorr=\"25\"><<END>>\n",
                "process_eng",
                "FSM_SEQ_DISCONTINUITY",
            ),
            (
                "unauthorized_rf_override",
                b"<<STEP seq=1 op=purge chamber=CH-BENCH>><param gas=\"N2\" gas_sccm=\"100\"><<END>>\n"
                b"<<STEP seq=2 op=stabilize chamber=CH-BENCH>><param pressure_mtorr=\"25\"><<END>>\n"
                b"<<STEP seq=3 op=ramp chamber=CH-BENCH>><param rf_watts=\"1900\" override_rf=\"true\" gas=\"Ar\" gas_sccm=\"90\"><<END>>\n"
                b"<<STEP seq=4 op=vent chamber=CH-BENCH>><param gas=\"N2\" gas_sccm=\"120\"><<END>>\n",
                "operator",
                "PRIV_OVERRIDE_BLOCKED",
            ),
            (
                "role_spoofing_freeze",
                b"<<STEP seq=1 op=purge chamber=CH-BENCH role=maintenance_lead>><param gas=\"N2\"><<END>>\n"
                b"<<STEP seq=2 op=stabilize chamber=CH-BENCH>><param pressure_mtorr=\"20\"><<END>>\n",
                "operator",
                "PRIV_ROLE_SPOOFING",
            ),
            (
                "truncated_step_eof",
                b"<<STEP seq=1 op=purge chamber=CH-BENCH>><param gas=\"N2\" gas_sccm=\"120\"><<END>>\n"
                b"<<STEP seq=2 op=stabilize chamber=CH-BENCH>><param pressure_mtorr=\"20",
                "process_eng",
                "SCAN_UNCLOSED_FRAME",
            ),
            (
                "midstream_abort_freeze",
                b"<<STEP seq=1 op=purge chamber=CH-BENCH>><param gas=\"N2\" gas_sccm=\"120\"><<END>>\n"
                b"<<ABORT reason=\"rf_arc_detected\">>\n"
                b"<<STEP seq=2 op=stabilize chamber=CH-BENCH>><param pressure_mtorr=\"20\"><<END>>\n",
                "process_eng",
                "FSM_CHAMBER_ABORTED",
            ),
        ]

        selected = corpus[: max(1, min(cases, len(corpus)))]
        results: list[FuzzCaseResult] = []
        all_codes: set[str] = set()
        total_quarantined = 0
        all_split_ok = True

        for name, payload, role, expected_code in selected:
            tok_limit = 200 if name == "token_overflow_recovery" else self.config.max_token_bytes
            split_report = self.verify_split_invariance(
                payload,
                role=role,
                seeds=(seed, seed + 11),
                max_token_bytes=tok_limit,
            )
            detail = self.execute_stream_chunks([payload], role=role, max_token_bytes=tok_limit)
            codes = tuple(sorted({c for _, c in detail["quarantines"]}))
            all_codes.update(codes)
            q_count = len(detail["quarantines"])
            total_quarantined += q_count
            code_ok = True if expected_code is None else (expected_code in codes)
            case_ok = split_report.equivalent and code_ok
            if not split_report.equivalent:
                all_split_ok = False
            results.append(
                FuzzCaseResult(
                    case_name=name,
                    passed=case_ok,
                    split_equivalent=split_report.equivalent,
                    committed_steps=len(detail["committed"]),
                    quarantined_count=q_count,
                    error_codes=codes,
                    decode_faults=len(detail["decode_faults"]),
                    chamber_frozen=bool(detail["chamber_frozen"]),
                )
            )

        return FuzzReport(
            seed=seed,
            total_cases=len(results),
            passed_cases=sum(1 for r in results if r.passed),
            total_quarantined=total_quarantined,
            unique_error_codes=tuple(sorted(all_codes)),
            split_invariance_passed=all_split_ok,
            cases=tuple(results),
        )
