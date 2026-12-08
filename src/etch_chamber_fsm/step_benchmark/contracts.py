"""Contracts for split-invariance checks, streaming benchmarks, and adversarial fuzzing."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class BenchmarkConfig:
    chunks: int = 1500
    seed: int = 42
    max_token_bytes: int = 4096
    max_buffer_bytes: int = 65536

    def validate(self) -> None:
        if self.chunks < 1:
            raise ValueError("chunks must be >= 1")
        if self.max_token_bytes < 64:
            raise ValueError("max_token_bytes must be >= 64")
        if self.max_buffer_bytes < 128:
            raise ValueError("max_buffer_bytes must be >= 128")


@dataclass(frozen=True)
class SplitInvarianceReport:
    equivalent: bool
    strategies_checked: tuple[str, ...]
    payload_bytes: int
    token_count: int
    committed_count: int
    telemetry_count: int
    quarantine_count: int
    mismatches: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "equivalent": self.equivalent,
            "strategies_checked": list(self.strategies_checked),
            "payload_bytes": self.payload_bytes,
            "token_count": self.token_count,
            "committed_count": self.committed_count,
            "telemetry_count": self.telemetry_count,
            "quarantine_count": self.quarantine_count,
            "mismatches": list(self.mismatches),
        }


@dataclass(frozen=True)
class BenchmarkResult:
    chunks_processed: int
    total_bytes: int
    committed_steps: int
    early_emitted_telemetry: int
    quarantined_events: int
    elapsed_ms: float
    chunks_per_sec: float
    bytes_per_sec: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    peak_memory_bytes: int
    bounded_memory_ok: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "chunks_processed": self.chunks_processed,
            "total_bytes": self.total_bytes,
            "committed_steps": self.committed_steps,
            "early_emitted_telemetry": self.early_emitted_telemetry,
            "quarantined_events": self.quarantined_events,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "chunks_per_sec": round(self.chunks_per_sec, 2),
            "bytes_per_sec": round(self.bytes_per_sec, 2),
            "p50_ms": round(self.p50_ms, 4),
            "p95_ms": round(self.p95_ms, 4),
            "p99_ms": round(self.p99_ms, 4),
            "peak_memory_bytes": self.peak_memory_bytes,
            "bounded_memory_ok": self.bounded_memory_ok,
        }


@dataclass(frozen=True)
class FuzzCaseResult:
    case_name: str
    passed: bool
    split_equivalent: bool
    committed_steps: int
    quarantined_count: int
    error_codes: tuple[str, ...]
    decode_faults: int
    chamber_frozen: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_name": self.case_name,
            "passed": self.passed,
            "split_equivalent": self.split_equivalent,
            "committed_steps": self.committed_steps,
            "quarantined_count": self.quarantined_count,
            "error_codes": list(self.error_codes),
            "decode_faults": self.decode_faults,
            "chamber_frozen": self.chamber_frozen,
        }


@dataclass(frozen=True)
class FuzzReport:
    seed: int
    total_cases: int
    passed_cases: int
    total_quarantined: int
    unique_error_codes: tuple[str, ...]
    split_invariance_passed: bool
    cases: tuple[FuzzCaseResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "total_cases": self.total_cases,
            "passed_cases": self.passed_cases,
            "total_quarantined": self.total_quarantined,
            "unique_error_codes": list(self.unique_error_codes),
            "split_invariance_passed": self.split_invariance_passed,
            "cases": [c.to_dict() for c in self.cases],
        }
