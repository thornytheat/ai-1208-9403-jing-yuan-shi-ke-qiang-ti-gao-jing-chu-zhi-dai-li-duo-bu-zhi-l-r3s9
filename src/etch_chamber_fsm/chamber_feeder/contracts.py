"""Contracts for bounded multi-chamber byte stream intake and backpressure metrics."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class FeederErrorCode(str, Enum):
    BUFFER_CEILING = "FEED_BUFFER_CEILING"
    GLOBAL_CEILING = "FEED_GLOBAL_CEILING"
    SESSION_UNKNOWN = "FEED_SESSION_UNKNOWN"
    SESSION_CLOSED = "FEED_SESSION_CLOSED"
    INVALID_CONFIG = "FEED_INVALID_CONFIG"


class BackpressureState(str, Enum):
    NORMAL = "NORMAL"
    THROTTLED = "THROTTLED"
    REJECTED = "REJECTED"


class BufferCeilingError(Exception):
    """Raised when an incoming byte chunk violates per-chamber or global intake limits."""

    def __init__(self, code: FeederErrorCode, message: str, chamber_id: str = "", detail: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.chamber_id = chamber_id
        self.detail = detail or {}


@dataclass(frozen=True)
class ChamberSessionConfig:
    chamber_id: str
    session_id: str
    max_buffer_bytes: int = 65536
    high_watermark_ratio: float = 0.75
    low_watermark_ratio: float = 0.40

    def validate(self) -> None:
        if not self.chamber_id or not self.session_id:
            raise BufferCeilingError(FeederErrorCode.INVALID_CONFIG, "chamber_id and session_id are required")
        if self.max_buffer_bytes < 64:
            raise BufferCeilingError(FeederErrorCode.INVALID_CONFIG, "max_buffer_bytes must be >= 64")
        if not (0.1 <= self.low_watermark_ratio < self.high_watermark_ratio <= 0.99):
            raise BufferCeilingError(
                FeederErrorCode.INVALID_CONFIG,
                "watermarks must satisfy 0.1 <= low < high <= 0.99",
            )


@dataclass(frozen=True)
class FeederChunk:
    chamber_id: str
    session_id: str
    chunk_seq: int
    payload: bytes
    eof: bool
    received_at: float


@dataclass(frozen=True)
class BackpressureMetrics:
    chamber_id: str
    state: BackpressureState
    queued_bytes: int
    max_buffer_bytes: int
    utilization_ratio: float
    accepted_chunks: int
    accepted_bytes: int
    drained_bytes: int
    rejected_chunks: int
    throttle_transitions: int
    peak_queued_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "chamber_id": self.chamber_id,
            "state": self.state.value,
            "queued_bytes": self.queued_bytes,
            "max_buffer_bytes": self.max_buffer_bytes,
            "utilization_ratio": round(self.utilization_ratio, 4),
            "accepted_chunks": self.accepted_chunks,
            "accepted_bytes": self.accepted_bytes,
            "drained_bytes": self.drained_bytes,
            "rejected_chunks": self.rejected_chunks,
            "throttle_transitions": self.throttle_transitions,
            "peak_queued_bytes": self.peak_queued_bytes,
        }


@dataclass(frozen=True)
class FeederReceipt:
    chamber_id: str
    session_id: str
    chunk_seq: int
    accepted_bytes: int
    eof: bool
    metrics: BackpressureMetrics

    def to_dict(self) -> dict[str, Any]:
        return {
            "chamber_id": self.chamber_id,
            "session_id": self.session_id,
            "chunk_seq": self.chunk_seq,
            "accepted_bytes": self.accepted_bytes,
            "eof": self.eof,
            "metrics": self.metrics.to_dict(),
        }
