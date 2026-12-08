"""Contracts for the dry-etch chamber interlock state machine."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Union

READ_ONLY_OPS = frozenset({"inspect", "read_sensor", "snapshot"})
MUTATING_OPS = frozenset({"purge", "stabilize", "ramp", "vent"})
ALL_KNOWN_OPS = READ_ONLY_OPS | MUTATING_OPS


class ChamberPhase(str, Enum):
    IDLE = "IDLE"
    PURGED = "PURGED"
    STABILIZED = "STABILIZED"
    RAMPED = "RAMPED"
    VENTED = "VENTED"
    ABORTED = "ABORTED"


class FsmErrorCode(str, Enum):
    ILLEGAL_TRANSITION = "FSM_ILLEGAL_TRANSITION"
    SEQ_DISCONTINUITY = "FSM_SEQ_DISCONTINUITY"
    NESTING_OVERFLOW = "FSM_NESTING_OVERFLOW"
    UNBALANCED_END = "FSM_UNBALANCED_END"
    INVALID_PARAM = "FSM_INVALID_PARAM"
    UNKNOWN_OP = "FSM_UNKNOWN_OP"
    CHAMBER_MISMATCH = "FSM_CHAMBER_MISMATCH"
    UNCLOSED_STEP = "SCAN_UNCLOSED_FRAME"
    STALE_REVISION = "CHK_STALE_REVISION"
    SCANNER_FAULT = "SCAN_MALFORMED_TAG"


@dataclass(frozen=True)
class TelemetryEvent:
    chamber_id: str
    session_id: str
    attrs: dict[str, str]
    raw: str
    policy_version: int
    lock_revision: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_type": "telemetry",
            "chamber_id": self.chamber_id,
            "session_id": self.session_id,
            "attrs": dict(self.attrs),
            "policy_version": self.policy_version,
            "lock_revision": self.lock_revision,
        }


@dataclass(frozen=True)
class CandidateStep:
    chamber_id: str
    session_id: str
    seq: int
    operation: str
    is_read_only: bool
    depth: int
    phase_before: ChamberPhase
    phase_after: ChamberPhase
    params: dict[str, Any]
    substeps: tuple[dict[str, Any], ...]
    role_hint: str
    policy_version: int
    lock_revision: int
    raw_header: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_type": "candidate_step",
            "chamber_id": self.chamber_id,
            "session_id": self.session_id,
            "seq": self.seq,
            "operation": self.operation,
            "is_read_only": self.is_read_only,
            "depth": self.depth,
            "phase_before": self.phase_before.value,
            "phase_after": self.phase_after.value,
            "params": dict(self.params),
            "substeps": list(self.substeps),
            "role_hint": self.role_hint,
            "policy_version": self.policy_version,
            "lock_revision": self.lock_revision,
        }


@dataclass(frozen=True)
class AbortSignal:
    chamber_id: str
    session_id: str
    reason: str
    dropped_depth: int
    policy_version: int
    lock_revision: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_type": "abort",
            "chamber_id": self.chamber_id,
            "session_id": self.session_id,
            "reason": self.reason,
            "dropped_depth": self.dropped_depth,
            "policy_version": self.policy_version,
            "lock_revision": self.lock_revision,
        }


@dataclass(frozen=True)
class FsmFault:
    chamber_id: str
    session_id: str
    code: FsmErrorCode
    message: str
    seq: int | None
    raw_excerpt: str
    policy_version: int
    lock_revision: int
    fatal_to_frame: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_type": "fsm_fault",
            "chamber_id": self.chamber_id,
            "session_id": self.session_id,
            "code": self.code.value,
            "message": self.message,
            "seq": self.seq,
            "raw_excerpt": self.raw_excerpt,
            "policy_version": self.policy_version,
            "lock_revision": self.lock_revision,
            "fatal_to_frame": self.fatal_to_frame,
        }


FsmEvent = Union[TelemetryEvent, CandidateStep, AbortSignal, FsmFault]


@dataclass(frozen=True)
class FsmOutput:
    events: tuple[FsmEvent, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class FsmSnapshot:
    chamber_id: str
    session_id: str
    phase: ChamberPhase
    expected_seq: int
    open_depth: int
    policy_version: int
    lock_revision: int
    completed_steps: int
    fault_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "chamber_id": self.chamber_id,
            "session_id": self.session_id,
            "phase": self.phase.value,
            "expected_seq": self.expected_seq,
            "open_depth": self.open_depth,
            "policy_version": self.policy_version,
            "lock_revision": self.lock_revision,
            "completed_steps": self.completed_steps,
            "fault_count": self.fault_count,
        }
