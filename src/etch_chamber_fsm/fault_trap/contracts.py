"""Contracts for fault quarantine, chamber freeze escalation, and stream resync."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class FaultCategory(str, Enum):
    PROTOCOL_SYNTAX = "PROTOCOL_SYNTAX"
    INTERLOCK_ORDER = "INTERLOCK_ORDER"
    PRIVILEGE_VIOLATION = "PRIVILEGE_VIOLATION"
    STALE_VERSION = "STALE_VERSION"
    ABORT_SIGNAL = "ABORT_SIGNAL"
    PERSISTENCE_CONFLICT = "PERSISTENCE_CONFLICT"


class ResyncAction(str, Enum):
    KEEP_STREAM_ACTIVE = "KEEP_STREAM_ACTIVE"
    DROP_FRAME_AND_CONTINUE = "DROP_FRAME_AND_CONTINUE"
    FREEZE_CHAMBER = "FREEZE_CHAMBER"


@dataclass(frozen=True)
class FaultTrapConfig:
    freeze_on_role_spoofing: bool = True
    freeze_on_interlock_bypass: bool = True
    freeze_on_override_violation: bool = False
    max_quarantines_before_freeze: int = 8

    def validate(self) -> None:
        if self.max_quarantines_before_freeze < 1:
            raise ValueError("max_quarantines_before_freeze must be >= 1")


@dataclass(frozen=True)
class QuarantineRecord:
    chamber_id: str
    session_id: str
    seq: int | None
    category: FaultCategory
    error_code: str
    reason: str
    policy_version: int
    lock_revision: int
    raw_excerpt: str
    resync_action: ResyncAction
    chamber_frozen: bool = False
    new_lock_revision: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "chamber_id": self.chamber_id,
            "session_id": self.session_id,
            "seq": self.seq,
            "category": self.category.value,
            "error_code": self.error_code,
            "reason": self.reason,
            "policy_version": self.policy_version,
            "lock_revision": self.lock_revision,
            "raw_excerpt": self.raw_excerpt,
            "resync_action": self.resync_action.value,
            "chamber_frozen": self.chamber_frozen,
            "new_lock_revision": self.new_lock_revision,
        }


@dataclass(frozen=True)
class ResyncOutcome:
    record: QuarantineRecord
    should_reset_scanner: bool
    should_clear_frame_stack: bool
    stream_can_continue: bool
    rolled_back_steps: int = 0
    tags: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "record": self.record.to_dict(),
            "should_reset_scanner": self.should_reset_scanner,
            "should_clear_frame_stack": self.should_clear_frame_stack,
            "stream_can_continue": self.stream_can_continue,
            "rolled_back_steps": self.rolled_back_steps,
            "tags": list(self.tags),
        }
