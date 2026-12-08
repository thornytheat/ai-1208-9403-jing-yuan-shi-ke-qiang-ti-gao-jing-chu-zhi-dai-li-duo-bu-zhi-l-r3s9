"""Typed contracts for SQLite WAL policy versions, optimistic locks, and commits."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
from typing import Any


class CheckpointErrorCode(str, Enum):
    STALE_REVISION = "CHK_STALE_REVISION"
    IDEMPOTENCY_CONFLICT = "CHK_IDEMPOTENCY_CONFLICT"
    CHAMBER_FROZEN = "PRIV_CHAMBER_FROZEN"
    POLICY_NOT_FOUND = "CHK_POLICY_NOT_FOUND"
    INVALID_POLICY = "CHK_INVALID_POLICY"


class CheckpointError(Exception):
    """Raised when a persistence invariant or optimistic lock check fails."""

    def __init__(self, code: CheckpointErrorCode, message: str, detail: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail or {}


@dataclass(frozen=True)
class RecipePolicyVersion:
    """Immutable safety envelope and role policy for wafer dry-etch chamber remediation."""

    policy_version: int
    max_rf_watts: float = 1200.0
    max_gas_sccm: float = 450.0
    min_pressure_mtorr: float = 5.0
    max_pressure_mtorr: float = 250.0
    max_nesting_depth: int = 3
    allow_telemetry_early_emit: bool = True
    require_maintenance_token: bool = True
    hazardous_gases: tuple[str, ...] = ("Cl2", "BCl3", "SF6", "HBr")
    allowed_roles: tuple[str, ...] = ("observer", "operator", "process_eng", "maintenance_lead")
    frozen_ops: tuple[str, ...] = ()
    maintenance_secret_digest: str = ""

    def validate(self) -> None:
        if self.policy_version < 1:
            raise CheckpointError(CheckpointErrorCode.INVALID_POLICY, "policy_version must be >= 1")
        if self.max_rf_watts <= 0 or self.max_gas_sccm <= 0:
            raise CheckpointError(CheckpointErrorCode.INVALID_POLICY, "RF and gas limits must be positive")
        if self.min_pressure_mtorr < 0 or self.max_pressure_mtorr <= self.min_pressure_mtorr:
            raise CheckpointError(CheckpointErrorCode.INVALID_POLICY, "invalid chamber pressure bounds")
        if self.max_nesting_depth < 1 or self.max_nesting_depth > 16:
            raise CheckpointError(CheckpointErrorCode.INVALID_POLICY, "max_nesting_depth must be in [1, 16]")

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_version": self.policy_version,
            "max_rf_watts": self.max_rf_watts,
            "max_gas_sccm": self.max_gas_sccm,
            "min_pressure_mtorr": self.min_pressure_mtorr,
            "max_pressure_mtorr": self.max_pressure_mtorr,
            "max_nesting_depth": self.max_nesting_depth,
            "allow_telemetry_early_emit": self.allow_telemetry_early_emit,
            "require_maintenance_token": self.require_maintenance_token,
            "hazardous_gases": list(self.hazardous_gases),
            "allowed_roles": list(self.allowed_roles),
            "frozen_ops": list(self.frozen_ops),
            "maintenance_secret_digest": self.maintenance_secret_digest,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> RecipePolicyVersion:
        policy = cls(
            policy_version=int(raw["policy_version"]),
            max_rf_watts=float(raw.get("max_rf_watts", 1200.0)),
            max_gas_sccm=float(raw.get("max_gas_sccm", 450.0)),
            min_pressure_mtorr=float(raw.get("min_pressure_mtorr", 5.0)),
            max_pressure_mtorr=float(raw.get("max_pressure_mtorr", 250.0)),
            max_nesting_depth=int(raw.get("max_nesting_depth", 3)),
            allow_telemetry_early_emit=bool(raw.get("allow_telemetry_early_emit", True)),
            require_maintenance_token=bool(raw.get("require_maintenance_token", True)),
            hazardous_gases=tuple(str(x) for x in raw.get("hazardous_gases", ("Cl2", "BCl3", "SF6", "HBr"))),
            allowed_roles=tuple(str(x) for x in raw.get("allowed_roles", ("observer", "operator", "process_eng", "maintenance_lead"))),
            frozen_ops=tuple(str(x) for x in raw.get("frozen_ops", ())),
            maintenance_secret_digest=str(raw.get("maintenance_secret_digest", "")),
        )
        policy.validate()
        return policy


@dataclass(frozen=True)
class ChamberLockState:
    chamber_id: str
    lock_revision: int
    holder_session: str
    policy_version: int
    phase: str
    frozen: bool
    freeze_reason: str
    updated_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "chamber_id": self.chamber_id,
            "lock_revision": self.lock_revision,
            "holder_session": self.holder_session,
            "policy_version": self.policy_version,
            "phase": self.phase,
            "frozen": self.frozen,
            "freeze_reason": self.freeze_reason,
            "updated_at": round(self.updated_at, 6),
        }


@dataclass(frozen=True)
class CommittedStepRecord:
    chamber_id: str
    session_id: str
    seq: int
    operation: str
    step_hash: str
    policy_version: int
    lock_revision: int
    phase_after: str
    decision: str
    params: dict[str, Any] = field(default_factory=dict)
    idempotent_replay: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "chamber_id": self.chamber_id,
            "session_id": self.session_id,
            "seq": self.seq,
            "operation": self.operation,
            "step_hash": self.step_hash,
            "policy_version": self.policy_version,
            "lock_revision": self.lock_revision,
            "phase_after": self.phase_after,
            "decision": self.decision,
            "params": dict(self.params),
            "idempotent_replay": self.idempotent_replay,
        }


@dataclass(frozen=True)
class QuarantineAuditRecord:
    chamber_id: str
    session_id: str
    seq: int | None
    error_code: str
    reason: str
    policy_version: int
    lock_revision: int
    raw_excerpt: str
    created_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "chamber_id": self.chamber_id,
            "session_id": self.session_id,
            "seq": self.seq,
            "error_code": self.error_code,
            "reason": self.reason,
            "policy_version": self.policy_version,
            "lock_revision": self.lock_revision,
            "raw_excerpt": self.raw_excerpt,
            "created_at": round(self.created_at, 6),
        }


@dataclass(frozen=True)
class TelemetryAuditRecord:
    chamber_id: str
    session_id: str
    channel: str
    payload: dict[str, Any]
    policy_version: int
    created_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "chamber_id": self.chamber_id,
            "session_id": self.session_id,
            "channel": self.channel,
            "payload": dict(self.payload),
            "policy_version": self.policy_version,
            "created_at": round(self.created_at, 6),
        }


@dataclass(frozen=True)
class RollbackReceipt:
    chamber_id: str
    previous_revision: int
    new_revision: int
    rolled_back_steps: int
    frozen: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "chamber_id": self.chamber_id,
            "previous_revision": self.previous_revision,
            "new_revision": self.new_revision,
            "rolled_back_steps": self.rolled_back_steps,
            "frozen": self.frozen,
            "reason": self.reason,
        }


def compute_step_digest(operation: str, params: dict[str, Any], substeps: list[dict[str, Any]] | None = None) -> str:
    """Compute canonical SHA-256 digest for idempotent step commit verification."""
    canonical = json.dumps(
        {"op": operation, "params": params, "substeps": substeps or []},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
