"""Typed contracts for chamber privilege gating and early-emit vs buffered interlock decisions."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class RoleRank(int, Enum):
    OBSERVER = 10
    OPERATOR = 20
    PROCESS_ENG = 30
    MAINTENANCE_LEAD = 40


ROLE_RANK_MAP: dict[str, RoleRank] = {
    "observer": RoleRank.OBSERVER,
    "operator": RoleRank.OPERATOR,
    "process_eng": RoleRank.PROCESS_ENG,
    "maintenance_lead": RoleRank.MAINTENANCE_LEAD,
}


class FenceAction(str, Enum):
    ALLOW_EARLY = "ALLOW_EARLY"
    ALLOW_COMMIT = "ALLOW_COMMIT"
    BLOCK_PRIVILEGE = "BLOCK_PRIVILEGE"
    BLOCK_OVERRIDE = "BLOCK_OVERRIDE"
    BLOCK_ENVELOPE = "BLOCK_ENVELOPE"
    BLOCK_FROZEN = "BLOCK_FROZEN"
    BLOCK_STALE_POLICY = "BLOCK_STALE_POLICY"


class FenceErrorCode(str, Enum):
    UNAUTHORIZED_ROLE = "PRIV_UNAUTHORIZED_ROLE"
    ROLE_SPOOFING = "PRIV_ROLE_SPOOFING"
    OVERRIDE_BLOCKED = "PRIV_OVERRIDE_BLOCKED"
    ENVELOPE_VIOLATION = "PRIV_ENVELOPE_VIOLATION"
    INTERLOCK_BYPASS = "PRIV_INTERLOCK_BYPASS"
    CHAMBER_FROZEN = "PRIV_CHAMBER_FROZEN"
    STALE_POLICY = "CHK_STALE_REVISION"


@dataclass(frozen=True)
class OperatorPrincipal:
    principal_id: str
    role: str
    maintenance_token: str = ""

    def rank(self) -> RoleRank | None:
        return ROLE_RANK_MAP.get(self.role.strip().lower())

    def to_dict(self) -> dict[str, Any]:
        return {
            "principal_id": self.principal_id,
            "role": self.role,
            "has_maintenance_token": bool(self.maintenance_token),
        }


@dataclass(frozen=True)
class PrivilegeDecision:
    action: FenceAction
    allowed: bool
    early_emit: bool
    buffered_interlock: bool
    error_code: FenceErrorCode | None
    reason: str
    policy_version: int
    freeze_recommended: bool = False
    checks: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "allowed": self.allowed,
            "early_emit": self.early_emit,
            "buffered_interlock": self.buffered_interlock,
            "error_code": self.error_code.value if self.error_code else None,
            "reason": self.reason,
            "policy_version": self.policy_version,
            "freeze_recommended": self.freeze_recommended,
            "checks": list(self.checks),
        }
