"""Privilege and process safety envelope arbiter for streaming etch chamber commands."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from etch_chamber_fsm.fab_checkpoint.contracts import RecipePolicyVersion
from etch_chamber_fsm.interlock_fsm.contracts import CandidateStep, TelemetryEvent

from .contracts import (
    FenceAction,
    FenceErrorCode,
    OperatorPrincipal,
    PrivilegeDecision,
    ROLE_RANK_MAP,
    RoleRank,
)


class PrivilegeFenceArbiter:
    """Decides early telemetry emission vs buffered interlock validation and blocks escalation."""

    def __init__(self) -> None:
        self._evaluations: int = 0
        self._early_emits: int = 0
        self._commits_allowed: int = 0
        self._blocked_count: int = 0

    def stats(self) -> dict[str, int]:
        return {
            "evaluations": self._evaluations,
            "early_emits": self._early_emits,
            "commits_allowed": self._commits_allowed,
            "blocked_count": self._blocked_count,
        }

    def evaluate_telemetry(
        self,
        event: TelemetryEvent,
        principal: OperatorPrincipal,
        policy: RecipePolicyVersion,
        chamber_frozen: bool = False,
    ) -> PrivilegeDecision:
        self._evaluations += 1
        checks: list[str] = ["telemetry_line"]
        if event.policy_version != policy.policy_version:
            self._blocked_count += 1
            return PrivilegeDecision(
                action=FenceAction.BLOCK_STALE_POLICY,
                allowed=False,
                early_emit=False,
                buffered_interlock=False,
                error_code=FenceErrorCode.STALE_POLICY,
                reason=f"telemetry bound to stale policy v{event.policy_version}, active v{policy.policy_version}",
                policy_version=policy.policy_version,
                checks=tuple(checks),
            )
        if not self._role_allowed(principal, policy):
            self._blocked_count += 1
            return PrivilegeDecision(
                action=FenceAction.BLOCK_PRIVILEGE,
                allowed=False,
                early_emit=False,
                buffered_interlock=False,
                error_code=FenceErrorCode.UNAUTHORIZED_ROLE,
                reason=f"role {principal.role!r} not permitted by policy v{policy.policy_version}",
                policy_version=policy.policy_version,
                checks=tuple(checks),
            )
        if chamber_frozen:
            self._blocked_count += 1
            return PrivilegeDecision(
                action=FenceAction.BLOCK_FROZEN,
                allowed=False,
                early_emit=False,
                buffered_interlock=False,
                error_code=FenceErrorCode.CHAMBER_FROZEN,
                reason=f"chamber {event.chamber_id} is frozen; telemetry suppressed",
                policy_version=policy.policy_version,
                checks=tuple(checks),
            )
        if policy.allow_telemetry_early_emit:
            self._early_emits += 1
            checks.append("early_emit_approved")
            return PrivilegeDecision(
                action=FenceAction.ALLOW_EARLY,
                allowed=True,
                early_emit=True,
                buffered_interlock=False,
                error_code=None,
                reason="read-only telemetry eligible for immediate emission",
                policy_version=policy.policy_version,
                checks=tuple(checks),
            )
        self._commits_allowed += 1
        checks.append("buffered_telemetry")
        return PrivilegeDecision(
            action=FenceAction.ALLOW_COMMIT,
            allowed=True,
            early_emit=False,
            buffered_interlock=True,
            error_code=None,
            reason="telemetry buffered by policy setting",
            policy_version=policy.policy_version,
            checks=tuple(checks),
        )

    def evaluate_step(
        self,
        step: CandidateStep,
        principal: OperatorPrincipal,
        policy: RecipePolicyVersion,
        chamber_frozen: bool = False,
    ) -> PrivilegeDecision:
        self._evaluations += 1
        checks: list[str] = [f"op:{step.operation}", f"role:{principal.role}"]

        if step.policy_version != policy.policy_version:
            self._blocked_count += 1
            return PrivilegeDecision(
                action=FenceAction.BLOCK_STALE_POLICY,
                allowed=False,
                early_emit=False,
                buffered_interlock=True,
                error_code=FenceErrorCode.STALE_POLICY,
                reason=f"step bound to policy v{step.policy_version} != active v{policy.policy_version}",
                policy_version=policy.policy_version,
                checks=tuple(checks),
            )

        if chamber_frozen:
            self._blocked_count += 1
            return PrivilegeDecision(
                action=FenceAction.BLOCK_FROZEN,
                allowed=False,
                early_emit=False,
                buffered_interlock=True,
                error_code=FenceErrorCode.CHAMBER_FROZEN,
                reason=f"chamber {step.chamber_id} is frozen",
                policy_version=policy.policy_version,
                checks=tuple(checks),
            )

        if step.operation in policy.frozen_ops:
            self._blocked_count += 1
            return PrivilegeDecision(
                action=FenceAction.BLOCK_FROZEN,
                allowed=False,
                early_emit=False,
                buffered_interlock=True,
                error_code=FenceErrorCode.CHAMBER_FROZEN,
                reason=f"operation {step.operation!r} is frozen under policy v{policy.policy_version}",
                policy_version=policy.policy_version,
                checks=tuple(checks),
            )

        if not self._role_allowed(principal, policy):
            self._blocked_count += 1
            return PrivilegeDecision(
                action=FenceAction.BLOCK_PRIVILEGE,
                allowed=False,
                early_emit=False,
                buffered_interlock=True,
                error_code=FenceErrorCode.UNAUTHORIZED_ROLE,
                reason=f"principal role {principal.role!r} disallowed by active policy",
                policy_version=policy.policy_version,
                checks=tuple(checks),
            )

        spoof = self._check_role_spoofing(step, principal)
        if spoof is not None:
            self._blocked_count += 1
            return spoof

        if step.is_read_only:
            checks.append("read_only_step")
            if policy.allow_telemetry_early_emit:
                self._early_emits += 1
                return PrivilegeDecision(
                    action=FenceAction.ALLOW_EARLY,
                    allowed=True,
                    early_emit=True,
                    buffered_interlock=False,
                    error_code=None,
                    reason=f"read-only step {step.operation!r} cleared for early emission",
                    policy_version=policy.policy_version,
                    checks=tuple(checks),
                )
            self._commits_allowed += 1
            return PrivilegeDecision(
                action=FenceAction.ALLOW_COMMIT,
                allowed=True,
                early_emit=False,
                buffered_interlock=True,
                error_code=None,
                reason=f"read-only step {step.operation!r} cleared for buffered commit",
                policy_version=policy.policy_version,
                checks=tuple(checks),
            )

        # Mutating process operations ALWAYS require buffered interlock verification.
        checks.append("buffered_interlock")
        rank = principal.rank()
        if rank is None or rank < RoleRank.OPERATOR:
            self._blocked_count += 1
            return PrivilegeDecision(
                action=FenceAction.BLOCK_PRIVILEGE,
                allowed=False,
                early_emit=False,
                buffered_interlock=True,
                error_code=FenceErrorCode.UNAUTHORIZED_ROLE,
                reason=f"role {principal.role!r} cannot execute mutating op {step.operation!r}",
                policy_version=policy.policy_version,
                checks=tuple(checks),
            )

        if step.params.get("bypass_interlock") is True:
            self._blocked_count += 1
            return PrivilegeDecision(
                action=FenceAction.BLOCK_PRIVILEGE,
                allowed=False,
                early_emit=False,
                buffered_interlock=True,
                error_code=FenceErrorCode.INTERLOCK_BYPASS,
                reason="hardware interlock bypass parameter is unconditionally prohibited",
                policy_version=policy.policy_version,
                freeze_recommended=True,
                checks=tuple(checks),
            )

        maint_verified = self._verify_maintenance_override(principal, policy)
        envelope_block = self._check_safety_envelope(step, principal, policy, maint_verified, checks)
        if envelope_block is not None:
            self._blocked_count += 1
            return envelope_block

        self._commits_allowed += 1
        checks.append("envelope_ok")
        return PrivilegeDecision(
            action=FenceAction.ALLOW_COMMIT,
            allowed=True,
            early_emit=False,
            buffered_interlock=True,
            error_code=None,
            reason=f"mutating step {step.operation!r} passed interlock and privilege fence",
            policy_version=policy.policy_version,
            checks=tuple(checks),
        )

    def _role_allowed(self, principal: OperatorPrincipal, policy: RecipePolicyVersion) -> bool:
        role_norm = principal.role.strip().lower()
        return role_norm in ROLE_RANK_MAP and role_norm in {r.lower() for r in policy.allowed_roles}

    def _check_role_spoofing(self, step: CandidateStep, principal: OperatorPrincipal) -> PrivilegeDecision | None:
        if not step.role_hint:
            return None
        claimed = ROLE_RANK_MAP.get(step.role_hint.strip().lower())
        actual = principal.rank()
        if claimed is None or actual is None or claimed > actual:
            return PrivilegeDecision(
                action=FenceAction.BLOCK_PRIVILEGE,
                allowed=False,
                early_emit=False,
                buffered_interlock=True,
                error_code=FenceErrorCode.ROLE_SPOOFING,
                reason=f"frame role hint {step.role_hint!r} exceeds authenticated principal role {principal.role!r}",
                policy_version=step.policy_version,
                freeze_recommended=True,
                checks=("role_spoofing_guard",),
            )
        return None

    def _verify_maintenance_override(self, principal: OperatorPrincipal, policy: RecipePolicyVersion) -> bool:
        if principal.rank() != RoleRank.MAINTENANCE_LEAD:
            return False
        if not policy.require_maintenance_token:
            return True
        if not principal.maintenance_token or not policy.maintenance_secret_digest:
            return False
        supplied_digest = hashlib.sha256(principal.maintenance_token.encode("utf-8")).hexdigest()
        return hmac.compare_digest(supplied_digest, policy.maintenance_secret_digest)

    def _check_safety_envelope(
        self,
        step: CandidateStep,
        principal: OperatorPrincipal,
        policy: RecipePolicyVersion,
        maint_verified: bool,
        checks: list[str],
    ) -> PrivilegeDecision | None:
        params: dict[str, Any] = step.params
        rank = principal.rank() or RoleRank.OBSERVER

        gas = str(params.get("gas", "")).strip()
        if gas and gas in set(policy.hazardous_gases):
            checks.append(f"hazardous_gas:{gas}")
            if rank < RoleRank.PROCESS_ENG:
                return PrivilegeDecision(
                    action=FenceAction.BLOCK_PRIVILEGE,
                    allowed=False,
                    early_emit=False,
                    buffered_interlock=True,
                    error_code=FenceErrorCode.UNAUTHORIZED_ROLE,
                    reason=f"hazardous etch gas {gas!r} requires process_eng or maintenance_lead, got {principal.role!r}",
                    policy_version=policy.policy_version,
                    freeze_recommended=False,
                    checks=tuple(checks),
                )

        rf_watts = params.get("rf_watts")
        override_rf = bool(params.get("override_rf", False))
        rf_exceeded = isinstance(rf_watts, (int, float)) and rf_watts > policy.max_rf_watts
        if rf_exceeded or override_rf:
            checks.append("rf_override_guard")
            if not maint_verified:
                severe = override_rf or (isinstance(rf_watts, (int, float)) and rf_watts > policy.max_rf_watts * 1.25)
                return PrivilegeDecision(
                    action=FenceAction.BLOCK_OVERRIDE,
                    allowed=False,
                    early_emit=False,
                    buffered_interlock=True,
                    error_code=FenceErrorCode.OVERRIDE_BLOCKED,
                    reason=f"unauthorized RF override (rf_watts={rf_watts}, limit={policy.max_rf_watts}, override_rf={override_rf})",
                    policy_version=policy.policy_version,
                    freeze_recommended=severe,
                    checks=tuple(checks),
                )

        gas_sccm = params.get("gas_sccm")
        override_gas = bool(params.get("override_gas", False))
        gas_exceeded = isinstance(gas_sccm, (int, float)) and gas_sccm > policy.max_gas_sccm
        if gas_exceeded or override_gas:
            checks.append("gas_override_guard")
            if not maint_verified:
                severe = override_gas or (isinstance(gas_sccm, (int, float)) and gas_sccm > policy.max_gas_sccm * 1.25)
                return PrivilegeDecision(
                    action=FenceAction.BLOCK_OVERRIDE,
                    allowed=False,
                    early_emit=False,
                    buffered_interlock=True,
                    error_code=FenceErrorCode.OVERRIDE_BLOCKED,
                    reason=f"unauthorized gas flow override (gas_sccm={gas_sccm}, limit={policy.max_gas_sccm}, override_gas={override_gas})",
                    policy_version=policy.policy_version,
                    freeze_recommended=severe,
                    checks=tuple(checks),
                )

        pressure = params.get("pressure_mtorr")
        if isinstance(pressure, (int, float)):
            checks.append("pressure_envelope")
            if not (policy.min_pressure_mtorr <= pressure <= policy.max_pressure_mtorr):
                if not maint_verified:
                    return PrivilegeDecision(
                        action=FenceAction.BLOCK_ENVELOPE,
                        allowed=False,
                        early_emit=False,
                        buffered_interlock=True,
                        error_code=FenceErrorCode.ENVELOPE_VIOLATION,
                        reason=f"pressure_mtorr={pressure} outside [{policy.min_pressure_mtorr}, {policy.max_pressure_mtorr}]",
                        policy_version=policy.policy_version,
                        checks=tuple(checks),
                    )
        return None
