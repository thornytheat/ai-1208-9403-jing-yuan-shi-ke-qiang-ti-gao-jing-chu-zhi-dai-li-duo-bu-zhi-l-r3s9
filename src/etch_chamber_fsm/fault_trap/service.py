"""Quarantine persistence, fault classification, and deterministic stream resync handler."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from etch_chamber_fsm.fab_checkpoint.contracts import CheckpointError, CheckpointErrorCode
from etch_chamber_fsm.fab_checkpoint.service import FabCheckpointStore
from etch_chamber_fsm.interlock_fsm.contracts import AbortSignal, CandidateStep, FsmErrorCode, FsmFault
from etch_chamber_fsm.privilege_fence.contracts import FenceErrorCode, PrivilegeDecision

from .contracts import (
    FaultCategory,
    FaultTrapConfig,
    QuarantineRecord,
    ResyncAction,
    ResyncOutcome,
)


class FaultTrapController:
    """Isolates protocol, interlock, and privilege faults while preserving healthy alert streams."""

    def __init__(self, store: FabCheckpointStore, config: FaultTrapConfig | None = None) -> None:
        self.store = store
        self.config = config or FaultTrapConfig()
        self.config.validate()
        self._records_by_chamber: dict[str, list[QuarantineRecord]] = defaultdict(list)
        self._session_fault_counts: dict[str, int] = defaultdict(int)
        self._error_code_counts: dict[str, int] = defaultdict(int)

    def records_for_chamber(self, chamber_id: str) -> list[QuarantineRecord]:
        return list(self._records_by_chamber.get(chamber_id, []))

    def summary(self) -> dict[str, Any]:
        total = sum(len(v) for v in self._records_by_chamber.values())
        return {
            "total_quarantined": total,
            "chambers_with_faults": len(self._records_by_chamber),
            "by_error_code": dict(sorted(self._error_code_counts.items())),
        }

    def isolate_fsm_fault(self, fault: FsmFault) -> ResyncOutcome:
        category = self._classify_fsm_fault(fault.code)
        should_freeze = self._exceeded_session_fault_threshold(fault.session_id)
        if fault.code == FsmErrorCode.STALE_REVISION:
            action = ResyncAction.FREEZE_CHAMBER
            stream_continues = False
            should_reset_scanner = True
        elif should_freeze:
            action = ResyncAction.FREEZE_CHAMBER
            stream_continues = False
            should_reset_scanner = True
        else:
            action = ResyncAction.DROP_FRAME_AND_CONTINUE
            stream_continues = True
            should_reset_scanner = fault.code in (FsmErrorCode.SCANNER_FAULT, FsmErrorCode.UNCLOSED_STEP)

        rolled_back = 0
        new_rev: int | None = None
        frozen = False
        if should_freeze:
            receipt = self.store.freeze_and_rollback(
                chamber_id=fault.chamber_id,
                session_id=fault.session_id,
                reason=f"fault_threshold_exceeded:{fault.code.value}",
            )
            rolled_back = receipt.rolled_back_steps
            new_rev = receipt.new_revision
            frozen = receipt.frozen

        record = self._persist_quarantine(
            chamber_id=fault.chamber_id,
            session_id=fault.session_id,
            seq=fault.seq,
            category=category,
            error_code=fault.code.value,
            reason=fault.message,
            policy_version=fault.policy_version,
            lock_revision=fault.lock_revision,
            raw_excerpt=fault.raw_excerpt,
            resync_action=action,
            chamber_frozen=frozen,
            new_lock_revision=new_rev,
        )
        return ResyncOutcome(
            record=record,
            should_reset_scanner=should_reset_scanner,
            should_clear_frame_stack=fault.fatal_to_frame,
            stream_can_continue=stream_continues,
            rolled_back_steps=rolled_back,
            tags=(category.value, fault.code.value),
        )

    def isolate_privilege_violation(
        self,
        step: CandidateStep,
        decision: PrivilegeDecision,
        force_freeze: bool = False,
    ) -> ResyncOutcome:
        err_code = decision.error_code.value if decision.error_code else FenceErrorCode.UNAUTHORIZED_ROLE.value
        freeze_trigger = force_freeze or self._should_freeze_for_privilege(decision)
        if not freeze_trigger and self._exceeded_session_fault_threshold(step.session_id):
            freeze_trigger = True

        rolled_back = 0
        new_rev: int | None = None
        frozen = False
        if freeze_trigger:
            receipt = self.store.freeze_and_rollback(
                chamber_id=step.chamber_id,
                session_id=step.session_id,
                reason=f"privilege_violation:{err_code}",
            )
            rolled_back = receipt.rolled_back_steps
            new_rev = receipt.new_revision
            frozen = receipt.frozen
            action = ResyncAction.FREEZE_CHAMBER
            stream_continues = False
        else:
            action = ResyncAction.KEEP_STREAM_ACTIVE
            stream_continues = True

        record = self._persist_quarantine(
            chamber_id=step.chamber_id,
            session_id=step.session_id,
            seq=step.seq,
            category=FaultCategory.PRIVILEGE_VIOLATION,
            error_code=err_code,
            reason=decision.reason,
            policy_version=decision.policy_version,
            lock_revision=step.lock_revision,
            raw_excerpt=step.raw_header,
            resync_action=action,
            chamber_frozen=frozen,
            new_lock_revision=new_rev,
        )
        return ResyncOutcome(
            record=record,
            should_reset_scanner=False,
            should_clear_frame_stack=False,
            stream_can_continue=stream_continues,
            rolled_back_steps=rolled_back,
            tags=(FaultCategory.PRIVILEGE_VIOLATION.value, err_code),
        )

    def isolate_abort(
        self,
        signal: AbortSignal,
        rollback_from_seq: int | None = None,
    ) -> ResyncOutcome:
        receipt = self.store.freeze_and_rollback(
            chamber_id=signal.chamber_id,
            session_id=signal.session_id,
            reason=f"abort:{signal.reason}",
            rollback_from_seq=rollback_from_seq,
        )
        record = self._persist_quarantine(
            chamber_id=signal.chamber_id,
            session_id=signal.session_id,
            seq=rollback_from_seq,
            category=FaultCategory.ABORT_SIGNAL,
            error_code="FSM_CHAMBER_ABORTED",
            reason=f"chamber aborted: {signal.reason} (dropped_depth={signal.dropped_depth})",
            policy_version=signal.policy_version,
            lock_revision=signal.lock_revision,
            raw_excerpt=f"<<ABORT reason={signal.reason!r}>>",
            resync_action=ResyncAction.FREEZE_CHAMBER,
            chamber_frozen=receipt.frozen,
            new_lock_revision=receipt.new_revision,
        )
        return ResyncOutcome(
            record=record,
            should_reset_scanner=True,
            should_clear_frame_stack=True,
            stream_can_continue=False,
            rolled_back_steps=receipt.rolled_back_steps,
            tags=(FaultCategory.ABORT_SIGNAL.value, "chamber_frozen"),
        )

    def isolate_checkpoint_error(
        self,
        chamber_id: str,
        session_id: str,
        seq: int | None,
        policy_version: int,
        lock_revision: int,
        error: CheckpointError,
        raw_excerpt: str = "",
    ) -> ResyncOutcome:
        is_stale = error.code in (CheckpointErrorCode.STALE_REVISION, CheckpointErrorCode.CHAMBER_FROZEN)
        category = FaultCategory.STALE_VERSION if is_stale else FaultCategory.PERSISTENCE_CONFLICT
        action = ResyncAction.FREEZE_CHAMBER if is_stale else ResyncAction.DROP_FRAME_AND_CONTINUE
        record = self._persist_quarantine(
            chamber_id=chamber_id,
            session_id=session_id,
            seq=seq,
            category=category,
            error_code=error.code.value,
            reason=error.message,
            policy_version=policy_version,
            lock_revision=lock_revision,
            raw_excerpt=raw_excerpt or error.code.value,
            resync_action=action,
            chamber_frozen=error.code == CheckpointErrorCode.CHAMBER_FROZEN,
            new_lock_revision=None,
        )
        return ResyncOutcome(
            record=record,
            should_reset_scanner=is_stale,
            should_clear_frame_stack=is_stale,
            stream_can_continue=not is_stale,
            rolled_back_steps=0,
            tags=(category.value, error.code.value),
        )

    def _classify_fsm_fault(self, code: FsmErrorCode) -> FaultCategory:
        if code in (FsmErrorCode.SCANNER_FAULT, FsmErrorCode.UNCLOSED_STEP):
            return FaultCategory.PROTOCOL_SYNTAX
        if code == FsmErrorCode.STALE_REVISION:
            return FaultCategory.STALE_VERSION
        return FaultCategory.INTERLOCK_ORDER

    def _should_freeze_for_privilege(self, decision: PrivilegeDecision) -> bool:
        if decision.error_code == FenceErrorCode.ROLE_SPOOFING and self.config.freeze_on_role_spoofing:
            return True
        if decision.error_code == FenceErrorCode.INTERLOCK_BYPASS and self.config.freeze_on_interlock_bypass:
            return True
        if decision.error_code == FenceErrorCode.OVERRIDE_BLOCKED and self.config.freeze_on_override_violation:
            return True
        if decision.error_code in (FenceErrorCode.CHAMBER_FROZEN, FenceErrorCode.STALE_POLICY):
            return False
        return False

    def _exceeded_session_fault_threshold(self, session_id: str) -> bool:
        self._session_fault_counts[session_id] += 1
        return self._session_fault_counts[session_id] >= self.config.max_quarantines_before_freeze

    def _persist_quarantine(
        self,
        chamber_id: str,
        session_id: str,
        seq: int | None,
        category: FaultCategory,
        error_code: str,
        reason: str,
        policy_version: int,
        lock_revision: int,
        raw_excerpt: str,
        resync_action: ResyncAction,
        chamber_frozen: bool,
        new_lock_revision: int | None,
    ) -> QuarantineRecord:
        self.store.record_quarantine(
            chamber_id=chamber_id,
            session_id=session_id,
            seq=seq,
            error_code=error_code,
            reason=reason,
            policy_version=policy_version,
            lock_revision=lock_revision,
            raw_excerpt=raw_excerpt,
        )
        record = QuarantineRecord(
            chamber_id=chamber_id,
            session_id=session_id,
            seq=seq,
            category=category,
            error_code=error_code,
            reason=reason,
            policy_version=policy_version,
            lock_revision=lock_revision,
            raw_excerpt=raw_excerpt[:240],
            resync_action=resync_action,
            chamber_frozen=chamber_frozen,
            new_lock_revision=new_lock_revision,
        )
        self._records_by_chamber[chamber_id].append(record)
        self._error_code_counts[error_code] += 1
        return record
