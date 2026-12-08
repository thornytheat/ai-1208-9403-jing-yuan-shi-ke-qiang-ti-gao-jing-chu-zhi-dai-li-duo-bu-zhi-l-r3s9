"""Unit tests for fault_trap quarantine isolation, resync decisions, and chamber freeze."""

from __future__ import annotations

import tempfile
import unittest

from etch_chamber_fsm.fab_checkpoint import CheckpointError, CheckpointErrorCode, FabCheckpointStore
from etch_chamber_fsm.fault_trap import (
    FaultCategory,
    FaultTrapConfig,
    FaultTrapController,
    ResyncAction,
)
from etch_chamber_fsm.interlock_fsm.contracts import (
    AbortSignal,
    CandidateStep,
    ChamberPhase,
    FsmErrorCode,
    FsmFault,
)
from etch_chamber_fsm.privilege_fence.contracts import (
    FenceAction,
    FenceErrorCode,
    PrivilegeDecision,
)


class TestFaultTrap(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="etch_fault_test_")
        self.store = FabCheckpointStore(data_dir=self._tmpdir.name)
        self.store.acquire_chamber_lock("CH-01", "s1")
        self.trap = FaultTrapController(self.store, FaultTrapConfig(max_quarantines_before_freeze=4))

    def tearDown(self) -> None:
        self.store.close()
        self._tmpdir.cleanup()

    def _candidate(self, seq: int = 2) -> CandidateStep:
        return CandidateStep(
            chamber_id="CH-01",
            session_id="s1",
            seq=seq,
            operation="ramp",
            is_read_only=False,
            depth=1,
            phase_before=ChamberPhase.STABILIZED,
            phase_after=ChamberPhase.RAMPED,
            params={"rf_watts": 1900.0},
            substeps=(),
            role_hint="",
            policy_version=1,
            lock_revision=1,
            raw_header="<<STEP seq=2 op=ramp>>",
        )

    def test_isolate_fsm_fault_drops_frame_and_allows_stream_continue(self) -> None:
        fault = FsmFault(
            chamber_id="CH-01",
            session_id="s1",
            code=FsmErrorCode.ILLEGAL_TRANSITION,
            message="ramp illegal from IDLE",
            seq=1,
            raw_excerpt="<<STEP seq=1 op=ramp>>",
            policy_version=1,
            lock_revision=1,
        )
        outcome = self.trap.isolate_fsm_fault(fault)
        self.assertEqual(outcome.record.category, FaultCategory.INTERLOCK_ORDER)
        self.assertEqual(outcome.record.resync_action, ResyncAction.DROP_FRAME_AND_CONTINUE)
        self.assertTrue(outcome.stream_can_continue)
        self.assertFalse(outcome.record.chamber_frozen)
        self.assertEqual(len(self.store.list_quarantines("CH-01")), 1)

    def test_isolate_privilege_override_keeps_stream_active_when_not_configured_to_freeze(self) -> None:
        dec = PrivilegeDecision(
            action=FenceAction.BLOCK_OVERRIDE,
            allowed=False,
            early_emit=False,
            buffered_interlock=True,
            error_code=FenceErrorCode.OVERRIDE_BLOCKED,
            reason="unauthorized RF override",
            policy_version=1,
            freeze_recommended=False,
        )
        outcome = self.trap.isolate_privilege_violation(self._candidate(), dec)
        self.assertEqual(outcome.record.category, FaultCategory.PRIVILEGE_VIOLATION)
        self.assertEqual(outcome.record.resync_action, ResyncAction.KEEP_STREAM_ACTIVE)
        self.assertTrue(outcome.stream_can_continue)
        self.assertFalse(outcome.record.chamber_frozen)

    def test_role_spoofing_triggers_chamber_freeze_and_revision_bump(self) -> None:
        dec = PrivilegeDecision(
            action=FenceAction.BLOCK_PRIVILEGE,
            allowed=False,
            early_emit=False,
            buffered_interlock=True,
            error_code=FenceErrorCode.ROLE_SPOOFING,
            reason="frame role hint maintenance_lead exceeds operator",
            policy_version=1,
            freeze_recommended=True,
        )
        outcome = self.trap.isolate_privilege_violation(self._candidate(), dec)
        self.assertTrue(outcome.record.chamber_frozen)
        self.assertFalse(outcome.stream_can_continue)
        self.assertEqual(outcome.record.resync_action, ResyncAction.FREEZE_CHAMBER)
        lock = self.store.get_chamber_lock("CH-01")
        self.assertIsNotNone(lock)
        self.assertTrue(lock.frozen)
        self.assertEqual(lock.lock_revision, 2)

    def test_abort_signal_freezes_and_rolls_back_steps(self) -> None:
        self.store.commit_step("CH-01", "s1", 1, "purge", {"gas": "N2"}, "PURGED", "ALLOW_COMMIT", 1, 1)
        self.store.commit_step("CH-01", "s1", 2, "stabilize", {"pressure_mtorr": 25.0}, "STABILIZED", "ALLOW_COMMIT", 1, 1)
        sig = AbortSignal("CH-01", "s1", "plasma_arc", dropped_depth=1, policy_version=1, lock_revision=1)
        outcome = self.trap.isolate_abort(sig, rollback_from_seq=2)
        self.assertTrue(outcome.record.chamber_frozen)
        self.assertEqual(outcome.rolled_back_steps, 1)
        remaining = self.store.list_committed_steps("CH-01")
        self.assertEqual([s.seq for s in remaining], [1])

    def test_repeated_faults_exceed_threshold_and_freeze_chamber(self) -> None:
        for i in range(4):
            fault = FsmFault("CH-01", "s1", FsmErrorCode.SCANNER_FAULT, f"bad tag {i}", i + 1, "<bad>", 1, 1)
            outcome = self.trap.isolate_fsm_fault(fault)
        self.assertTrue(outcome.record.chamber_frozen)
        self.assertFalse(outcome.stream_can_continue)
        self.assertEqual(self.trap.summary()["total_quarantined"], 4)

    def test_checkpoint_stale_revision_vs_idempotency_conflict_classification(self) -> None:
        stale_err = CheckpointError(CheckpointErrorCode.STALE_REVISION, "lock rev mismatch")
        o_stale = self.trap.isolate_checkpoint_error("CH-01", "s1", 3, 1, 1, stale_err)
        self.assertEqual(o_stale.record.category, FaultCategory.STALE_VERSION)
        self.assertFalse(o_stale.stream_can_continue)

        conflict_err = CheckpointError(CheckpointErrorCode.IDEMPOTENCY_CONFLICT, "digest mismatch")
        o_conf = self.trap.isolate_checkpoint_error("CH-01", "s1", 3, 1, 1, conflict_err)
        self.assertEqual(o_conf.record.category, FaultCategory.PERSISTENCE_CONFLICT)
        self.assertTrue(o_conf.stream_can_continue)


if __name__ == "__main__":
    unittest.main()
